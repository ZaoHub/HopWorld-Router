"""HW-UPQ-1 monitoring and evidence-only HW-ACC-1 recommendations."""

from collections import Counter, defaultdict
from datetime import timedelta
import hashlib
import json
import logging
import sqlite3
import threading
import time
import uuid
from urllib.parse import unquote, urlsplit

from router.network import quality_metrics as metrics, quality_probe, quality_udp
from router.network.errors import NetError, iso, parse_iso
from router.network.migrations import audit, immediate
from router.subscription import upstream_node_id, vmess_fields

SCHEMA = """
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS net_quality_config (
    id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, options TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS net_quality_node_epochs (
    node_id TEXT PRIMARY KEY, epoch TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS net_quality_probe_jobs (
    id TEXT PRIMARY KEY, node_id TEXT NOT NULL, actor TEXT NOT NULL,
    status TEXT NOT NULL, created_at TEXT NOT NULL, finished_at TEXT, error_code TEXT
);
CREATE INDEX IF NOT EXISTS net_quality_job_node ON net_quality_probe_jobs(node_id, created_at DESC);
CREATE INDEX IF NOT EXISTS net_quality_job_queue ON net_quality_probe_jobs(status, created_at);
CREATE TABLE IF NOT EXISTS net_quality_samples (
    id INTEGER PRIMARY KEY, task_id TEXT NOT NULL, node_id TEXT NOT NULL,
    path_id TEXT NOT NULL, route_revision TEXT NOT NULL, started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL, segment TEXT NOT NULL, evidence TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS net_quality_node_time ON net_quality_samples(node_id, finished_at DESC);
CREATE INDEX IF NOT EXISTS net_quality_node_segment ON net_quality_samples(node_id, segment, id DESC);
CREATE INDEX IF NOT EXISTS net_quality_path_time ON net_quality_samples(path_id, finished_at DESC);
CREATE INDEX IF NOT EXISTS net_quality_sample_task ON net_quality_samples(task_id);
CREATE INDEX IF NOT EXISTS net_quality_sample_age ON net_quality_samples(finished_at);
CREATE TABLE IF NOT EXISTS net_quality_rollups (
    path_id TEXT NOT NULL, node_id TEXT NOT NULL, window_start TEXT NOT NULL, evidence TEXT NOT NULL,
    PRIMARY KEY(path_id, window_start)
);
CREATE INDEX IF NOT EXISTS net_quality_rollup_node ON net_quality_rollups(node_id, window_start DESC);
CREATE INDEX IF NOT EXISTS net_quality_rollup_age ON net_quality_rollups(window_start);
INSERT OR IGNORE INTO schema_migrations(feature, revision) VALUES ('hw-upq-1', 1);
COMMIT;
"""
DEFAULTS = dict(enabled=False, auto_switch_enabled=False, interval_seconds=30, ttl_seconds=180,
                rtt_limit_ms=500, jitter_limit_ms=100, timeout_limit=.20, success_min=.80,
                minimum_gain=10, cooldown_seconds=60, max_switches=3)
LIMITS = dict(interval_seconds=(10, 3600), ttl_seconds=(30, 21600), rtt_limit_ms=(1, 10000),
              jitter_limit_ms=(1, 5000), timeout_limit=(0, 1), success_min=(0, 1),
              minimum_gain=(1, 100), cooldown_seconds=(60, 3600), max_switches=(1, 3))
RANGES = {'30s': 30, '5min': 300, '1h': 3600, '24h': 86400, '7d': 604800, '30d': 2592000}
UNMEASURED = {'unsupported', 'udp_unsupported', 'core_unavailable', 'udp_unverified',
              'target_not_configured', 'core_start_failed'}
L3 = 'proxy_to_trusted_target'
UDP = 'proxy_to_trusted_udp'
LOG = logging.getLogger(__name__)


def _digest(*values):
    return hashlib.sha256(json.dumps(values, ensure_ascii=True).encode()).hexdigest()[:32]


def _bounds(now, seconds):
    end = int(now.timestamp()) // seconds * seconds
    return now.fromtimestamp(end, now.tzinfo)


def _validation(message):
    return NetError('BAD_REQUEST', message, 400, False)


class Quality:
    def __init__(self, network):
        self.network = network
        self.store = network.store
        self.target = quality_probe.target_from_env()
        self.target_ref = quality_probe.target_ref(self.target)
        try:
            self.udp_target = quality_udp.target_env(quality_probe.public_ip)
        except (NetError, ValueError):
            self.udp_target = None
        self.udp_target_ref = quality_probe.target_ref(self.udp_target)
        self.collect = quality_probe.collect
        self.worker_lock = threading.Lock()
        self._next_sweep = 0
        with self.store.connect() as db:
            db.executescript(SCHEMA)

    def config(self, db=None):
        if db is None:
            with self.store.connect() as conn:
                return self.config(conn)
        row = db.execute('SELECT revision,options FROM net_quality_config WHERE id=1').fetchone()
        return {**DEFAULTS, **(json.loads(row['options']) if row else {}),
                'revision': row['revision'] if row else 0,
                'target_configured': self.target is not None, 'udp_target_configured': self.udp_target is not None,
                'dataplane_available': self.network.wireguard.runtime.capabilities()['gateway_forwarding']}

    def save_config(self, payload):
        if set(payload) - (DEFAULTS.keys() | {'revision'}) or type(payload.get('revision')) is not int:
            raise _validation('A valid revision and quality settings are required')
        with immediate(self.store) as db:
            existing = self.config(db)
            if payload['revision'] != existing['revision']:
                raise NetError('POLICY_STALE', 'Quality configuration revision is stale', 409, False)
            options = {key: payload.get(key, existing[key]) for key in DEFAULTS}
            for key in ('enabled', 'auto_switch_enabled'):
                if type(options[key]) is not bool:
                    raise _validation(f'{key} must be a boolean')
            for key, (low, high) in LIMITS.items():
                value = options[key]
                types = (int, float) if isinstance(DEFAULTS[key], float) else (int,)
                if type(value) not in types or not low <= value <= high:
                    raise _validation(f'{key} is outside the supported range')
            if options['ttl_seconds'] < options['interval_seconds'] * 2:
                raise _validation('TTL must cover at least two intervals')
            if options == {key: existing[key] for key in DEFAULTS}:
                return existing
            revision = existing['revision'] + 1
            db.execute('INSERT OR REPLACE INTO net_quality_config VALUES (1,?,?)',
                       (revision, json.dumps(options)))
            audit(db, self.network.now(), 'admin', 'quality.config', 'global',
                  {'revision': revision, 'enabled': options['enabled'],
                   'auto_switch_enabled': options['auto_switch_enabled']})
            return self.config(db)

    def inventory(self, db):
        upstreams = self.store._upstream_nodes(db)
        disabled = {row['id'] for row in db.execute('SELECT id FROM disabled_nodes')}
        names = dict(db.execute('SELECT id,name FROM upstream_names'))
        sources = {f"source:{row['id']}": row['name'] for row in db.execute('SELECT id,name FROM sources')}
        exits = defaultdict(list)
        for row in db.execute('SELECT id,upstream_ref,country_code FROM net_egress_nodes WHERE upstream_ref != ?', ('',)):
            exits[row['upstream_ref']].append({'id': row['id'], 'country_code': row['country_code']})
        for node_id, (link, groups) in upstreams.items():
            parts = urlsplit(link)
            title = (vmess_fields(link) or {}).get('ps') if parts.scheme == 'vmess' else unquote(parts.fragment)
            title = names.get(node_id) or (title if isinstance(title, str) else None) or node_id[:12]
            title = title.encode('utf-8', 'replace').decode('utf-8')[:120]
            yield node_id, link, {
                'node_id': node_id, 'upstream_ref': node_id, 'title': title, 'protocol': parts.scheme,
                'enabled': node_id not in disabled, 'source_ids': sorted(groups),
                'sources': [sources.get(group, '手工添加') for group in sorted(groups)],
                'egresses': exits[node_id],
            }

    def _node(self, db, node_id):
        for entry in self.inventory(db):
            if entry[0] == node_id:
                return entry
        raise NetError('NOT_FOUND', 'Upstream node was not found', 404, False)

    def invalidate(self, db, node_id):
        db.execute('INSERT OR REPLACE INTO net_quality_node_epochs VALUES (?,?)', (node_id, uuid.uuid4().hex))

    def _revision(self, db, node_id, link):
        epoch = db.execute('SELECT epoch FROM net_quality_node_epochs WHERE node_id=?', (node_id,)).fetchone()
        identity = upstream_node_id(link)
        return _digest(identity, epoch['epoch']) if epoch else identity

    def enqueue(self, node_id, body):
        if not isinstance(node_id, str) or not node_id or len(node_id) > 200 or body:
            raise _validation('The probe uses only the provisioned target')
        with immediate(self.store) as db:
            config = self.config(db)
            if not config['enabled']:
                raise NetError('QUALITY_DISABLED', 'Quality monitoring is disabled', 409, False)
            _, _, node = self._node(db, node_id)
            if not node['enabled']:
                raise NetError('QUALITY_DISABLED', 'Upstream node is disabled', 409, False)
            now = self.network.now()
            latest = self._latest_job(db, node_id)
            count = db.execute("SELECT COUNT(*) FROM net_quality_probe_jobs WHERE status IN ('queued','running')").fetchone()[0]
            if count >= 32 or (latest and (latest['status'] in ('queued', 'running') or
                    now - parse_iso(latest['created_at']) < timedelta(seconds=10))):
                raise NetError('PROBE_RATE_LIMITED', 'Probe queue is full or node is cooling down', 429, True)
            ident = self._enqueue(db, 'admin', node_id, now)
            audit(db, now, 'admin', 'quality.probe', node_id, {'task_id': ident})
        return {'task_id': ident, 'status': 'queued'}

    def _enqueue(self, db, actor, node_id, now):
        ident = str(uuid.uuid4())
        db.execute('INSERT INTO net_quality_probe_jobs VALUES (?,?,?,?,?,NULL,NULL)',
                   (ident, node_id, actor, 'queued', iso(now)))
        return ident

    def _latest_job(self, db, node_id):
        return db.execute('SELECT * FROM net_quality_probe_jobs WHERE node_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1',
                          (node_id,)).fetchone()

    def _sweep(self, db, now):
        if time.monotonic() < self._next_sweep:
            return
        raw_cutoff = iso(now - timedelta(days=7))
        rollup_cutoff = iso(now - timedelta(days=30))
        # A stalled job is never retried under its old ID.
        db.execute("UPDATE net_quality_probe_jobs SET status='failed', finished_at=?, error_code='worker_interrupted' "
                   "WHERE status='running' AND created_at < ?", (iso(now), iso(now - timedelta(minutes=5))))
        db.execute("DELETE FROM net_quality_probe_jobs WHERE status IN ('done','failed') AND created_at < ?", (raw_cutoff,))
        db.execute('DELETE FROM net_quality_samples WHERE finished_at < ?', (raw_cutoff,))
        db.execute('DELETE FROM net_quality_rollups WHERE window_start < ?', (rollup_cutoff,))
        self._next_sweep = time.monotonic() + 60

    def _plan(self, db, now, config):
        if not config['enabled']:
            db.execute("UPDATE net_quality_probe_jobs SET status='failed', finished_at=?, error_code='quality_disabled' "
                       "WHERE status='queued'", (iso(now),))
            return None
        queued = db.execute("SELECT * FROM net_quality_probe_jobs WHERE status='queued' ORDER BY created_at,rowid LIMIT 1").fetchone()
        if queued is not None:
            return queued
        if self.target is None:
            return None
        choices = []
        for node_id, _, node in self.inventory(db):
            if not node['enabled']:
                continue
            job = self._latest_job(db, node_id)
            offset = int(_digest(node_id)[:4], 16) / 65535
            if job is None:
                due = 0
            elif job['status'] == 'running':
                continue
            else:
                interval = config['interval_seconds']
                if job['error_code'] is not None:
                    recent = db.execute('SELECT error_code FROM net_quality_probe_jobs WHERE node_id=? ORDER BY rowid DESC LIMIT 6',
                                        (node_id,))
                    streak = 0
                    for attempt in recent:
                        if attempt['error_code'] is None:
                            break
                        streak += 1
                    if streak <= 3 and job['error_code'] != 'authentication_failed':
                        interval = min(interval, 10)
                    else:
                        interval = max(interval, min(1800, interval * 2 ** max(1, streak - 3)))
                due = parse_iso(job['finished_at']).timestamp() + interval
            if now.timestamp() >= due + offset * min(10, config['interval_seconds']):
                choices.append((due, offset, node_id))
        if not choices:
            return None
        node_id = min(choices)[2]
        ident = self._enqueue(db, 'monitor', node_id, now)
        return db.execute('SELECT * FROM net_quality_probe_jobs WHERE id=?', (ident,)).fetchone()

    def tick(self):
        if not self.worker_lock.acquire(blocking=False):
            return False
        try:
            with immediate(self.store) as db:
                now = self.network.now()
                self._sweep(db, now)
                if db.execute("SELECT 1 FROM net_quality_probe_jobs WHERE status='running' LIMIT 1").fetchone():
                    return False
                initial = self.config(db)
                job = self._plan(db, now, initial)
                if job is None:
                    return False
                db.execute("UPDATE net_quality_probe_jobs SET status='running', created_at=? WHERE id=?", (iso(now), job['id']))
                try:
                    _, link, node = self._node(db, job['node_id'])
                    link = link if node['enabled'] else None
                except NetError:
                    link = None
                revision = self._revision(db, job['node_id'], link) if link else None
            evidence = []
            reason = 'upstream_disabled'
            if link is not None:
                try:
                    evidence = self.collect(self.store, link, self.target, self.udp_target)
                    primary = next((row for row in reversed(evidence) if row['segment'] != UDP), None)
                    reason = primary['error_code'] if primary else 'no_evidence'
                except (OSError, ValueError, RuntimeError, KeyError):
                    LOG.warning('Quality probe failed for task %s', job['id'])
                    reason = 'probe_failed'
            with immediate(self.store) as db:
                now = self.network.now()
                config = self.config(db)
                current = next((entry for entry in self.inventory(db) if entry[0] == job['node_id']), None)
                if (not config['enabled'] or config['revision'] != initial['revision'] or not current
                        or not current[2]['enabled'] or current[1] != link
                        or link and self._revision(db, job['node_id'], link) != revision):
                    evidence, reason = [], 'path_changed_or_disabled'
                prior = self._last_sample(db, job['node_id'], revision) if evidence else None
                claimed = db.execute("SELECT 1 FROM net_quality_probe_jobs WHERE id=? AND status='running'",
                                     (job['id'],)).fetchone()
                if claimed is None:
                    return False
                for row in evidence:
                    self._record(db, job, link, row, config)
                if evidence and primary and reason != (prior['error_code'] if prior else None):
                    audit(db, now, 'monitor', 'quality.probe_result', job['node_id'],
                          {'task_id': job['id'], 'reason': reason, 'segment': primary['segment']})
                db.execute('UPDATE net_quality_probe_jobs SET status=?, finished_at=?, error_code=? WHERE id=?',
                           ('done' if evidence else 'failed', iso(now), reason, job['id']))
            return True
        finally:
            self.worker_lock.release()

    def run(self, stopped):
        while not stopped.wait(2):
            try:
                self.tick()
                self.network.wireguard.refresh_egress()
            except (sqlite3.Error, OSError):
                LOG.warning('Quality monitor could not finish its current cycle')

    def _record(self, db, job, link, row, config):
        segment = row['segment']
        route_revision = self._revision(db, job['node_id'], link)
        target = (self.udp_target_ref if segment == UDP else self.target_ref
                  if segment != 'router_to_upstream' else None)
        context = _digest(job['node_id'], route_revision, row['entry_ip'], segment, target,
                          row['ip_family'], row['core_instance_id'], row.get('core_fingerprint'), row['measurement_layer'])
        last = db.execute('SELECT path_id,evidence FROM net_quality_samples WHERE node_id=? AND segment=? '
                          'ORDER BY id DESC LIMIT 1', (job['node_id'], segment)).fetchone()
        if last and json.loads(last['evidence']).get('context') == context:
            path_id = last['path_id']
        else:
            path_id = _digest(context, job['id'])
        evidence = {**row, 'node_id': job['node_id'], 'path_id': path_id, 'route_revision': route_revision,
                    'context': context,
                    'target_ref': target, 'probe_id': 'router-local', 'metric_source': 'active_probe',
                    'sample_count': 1, 'started_at': iso(row['started_at']), 'finished_at': iso(row['finished_at']),
                    'packet_loss_ratio': row.get('packet_loss_ratio'),
                    'route_verified': bool(row['success'] and segment != 'router_to_upstream')}
        db.execute('INSERT INTO net_quality_samples(task_id,node_id,path_id,route_revision,started_at,finished_at,segment,evidence) '
                   'VALUES (?,?,?,?,?,?,?,?)', (job['id'], job['node_id'], path_id, route_revision,
                                               evidence['started_at'], evidence['finished_at'], segment, json.dumps(evidence)))
        bucket = _bounds(row['finished_at'], 300)
        start = iso(bucket)
        rows = self._samples(db, path_id, start, iso(bucket + timedelta(seconds=300)))
        measured = [sample for sample in rows if sample['error_code'] not in UNMEASURED]
        stats = metrics.aggregate(measured, config)
        if not measured:
            status = 'missing'
        elif not measured[-1]['success']:
            status = 'failed'
        elif (stats['connect_success_ratio'] < 1
              or stats['jitter_ms'] is not None and stats['jitter_ms'] >= config['jitter_limit_ms']):
            status = 'degraded'
        else:
            status = 'success'
        summary = {**stats, 'segment': segment, 'target_ref': target,
                   'path_id': path_id, 'started_at': start, 'window_seconds': 300,
                   'status': status,
                   'ip_family': row['ip_family'], 'measurement_layer': row['measurement_layer'],
                   'metric_source': 'active_probe', 'protocol': row['protocol']}
        db.execute('INSERT OR REPLACE INTO net_quality_rollups VALUES (?,?,?,?)',
                   (path_id, job['node_id'], start, json.dumps(summary)))

    def _samples(self, db, path_id, start, end):
        return [json.loads(row['evidence']) for row in db.execute(
            'SELECT evidence FROM net_quality_samples WHERE path_id=? AND finished_at>=? AND finished_at<? '
            'ORDER BY finished_at,id', (path_id, start, end))]

    def task(self, task_id):
        with self.store.connect() as db:
            row = db.execute("SELECT * FROM net_quality_probe_jobs WHERE id=? AND actor='admin'", (task_id,)).fetchone()
            if row is None:
                raise NetError('NOT_FOUND', 'Probe task was not found', 404, False)
            return {'task_id': task_id, 'node_id': row['node_id'], 'status': row['status'],
                    'error_code': row['error_code'], 'finished_at': row['finished_at'],
                    'samples': self._job_samples(db, task_id)}

    def _job_samples(self, db, task_id):
        return [json.loads(row['evidence']) for row in db.execute(
            'SELECT evidence FROM net_quality_samples WHERE task_id=? ORDER BY id', (task_id,))]

    def _last_sample(self, db, node_id, revision):
        row = db.execute('SELECT task_id,evidence FROM net_quality_samples WHERE node_id=? AND route_revision=? '
                         'AND segment!=? ORDER BY finished_at DESC,id DESC LIMIT 1', (node_id, revision, UDP)).fetchone()
        return {**json.loads(row['evidence']), 'task_id': row['task_id']} if row else None

    def _view(self, db, data, config, now, window=metrics.WINDOW):
        node_id, link, node = data
        node = {**node, 'status': 'unknown' if node['enabled'] else 'disabled',
                'metrics': metrics.aggregate([], config), 'last_checked_at': None, 'route_verified': False,
                'selection': {'eligible': False, 'score': None,
                              'auto_switch_enabled': config['auto_switch_enabled']},
                'exit': {'observed_exit_ipv4': None, 'observed_exit_ipv6': None, 'verified_country_code': None,
                         'geo_source': None, 'verified_at': None},
                'tcp_ok': None, 'udp_ok': None, 'udp_metrics': None, 'stages': []}
        latest = self._latest_job(db, node_id)
        if latest and latest['status'] in ('queued', 'running'):
            node['pending_task_id'] = latest['id']
            if node['enabled'] and config['enabled']:
                node['status'] = 'probing'
        last = self._last_sample(db, node_id, self._revision(db, node_id, link))
        if last is None:
            return node
        stages = self._job_samples(db, last['task_id'])
        node.update(core=last['core_instance_id'], last_checked_at=last['finished_at'], stages=stages)
        if not node['enabled']:
            return node
        if (not config['enabled'] or parse_iso(last['finished_at']) < now - timedelta(seconds=config['ttl_seconds'])
                or (last['segment'] != 'router_to_upstream' and last['target_ref'] != self.target_ref)):
            node['status'] = 'stale'
            return node
        end = iso(now + timedelta(seconds=1))
        start = iso(now - timedelta(seconds=window))
        history = self._samples(db, last['path_id'], start, end)
        window_rows = [sample for sample in history if sample['error_code'] not in UNMEASURED]
        measurement = metrics.aggregate(window_rows, config)
        for field in ('segment', 'target_ref', 'measurement_layer', 'metric_source', 'ip_family'):
            measurement[field] = last[field]
        measurement['observed_at'] = last['finished_at']
        node.update(status=metrics.state(last, window_rows, measurement, config), metrics=measurement,
                    route_verified=last['route_verified'], tcp_ok=True if last['route_verified'] else None,
                    path_id=last['path_id'])
        udp = next((stage for stage in stages if stage['segment'] == UDP), None)
        if udp and udp['target_ref'] == self.udp_target_ref:
            udp_rows = self._samples(db, udp['path_id'], start, end)
            node.update(udp_ok=udp.get('udp_ok'), udp_metrics=metrics.aggregate(
                [sample for sample in udp_rows if sample['error_code'] not in UNMEASURED], config))
        if last['observed_ip']:
            node['exit']['observed_exit_' + last['ip_family']] = last['observed_ip']
            node['exit']['verified_at'] = last['finished_at']
            if last.get('geo_source'):
                node['exit'].update(verified_country_code=last['verified_country_code'], geo_source=last['geo_source'])
            else:
                geo = db.execute(
                    "SELECT p.geo_source,p.country_code FROM net_egress_nodes n JOIN net_egress_probes p ON n.id=p.node_id "
                    "WHERE n.upstream_ref=? AND n.status='verified' AND p.observed_ip=? AND p.country_code=n.country_code "
                    "AND p.geo_source!='' AND p.ts>=? AND p.id=(SELECT id FROM net_egress_probes WHERE node_id=n.id "
                    "ORDER BY rowid DESC LIMIT 1) ORDER BY p.ts DESC LIMIT 1",
                    (node_id, last['observed_ip'], iso(now - timedelta(seconds=config['ttl_seconds']))),
                ).fetchone()
                if geo is not None:
                    node['exit'].update(verified_country_code=geo['country_code'], geo_source=geo['geo_source'])
        node['selection']['score'] = measurement['score']
        return node

    def _range(self, query, default):
        key = query.get('range', default)
        if key not in RANGES:
            raise _validation('Unsupported quality time range')
        return RANGES[key]

    def upstreams(self, query):
        size, offset = _page(query)
        self._range(query, '1h')
        with self.store.connect() as db:
            config = self.config(db)
            now = self.network.now()
            rows = []
            for data in self.inventory(db):
                node = data[2]
                if (query.get('q', '').casefold() not in node['title'].casefold()
                        or query.get('country') and query['country'] not in {item['country_code'] for item in node['egresses']}
                        or query.get('source') and query['source'] not in node['source_ids']
                        or query.get('protocol') and query['protocol'] != node['protocol']):
                    continue
                view = self._view(db, data, config, now)
                if query.get('core') and query['core'] != view.get('core'):
                    continue
                if query.get('status') and query['status'] != view['status']:
                    continue
                rows.append({key: value for key, value in view.items() if key != 'stages'})
        field = query.get('sort')
        if field is not None:
            if field not in ('rtt_ms', 'jitter_ms', 'packet_loss_ratio', 'score'):
                raise _validation('Unsupported quality sort')
            def sort_key(row):
                value = ((row['udp_metrics'] or {}).get(field) if field == 'packet_loss_ratio'
                         else row['metrics'][field])
                return value is None, (-1 if field == 'score' else 1) * (value or 0), row['node_id']
            rows.sort(key=sort_key)
        return {'schema_version': 'HW-UPQ-1', 'upstreams': rows[offset:offset + size], 'total': len(rows)}

    def detail(self, node_id):
        with self.store.connect() as db:
            view = self._view(db, self._node(db, node_id), self.config(db), self.network.now())
            history = db.execute(
                'SELECT evidence,MAX(window_start) AS latest FROM net_quality_rollups WHERE node_id=? '
                'GROUP BY path_id ORDER BY latest DESC LIMIT 25', (node_id,),
            )
            paths = []
            for row in history:
                evidence = json.loads(row['evidence'])
                paths.append({key: evidence[key] for key in ('path_id', 'segment', 'ip_family', 'started_at')})
            return {'schema_version': 'HW-UPQ-1', **view, 'history_paths': paths}

    def egress_evidence(self, upstream_ref):
        try:
            with self.store.connect() as db:
                now = self.network.now()
                config = self.config(db)
                view = self._view(db, self._node(db, upstream_ref), config, now)
        except NetError as error:
            if error.status == 404:
                return None
            raise
        verified = next((stage for stage in view['stages'] if stage['segment'] == L3 and stage['success']), {})
        if not view['route_verified'] or not verified.get('geo_source'):
            return None
        family = verified['ip_family']
        udp = next((stage for stage in view['stages'] if stage['segment'] == UDP), {})
        udp_fresh = (udp.get('finished_at') and parse_iso(udp['finished_at']) >=
                     now - timedelta(seconds=config['ttl_seconds']))
        return {'observed_ip': verified['observed_ip'], 'ip_family': family,
                'geo_source': verified['geo_source'], 'country_code': verified['verified_country_code'],
                'tcp_ok': view['tcp_ok'], 'udp_ok': bool(view['udp_ok'] and udp_fresh and udp.get('ip_family') == family),
                'rtt_ms': view['metrics']['rtt_ms'], 'loss': None, 'reason': 'quality_https_echo',
                'verified_at': verified['finished_at']}

    def series(self, node_id, query):
        duration = self._range(query, '1h')
        size, offset = _page(query, ceiling=288)
        end = self.network.now()
        start = iso(end - timedelta(seconds=duration))
        path_id = query.get('path_id')
        with self.store.connect() as db:
            self._node(db, node_id)
            if duration <= 300:
                source, column, order = 'net_quality_samples', 'finished_at', 'finished_at DESC,id DESC'
            else:
                source, column, order = 'net_quality_rollups', 'window_start', 'window_start DESC,path_id'
                start = iso(_bounds(end - timedelta(seconds=duration), 300))
            predicates = f'node_id=? AND {column}>=?'
            params = [node_id, start]
            if path_id:
                predicates += ' AND path_id=?'
                params.append(path_id)
            rows = db.execute(f'SELECT evidence FROM {source} WHERE {predicates} ORDER BY {order} LIMIT ? OFFSET ?',
                              (*params, size + 1, offset)).fetchall()
        return {'points': [json.loads(row['evidence']) for row in reversed(rows[:size])],
                'resolution_seconds': 300 if duration > 300 else None, 'has_more': len(rows) > size}

    def summary(self):
        with self.store.connect() as db:
            config = self.config(db)
            now = self.network.now()
            counts = Counter()
            stage_counts = Counter()
            paths = []
            for data in self.inventory(db):
                node = self._view(db, data, config, now)
                counts[node['status']] += 1
                if node['status'] not in ('disabled', 'unknown', 'stale'):
                    for stage in node['stages']:
                        outcome = 'success' if stage['success'] else (
                            'unknown' if stage['error_code'] in UNMEASURED else 'failed')
                        stage_counts[stage['segment'], outcome] += 1
                    if node['metrics']['sample_count'] and len(paths) < 20:
                        paths.append({'node_id': node['node_id'], 'title': node['title'], 'status': node['status'],
                                      'metrics': node['metrics'], 'udp_metrics': node['udp_metrics']})
            return {'schema_version': 'HW-UPQ-1', 'statuses': dict(counts),
                    'segments': [{'segment': segment, 'outcome': outcome, 'count': count}
                                 for (segment, outcome), count in sorted(stage_counts.items())],
                    'paths': paths, 'config': config, 'as_of': iso(now)}

    def events(self, query, *, node_id=None, device_id=None):
        size, offset = _page(query)
        where, params = ["(action LIKE 'quality.%' OR action LIKE 'policy.%' OR action='egress.probe' "
                         "OR action='acceleration.switch.applied')"], []
        if node_id is not None:
            where.append('target=?')
            params.append(node_id)
        if device_id is not None:
            where.append("target=? AND action IN ('policy.select','policy.rollback','acceleration.switch.applied')")
            params.append(device_id)
        with self.store.connect() as db:
            if node_id is not None:
                self._node(db, node_id)
            rows = db.execute('SELECT id,actor,action,target,ts,details_redacted FROM net_audit_events WHERE '
                              + ' AND '.join(where) + ' ORDER BY rowid DESC LIMIT ? OFFSET ?',
                              (*params, size, offset)).fetchall()
            events = []
            for row in rows:
                event = dict(row)
                event['details_redacted'] = json.loads(event['details_redacted'])
                if device_id is not None:
                    event.pop('actor', None)
                events.append(event)
            return {'events': events}

    def device_paths(self, device):
        from router.network.egress_registry import _load_nodes
        from router.network.policy_engine import _active
        with self.store.connect() as db:
            policy, rules = _active(db, device['id'])
            if rules['route_mode'] != 'router_gateway' or not rules['egress_pool_id']:
                return {'paths': [], 'route_mode': rules['route_mode']}
            pool = db.execute('SELECT node_ids FROM net_egress_pools WHERE id=?', (rules['egress_pool_id'],)).fetchone()
            allowed = set(json.loads(pool['node_ids'])) if pool else set()
            config = self.config(db)
            now = self.network.now()
            paths = []
            for node in _load_nodes(db, now):
                if (node['kind'] != 'wireguard_peer' or node['id'] not in allowed
                        or node['country_code'] != rules['country_code']):
                    continue
                verified = node['status'] == 'verified' and node['ip_family'] == 'ipv4' and node['tcp_ok']
                paths.append({'egress_id': node['id'], 'kind': node['kind'], 'status': node['status'],
                              'route_verified': verified, 'udp_ok': node['udp_ok'] if verified else None,
                              'switch_eligible': bool(config['dataplane_available'] and verified
                                  and node['id'] != rules['node_id'] and not rules.get('require_ipv6')
                                  and (not rules.get('require_udp') or node['udp_ok']))})
            for entry in self.inventory(db):
                memberships = [item for item in entry[2]['egresses']
                               if item['id'] in allowed and item['country_code'] == rules['country_code']]
                if not memberships:
                    continue
                node = self._view(db, entry, config, now)
                for member in memberships:
                    paths.append({'egress_id': member['id'], 'status': node['status'],
                                  'metrics': {k: v for k, v in node['metrics'].items() if k != 'target_ref'},
                                  'route_verified': node['route_verified'],
                                  'udp_ok': node['udp_ok'], 'udp_metrics': node['udp_metrics']})
            return {'paths': paths, 'route_mode': rules['route_mode'], 'revision': policy['revision']}

    def recommendation(self, device):
        from router.network.egress_registry import _load_nodes
        from router.network.policy_engine import _active
        with self.store.connect() as db:
            policy, rules = _active(db, device['id'])
            config = self.config(db)
            now = self.network.now()
            result = {'candidate_egress_id': None, 'current_egress_id': rules['node_id'],
                      'route_mode': rules['route_mode'], 'applied': False,
                      'dataplane_available': config['dataplane_available'],
                      'policy_revision': policy['revision'], 'excluded': {},
                      'auto_switch_enabled': config['auto_switch_enabled']}
            gateway = db.execute('SELECT kind FROM net_egress_nodes WHERE id=?', (rules['node_id'],)).fetchone()
            if gateway and gateway['kind'] == 'wireguard_peer' and rules['route_mode'] == 'router_gateway':
                return {**result, 'reason': 'wireguard_gateway' if config['dataplane_available'] else 'dataplane_unavailable'}
            if not config['enabled'] or rules['route_mode'] != 'router_gateway':
                return {**result, 'reason': 'monitoring_disabled_or_client_direct'}
            if rules['fallback'] == 'block':
                return {**result, 'reason': 'policy_blocks_failover'}
            pool = db.execute('SELECT * FROM net_egress_pools WHERE id=?', (rules['egress_pool_id'],)).fetchone()
            if not pool or pool['failure_mode'] == 'block':
                return {**result, 'reason': 'pool_blocks_failover'}
            if rules.get('last_switch_at') and now - parse_iso(rules['last_switch_at']) < timedelta(seconds=config['cooldown_seconds']):
                return {**result, 'reason': 'cooldown'}
            recent_switches = db.execute("SELECT COUNT(*) FROM net_audit_events WHERE target=? AND "
                                         "action='acceleration.switch.applied' AND ts>=?",
                                         (device['id'], iso(now - timedelta(minutes=15)))).fetchone()[0]
            if recent_switches >= config['max_switches']:
                return {**result, 'reason': 'switch_limit'}
            inventory = {entry[0]: entry for entry in self.inventory(db)}
            members = set(json.loads(pool['node_ids']))
            nodes = {node['id']: node for node in _load_nodes(db, now) if node['id'] in members}
            current = nodes.get(rules['node_id'])
            if not current or current['upstream_ref'] not in inventory:
                return {**result, 'reason': 'current_path_unavailable'}
            view = self._view(db, inventory[current['upstream_ref']], config, now)
            failure = view['status'] in ('unavailable', 'auth_failed')
            old_scores = [] if failure else self._scores(db, view, config, now)
            candidates = []
            for node_id, node in nodes.items():
                if node_id == current['id']:
                    continue
                candidate = inventory.get(node['upstream_ref'])
                reason = 'country_or_kind_mismatch'
                if node['country_code'] == rules['country_code'] and node['kind'] == 'remote_proxy' and candidate:
                    other = self._view(db, candidate, config, now)
                    reason = self._candidate_exclusion(current, node, other, rules, config, now)
                    if not reason and not failure:
                        comparable = ('protocol', 'ip_family', 'segment', 'target_ref', 'measurement_layer', 'metric_source')
                        left, right = view['metrics'], other['metrics']
                        if (view['protocol'] != other['protocol'] or
                                any(left.get(key) != right.get(key) for key in comparable)):
                            reason = 'incomparable_measurement'
                        elif not metrics.sustained_gain(old_scores, self._scores(db, other, config, now),
                                                        config['minimum_gain']):
                            reason = 'insufficient_sustained_gain'
                    if not reason:
                        candidates.append((other['metrics']['score'], node_id))
                        continue
                result['excluded'][node_id] = reason
            if not candidates:
                return {**result, 'reason': 'EGRESS_UNAVAILABLE' if failure else 'no_verified_improvement'}
            score, picked = max(candidates)
            current_score = view['metrics']['score']
            return {**result, 'candidate_egress_id': picked, 'reason': 'confirmed_failure' if failure else 'sustained_gain',
                    'execution_reason': 'proxy_advisory_only',
                    'score_delta': round(score - current_score, 1) if current_score is not None else None,
                    'route_verified': True, 'exit_ip_verified': True}

    def _candidate_exclusion(self, current, node, other, rules, config, now):
        if other['status'] != 'healthy' or not other['route_verified']:
            return 'quality_or_route_unverified'
        if (other['exit']['verified_country_code'] != rules['country_code'] or node['status'] != 'verified'
                or not node['geo_source'] or not node['probed_at']
                or now - parse_iso(node['probed_at']) > timedelta(seconds=config['ttl_seconds'])
                or not node['observed_ip'] or node['observed_ip'] not in
                (other['exit']['observed_exit_ipv4'], other['exit']['observed_exit_ipv6'])):
            return 'exit_geography_unverified'
        if not node['tcp_ok'] or ((rules.get('require_udp') or current['udp_ok'])
                                  and not (node['udp_ok'] and other['udp_ok'])):
            return 'protocol_capability_unverified'
        if (rules.get('require_ipv6') or current['ip_family'] == 'ipv6') and node['ip_family'] != 'ipv6':
            return 'ipv6_unverified'
        return None

    def _scores(self, db, node, config, now):
        if not node.get('path_id'):
            return []
        end = _bounds(now, metrics.WINDOW)
        scores = []
        for age in (3, 2, 1):
            start = end - timedelta(seconds=metrics.WINDOW * age)
            rows = self._samples(db, node['path_id'], iso(start), iso(start + timedelta(seconds=metrics.WINDOW)))
            score = metrics.aggregate([row for row in rows if row['error_code'] not in UNMEASURED], config)['score']
            if score is None:
                return []
            scores.append(score)
        return scores


def _page(query, ceiling=100):
    try:
        limit = int(query.get('limit', min(50, ceiling)))
        offset = int(query.get('offset', 0))
    except ValueError:
        raise _validation('Invalid quality pagination') from None
    if not 1 <= limit <= ceiling or not 0 <= offset <= 100000:
        raise _validation('Invalid quality pagination')
    return limit, offset
