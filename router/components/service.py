"""Authenticated component catalog, host observations and persistent lifecycle jobs."""

from contextlib import contextmanager
import hashlib
from importlib import import_module
import logging
import json
import platform
import re
import shutil
import sqlite3
import threading
import time
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from router.components.adapter import ComponentAdapter, ComponentError, ProxyAdapter
from router.components.registry import ADAPTER_STATES, CATEGORIES, load_catalog
from router.components.storage import migrate
from router.core_install import _Cancelled, _Paused
from router.independent_core import PUBLISHERS
from router.system_info import core_inventory

API = '/api/v1/components'
JOBS = '/api/v1/component-jobs/'
OPERATIONS = {'install', 'upgrade', 'start', 'stop', 'restart', 'uninstall', 'rollback', 'backup', 'configure'}
FAILURES = {
    'install': ('INSTALL_FAILED', '安装失败，请检查官方发行包、平台兼容性和安装目录'),
    'upgrade': ('INSTALL_FAILED', '更新失败，请检查官方发行包、平台兼容性和安装目录'),
    'rollback': ('ROLLBACK_FAILED', '回滚失败，请检查文件完整性和当前安装版本'),
    'configure': ('CONFIG_INVALID', '配置应用失败，请检查端口、证书及上游'),
    'start': ('CONFIG_INVALID', '启动失败，请检查端口、证书及上游'),
}
INSTALL_DIAGNOSTICS = {
    '无法读取官方发布信息', '官方发布信息无效', '无法下载安装包', '下载地址不受信任',
    '官方发布包没有可校验的 SHA256', 'TUIC 安装包与锁定的 SHA256 不一致',
    '安装包校验失败，已丢弃', '安装包过大', '安装包无法解压', '安装包里没有要安装的程序',
    '读不到当前版本，没有开始下载', '无法写入内核安装目录',
}
ACTIVE = ('queued', 'running')
LOGGER = logging.getLogger(__name__)


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _first(query, key, default=''):
    return query.get(key, [default])[0]


def _page(query):
    try:
        offset, limit = int(_first(query, 'offset', '0')), int(_first(query, 'limit', '50'))
    except ValueError as exc:
        raise ComponentError('INVALID_REQUEST', '分页参数无效', 400) from exc
    if not 0 <= offset <= 1_000_000 or not 1 <= limit <= 100:
        raise ComponentError('INVALID_REQUEST', '分页参数超出范围', 400)
    return offset, limit


class Components:
    def __init__(self, store, catalog=None):
        self.store = store
        self.catalog = load_catalog() if catalog is None else catalog
        self.adapters: dict[str, ComponentAdapter] = {}
        for cid, item in self.catalog.items():
            if item['slug'] in PUBLISHERS:
                self.adapters[cid] = ProxyAdapter(store, item['slug'])
            elif module := item.get('adapter_module'):
                factory = import_module(f'router.components.adapters.{module}').create_adapter
                self.adapters[cid] = factory(store, item)
        self.platform, self.arch = platform.system(), platform.machine()
        self._cancellations = {}
        self._lock = threading.Lock()
        migrate(self.connect, self.catalog)
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            for item in self.catalog.values():
                for backend in item['system_requirements']['backend_types']:
                    db.execute('''INSERT INTO component_adapters VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)
                        ON CONFLICT(component_id, adapter_version, backend, platform, arch) DO UPDATE SET
                        capabilities_json=excluded.capabilities_json, adapter_status=excluded.adapter_status
                        WHERE component_adapters.verified_at IS NULL''',
                        (item['component_id'], '1', backend,
                         self.platform, self.arch, _json(item['protocol_capabilities']), item['adapter_status']))
            interrupted = db.execute("SELECT * FROM component_jobs WHERE status IN ('queued', 'running')").fetchall()
            for job in interrupted:
                self._finish(db, job, 'interrupted', {'code': 'INTERRUPTED', 'message': '服务已重启，请重新核对安装和运行状态'})

    @contextmanager
    def connect(self):
        with self.store.connect() as db:
            db.execute('PRAGMA foreign_keys=ON')
            yield db

    @staticmethod
    def matches(path):
        return path == API or path.startswith(API + '/') or path.startswith(JOBS)

    def handle(self, handler, path, data=None):
        query = parse_qs(urlsplit(handler.path).query, keep_blank_values=True)
        try:
            if data is None and path.startswith(JOBS):
                return handler.json(200, self.get_job(path[len(JOBS):]))
            if data is not None and path.startswith(JOBS) and path.endswith('/cancel'):
                return handler.json(202, self.cancel(path[len(JOBS):-len('/cancel')], handler.admin_account()[0]))
            if data is None and path == API:
                return handler.json(200, self.list(query))
            if path.startswith(API + '/'):
                cid, _, tail = path[len(API) + 1:].partition('/')
                if cid not in self.catalog:
                    raise ComponentError('COMPONENT_UNKNOWN', '未注册此组件', 404)
                if data is None:
                    return handler.json(200, self.read(cid, tail, query))
                if tail == 'configs/validate':
                    return handler.json(200, self.validate_config(cid, data))
                if tail in ('jobs', 'configs/apply'):
                    if tail == 'configs/apply':
                        if 'action' in data:
                            raise ComponentError('INVALID_REQUEST', '配置接口不接受 action', 400)
                        data = {**data, 'action': 'configure'}
                    return handler.json(202, self.submit(cid, data, handler.admin_account()[0]))
            raise ComponentError('NOT_FOUND', '请求不存在', 404)
        except ComponentError as exc:
            return handler.json(exc.status, {'code': exc.code, 'error': str(exc)})
        except sqlite3.Error:
            return handler.json(503, {'code': 'STORAGE_UNAVAILABLE', 'error': '组件数据库暂不可用'})

    def _adapter(self, cid):
        adapter = self.adapters.get(cid)
        if adapter is None:
            raise ComponentError('ADAPTER_UNAVAILABLE', self._unavailable(cid))
        return adapter

    @staticmethod
    def _unavailable(cid):
        return ('WireGuard 数据面由 HW-WG-1 提供，当前版本尚未接入受管适配器' if cid == 'K7'
                else '尚无可用的受管适配器，未执行主机探测')

    def _runtime(self, cid, rows, sampled):
        manifest = self.catalog[cid]
        adapter = self.adapters.get(cid)
        if adapter:
            return adapter.status(rows.get(manifest['slug']), sampled)
        return {**dict.fromkeys(('installed', 'installed_version', 'install_source', 'started_at', 'cpu', 'memory',
                                  'traffic', 'latest_probe_at')), 'service_state': 'unknown',
                'evidence': self._unavailable(cid)}

    def _adaptation(self, db, cid, runtime):
        adapter = db.execute('''SELECT * FROM component_adapters WHERE component_id=? AND platform=? AND arch=?
                                AND tested_version=? ORDER BY verified_at DESC LIMIT 1''',
                             (cid, self.platform, self.arch, runtime['installed_version'])).fetchone()
        state = self.catalog[cid]['adapter_status']
        if (cid in self.adapters and adapter and adapter['test_evidence_ref'] and adapter['verified_at'] is not None
                and runtime['installed_version']):
            evidence = self._evidence(db, cid, runtime)
            if any(row['status'] == 'supported' for row in evidence):
                return {'state': adapter['adapter_status'], 'verified_at': adapter['verified_at'],
                        'platform': self.platform, 'arch': self.arch, 'tested_version': runtime['installed_version'],
                        'evidence': adapter['test_evidence_ref']}
        return {'state': state, 'verified_at': None, 'platform': None, 'arch': None, 'tested_version': None,
                'evidence': '缺少当前版本与平台的验收证据'}

    def _evidence(self, db, cid, runtime):
        return [dict(row) for row in db.execute('''SELECT capability_key, direction, status, probe_at, evidence_ref
                    FROM component_capability_evidence WHERE component_id=? AND installed_version=?
                    AND platform=? AND arch=? ORDER BY probe_at DESC LIMIT 100''',
                    (cid, runtime['installed_version'], self.platform, self.arch))]

    def list(self, query):
        offset, limit = _page(query)
        text = _first(query, 'q').strip().casefold()
        category, state = _first(query, 'category'), _first(query, 'state')
        adapter_filter, os_name = _first(query, 'adapter_status'), _first(query, 'platform')
        rows = {row['id']: row for row in core_inventory(self.store)} if self.adapters else {}
        sampled = time.time()
        totals = dict.fromkeys(('catalog', 'installed', 'running', 'abnormal'), 0)
        items = []
        platforms = set()
        with self.connect() as db:
            for cid, item in self.catalog.items():
                runtime = self._runtime(cid, rows, sampled)
                current = runtime['service_state']
                totals['catalog'] += 1
                totals['installed'] += runtime['installed'] is True
                totals['running'] += current == 'running'
                totals['abnormal'] += current in ('failed', 'degraded')
                adaptation = self._adaptation(db, cid, runtime)
                targets = {target['os'] for target in item['platform_support']}
                platforms.update(targets)
                terms = ' '.join((cid, item['slug'], item['display_name_zh'], item['display_name_en'],
                                  item['protocol_notes'], *item['aliases'], *item['use_cases'], *item['technical_summary'].values())).casefold()
                if ((category and category != item['category']) or (state and state != current and
                        (state != 'installed' or runtime['installed'] is not True)) or
                        (adapter_filter and adapter_filter != adaptation['state']) or
                        (os_name and os_name not in targets) or (text and text not in terms)):
                    continue
                summary = {key: item[key] for key in ('component_id', 'slug', 'category', 'display_name_zh',
                                                     'display_name_en', 'summary_zh', 'technical_summary')}
                adapter = self.adapters.get(cid)
                summary.update(runtime=runtime, adaptation=adaptation, adapter_status=adaptation['state'],
                               requirements=adapter.probe_host(rows.get(item['slug'])) if adapter else None)
                items.append(summary)
        return {'items': items[offset:offset + limit], 'total': len(items), 'counts': totals,
                'categories': CATEGORIES, 'adapter_states': ADAPTER_STATES, 'platforms': sorted(platforms)}

    def read(self, cid, tail, query):
        if tail not in ('', 'capabilities', 'requirements', 'instances', 'metrics', 'logs'):
            raise ComponentError('NOT_FOUND', '请求不存在', 404)
        item = self.catalog[cid]
        adapter = self.adapters.get(cid)
        rows = {row['id']: row for row in core_inventory(self.store, only=item['slug'])} if adapter and item['slug'] in PUBLISHERS else {}
        runtime = self._runtime(cid, rows, time.time())
        with self.connect() as db:
            adaptation = self._adaptation(db, cid, runtime)
            evidence = self._evidence(db, cid, runtime)
        if tail == 'capabilities':
            return {'installed_version': runtime['installed_version'], 'capabilities': item['protocol_capabilities'],
                    'evidence': evidence, 'adaptation': adaptation}
        if tail == 'requirements':
            return {'host': {'os': self.platform, 'arch': self.arch}, **item['system_requirements'],
                    'preflight': adapter.probe_host(rows.get(item['slug'])) if adapter else {
                        'install_allowed': False, 'code': 'ADAPTER_UNAVAILABLE', 'reason': runtime['evidence']}}
        if tail == 'instances':
            instances = adapter.instances() if adapter else []
            if adapter:
                self._observe(cid, runtime, instances)
            return {'items': instances}
        if tail == 'metrics':
            return adapter.metrics(runtime) if adapter else {**runtime, 'metric_capabilities': {}}
        if tail == 'logs':
            return self.logs(cid, adapter, query)
        if adapter:
            self._observe(cid, runtime, adapter.instances())
        return {**item, 'runtime': runtime, 'adaptation': adaptation,
                'adapter_status': adaptation['state'], 'adapter_label': ADAPTER_STATES[adaptation['state']],
                'category_label': CATEGORIES[item['category']], 'managed': adapter is not None, 'evidence': evidence}

    def _observe(self, cid, runtime, instances):
        item = self.catalog[cid]
        backend = item['system_requirements']['backend_types'][0]
        sampled = runtime['latest_probe_at']
        with self.connect() as db:
            db.execute('''INSERT INTO component_installations
                (installation_id, component_id, host_id, backend, installed_version, install_source, state, updated_at)
                VALUES (?, ?, 'local', ?, ?, ?, ?, ?)
                ON CONFLICT(installation_id) DO UPDATE SET installed_version=excluded.installed_version,
                install_source=excluded.install_source, state=excluded.state, updated_at=excluded.updated_at,
                installed_at=CASE WHEN component_installations.installed_version IS excluded.installed_version
                    AND component_installations.install_source IS excluded.install_source THEN installed_at END,
                artifact_digest=CASE WHEN component_installations.installed_version IS excluded.installed_version
                    AND component_installations.install_source IS excluded.install_source THEN artifact_digest END
                WHERE component_installations.updated_at <= excluded.updated_at''',
                (cid, cid, backend, runtime['installed_version'], runtime['install_source'], runtime['service_state'], sampled))
            if db.execute('SELECT updated_at FROM component_installations WHERE installation_id=?', (cid,)).fetchone()[0] != sampled:
                return
            db.execute('DELETE FROM component_instances WHERE installation_id=?', (cid,))
            for row in instances:
                db.execute('''INSERT INTO component_instances VALUES (?, ?, ?, NULL, ?, ?, ?, ?)''',
                           (row['id'], cid, row['id'], row['desired_state'], row['state'], row['sampled_at'],
                            'PROCESS_NOT_RUNNING' if row['state'] == 'failed' else None))

    def logs(self, cid, adapter, query):
        offset, limit = _page(query)
        source, level = _first(query, 'source'), _first(query, 'level')
        with self.connect() as db:
            audits = db.execute('''SELECT at, action, details_redacted FROM component_audit_events
                                   WHERE component_id=? ORDER BY at DESC, rowid DESC LIMIT 200''', (cid,)).fetchall()
        items = []
        for row in audits:
            detail = json.loads(row['details_redacted'])
            items.append({'source': 'audit', 'at': row['at'], 'action': row['action'],
                          'level': 'error' if detail['status'] in ('failed', 'interrupted') else 'info', **detail})
        if adapter and source in ('', 'process', 'legacy_update'):
            items.extend(reversed(list(adapter.logs())))
            items.sort(key=lambda item: item['at'] or 0, reverse=True)
        items = [item for item in items if (not source or item['source'] == source) and (not level or item['level'] == level)]
        with self.connect() as db:
            revisions = [dict(row) for row in db.execute('''SELECT job_id, action, ended_at FROM component_jobs
                WHERE component_id=? AND rollback_ref IS NOT NULL AND status='succeeded'
                AND action IN ('install','upgrade') ORDER BY ended_at DESC LIMIT 20''', (cid,))]
        return {'items': items[offset:offset + limit], 'total': len(items), 'rollback_revisions': revisions}

    def validate_config(self, cid, data):
        adapter = self._adapter(cid)
        if set(data) - {'profile', 'instance'} or not isinstance(data.get('instance', ''), str):
            raise ComponentError('CONFIG_INVALID', '配置请求格式错误', 400)
        try:
            adapter.validate_config(data.get('profile'), data.get('instance', ''))
        except ValueError as exc:
            raise ComponentError('CONFIG_INVALID', str(exc), 400) from exc
        return {'valid': True, 'scope': 'profile', 'pending': ['端口占用', '证书与出口可用性', '内核配置校验']}

    def get_job(self, job_id):
        with self.connect() as db:
            row = db.execute('SELECT * FROM component_jobs WHERE job_id=?', (job_id,)).fetchone()
        if not row:
            raise ComponentError('JOB_UNKNOWN', '任务不存在', 404)
        result = dict(row)
        result.pop('request_fingerprint')
        result['result'] = json.loads(result.pop('result_redacted'))
        return result

    def submit(self, cid, data, actor):
        adapter = self._adapter(cid)
        action, request_id = data.get('action'), data.get('request_id')
        instance, profile, revision = data.get('instance', ''), data.get('profile'), data.get('revision_id')
        if (not isinstance(action, str) or action not in OPERATIONS or
            not isinstance(request_id, str) or not re.fullmatch(r'[a-zA-Z0-9_-]{8,96}', request_id) or
            not isinstance(instance, str) or len(instance) > 96 or
            set(data) - {'action', 'request_id', 'confirm', 'instance', 'profile', 'revision_id'} or
            (instance and action not in ('start', 'stop', 'restart', 'configure')) or
            ('profile' in data and action not in ('configure', 'start')) or
            ('revision_id' in data and action != 'rollback')):
            raise ComponentError('INVALID_REQUEST', '任务参数无效', 400)
        if data.get('confirm') is not True:
            raise ComponentError('CONFIRMATION_REQUIRED', '请先确认操作', 400)
        fingerprint = hashlib.sha256(_json([cid, action, instance, profile, revision]).encode()).hexdigest()
        job_id = uuid4().hex
        with self._lock, self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            previous = db.execute('SELECT * FROM component_jobs WHERE actor=? AND request_id=?',
                                  (actor, request_id)).fetchone()
            if previous:
                if previous['request_fingerprint'] != fingerprint:
                    raise ComponentError('REQUEST_CONFLICT', '此请求编号已用于其他操作')
                return self.get_job(previous['job_id'])
            if db.execute("SELECT 1 FROM component_jobs WHERE component_id=? AND status IN ('queued','running')",
                          (cid,)).fetchone():
                raise ComponentError('JOB_BUSY', '此组件正在处理另一个任务')
            if action == 'configure' or 'profile' in data:
                self.validate_config(cid, {'profile': profile, 'instance': instance})
            elif instance:
                try:
                    adapter.validate_instance(instance)
                except ValueError as exc:
                    raise ComponentError('CONFIG_INVALID', '此发布实例不存在', 400) from exc
            if action == 'rollback':
                if not isinstance(revision, str) or not re.fullmatch(r'[0-9a-f]{32}', revision):
                    raise ComponentError('INVALID_REQUEST', '请选择可回滚的安装任务', 400)
                target = db.execute('''SELECT rollback_ref FROM component_jobs WHERE job_id=? AND component_id=?
                    AND status='succeeded' AND action IN ('install','upgrade')''', (revision, cid)).fetchone()
                if not target or target['rollback_ref'] != revision:
                    raise ComponentError('ROLLBACK_FAILED', '未找到可回滚的安装任务')
            db.execute('''INSERT INTO component_jobs
                (job_id, component_id, instance_id, request_id, request_fingerprint, action, status, created_at, actor, result_redacted)
                VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, ?, '{}')''',
                (job_id, cid, instance or None, request_id, fingerprint, action, time.time(), actor))
            job = db.execute('SELECT * FROM component_jobs WHERE job_id=?', (job_id,)).fetchone()
            self._audit(db, job, 'queued')
            if action in ('install', 'upgrade'):
                self._cancellations[job_id] = threading.Event()
        thread = threading.Thread(target=self._run, args=(adapter, job, profile, revision), daemon=True)
        try:
            thread.start()
        except RuntimeError:
            with self.connect() as db:
                self._finish(db, job, 'failed', {'code': 'JOB_UNAVAILABLE', 'message': '无法启动任务线程'})
            with self._lock:
                self._cancellations.pop(job_id, None)
        return self.get_job(job_id)

    def cancel(self, job_id, actor):
        with self._lock:
            job = self.get_job(job_id)
            event = self._cancellations.get(job_id)
            if not event or job['actor'] != actor or job['status'] not in ACTIVE or job['result'].get('stage') == 'write':
                raise ComponentError('CANCEL_UNAVAILABLE', '当前任务已完成或正在提交文件，无法取消')
            event.set()
            with self.connect() as db:
                self._audit(db, job, 'cancel_requested')
        return self.get_job(job_id)

    def _run(self, adapter, job, profile, revision):
        job_id, action = job['job_id'], job['action']
        root = self.store.data_dir / 'component-rollbacks'
        backup = root / (revision if action == 'rollback' else job_id)
        last_stage, last_update = '', 0.0

        def progress(event):
            nonlocal last_stage, last_update
            with self._lock:
                cancellation = self._cancellations.get(job_id)
                if cancellation and cancellation.is_set():
                    raise _Cancelled()
                now = time.monotonic()
                if event['stage'] == last_stage and now - last_update < 0.25:
                    return
                last_stage, last_update = event['stage'], now
                fields = {name: event[name] for name in ('stage', 'received', 'total')}
                with self.connect() as db:
                    db.execute('UPDATE component_jobs SET result_redacted=? WHERE job_id=?', (_json(fields), job_id))

        status, result, rollback = 'failed', {}, None
        try:
            with self.connect() as db:
                db.execute("UPDATE component_jobs SET status='running', started_at=? WHERE job_id=?", (time.time(), job_id))
            result = adapter.run(action, profile, job['instance_id'] or '', progress, backup)
            status = 'succeeded'
            if action in ('install', 'upgrade') and (backup / 'files.json').is_file():
                rollback = job_id
            if action == 'rollback':
                result['restored_revision'] = revision
        except (_Cancelled, _Paused):
            status = 'cancelled'
            result = {'message': '下载已中止'}
        except ComponentError as exc:
            result = {'code': exc.code, 'message': str(exc)}
        except (ValueError, OSError, sqlite3.Error) as exc:
            code, message = FAILURES.get(action, ('OPERATION_FAILED', '操作未完成，请检查组件运行状态'))
            diagnostic = str(exc)
            if re.fullmatch(r'(?:TCP|UDP) 端口 [0-9]{1,5} 无法监听，请检查端口占用或权限', diagnostic):
                code, message = 'PORT_CONFLICT', diagnostic
            elif action in ('install', 'upgrade') and diagnostic in INSTALL_DIAGNOSTICS:
                message = diagnostic
            elif diagnostic == '已有内核正在安装':
                code, message = 'JOB_BUSY', diagnostic
            elif '恢复失败' in diagnostic and action in ('start', 'configure'):
                code, message = 'ROLLBACK_FAILED', '旧发布配置恢复失败，请检查组件状态'
            result = {'code': code, 'message': message}
        except Exception as exc:
            LOGGER.error('Component job %s failed with %s', job_id, type(exc).__name__)
            result = {'code': 'OPERATION_FAILED', 'message': '任务遇到内部错误'}
        finally:
            if action in ('install', 'upgrade') and rollback is None and backup.is_dir():
                shutil.rmtree(backup, ignore_errors=True)
            with self._lock:
                cancelled = self._cancellations.pop(job_id, None)
                if cancelled and cancelled.is_set() and status == 'succeeded' and result.get('uptodate'):
                    status, result = 'cancelled', {'message': '下载已中止'}
                with self.connect() as db:
                    self._finish(db, job, status, result, rollback)

    def _finish(self, db, job, status, result, rollback=None):
        db.execute('UPDATE component_jobs SET status=?, ended_at=?, result_redacted=?, rollback_ref=? WHERE job_id=?',
                   (status, time.time(), _json(result), rollback, job['job_id']))
        self._audit(db, job, status, result)

    @staticmethod
    def _audit(db, job, status, result=None):
        details = {'job_id': job['job_id'], 'status': status, 'request_id': job['request_id'],
                   'actor': job['actor'], **(result or {})}
        db.execute('INSERT INTO component_audit_events VALUES (?, ?, ?, ?, ?, ?, ?)',
                   (uuid4().hex, job['actor'], job['component_id'], job['instance_id'],
                    job['action'], time.time(), _json(details)))
