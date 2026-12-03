"""WireGuard drafts, guarded lifecycle and bindings to existing HW-NET-1 leases."""

from contextlib import contextmanager
import hashlib
import ipaddress
import json
import logging
import os
import re
import sqlite3
import time
from uuid import uuid4

from router.network.errors import NetError, iso, parse_iso
from router.network.migrations import audit, immediate
from router.network.wireguard import config, routing
from router.network.wireguard.runtime import Runtime
from router.network.wireguard.worker import RemoteRuntime


LOGGER = logging.getLogger(__name__)
FIELDS = {'backend', 'listen_port', 'endpoint', 'mtu'}


class WireGuard:
    def __init__(self, network):
        self.network = network
        path = os.environ.get('HOPWORLD_WG_WORKER_SOCKET')
        self.runtime = RemoteRuntime(path) if path else Runtime()
        self._probe_due = {}

    @property
    def store(self):
        return self.network.store

    @contextmanager
    def transaction(self):
        try:
            with immediate(self.store) as db:
                yield db
        except sqlite3.IntegrityError as exc:
            code = 'WG_PORT_CONFLICT' if 'wg_interfaces.listen_port' in str(exc) else 'WG_PEER_CONFLICT'
            raise NetError(code, 'WireGuard resource already has a conflicting assignment', 409) from None

    def _check_published_port(self, fields):
        if isinstance(self.runtime, RemoteRuntime) and fields['listen_port'] != 51820:
            raise config.invalid('K7 managed gateway uses UDP port 51820')

    def _now(self):
        return iso(self.network.now())

    @staticmethod
    def _find(db, interface_id):
        row = db.execute('SELECT * FROM wg_interfaces WHERE id=?', (interface_id,)).fetchone()
        if row is None:
            raise NetError('NOT_FOUND', 'WireGuard interface was not found', 404)
        return row

    @staticmethod
    def _public(row):
        result = dict(row)
        result.pop('encrypted_keys')
        result['addresses'] = json.loads(result.pop('addresses_json'))
        result['dns'] = json.loads(result.pop('dns_json'))
        return result

    @staticmethod
    def _parameters(data, old=None):
        form = {**(old or {}), **data}
        backend = form.get('backend', 'auto')
        if backend not in config.BACKENDS:
            raise config.invalid('backend')
        port = config.integer(form.get('listen_port', 51820), 'listen_port', 1, 65535)
        endpoint = config.endpoint(form.get('endpoint'))
        return {'backend': backend, 'listen_port': port, 'endpoint': endpoint,
                'mtu': config.integer(form.get('mtu', 1380), 'mtu', 1280, 9000)}

    def _record(self, db, row):
        db.execute('INSERT INTO wg_config_revisions VALUES (?,?,?,?)',
                   (row['id'], row['revision'], json.dumps(self._public(row)), self._now()))

    def _insert(self, db, role, network_id, fields, addresses, dns, public_key=None, encrypted=None):
        interface_id = uuid4().hex
        name = ('hwi-' if role == 'inbound_gateway' else 'hwo-') + interface_id[:10]
        now = self._now()
        db.execute('''INSERT INTO wg_interfaces (
            id,name,role,backend,network_id,listen_port,endpoint,addresses_json,dns_json,mtu,
            public_key,encrypted_keys,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
            (interface_id, name, role, fields['backend'], network_id, fields['listen_port'],
             fields.get('endpoint'), json.dumps(addresses), json.dumps(dns), fields['mtu'],
             public_key, encrypted, now, now))
        row = self._find(db, interface_id)
        self._record(db, row)
        return row

    @staticmethod
    def _addresses(db, network_id):
        parent = db.execute('SELECT * FROM net_virtual_networks WHERE id=? AND enabled=1',
                            (network_id,)).fetchone()
        if not parent:
            raise config.invalid('network_id')
        result = []
        for family, address, network in (('ipv4', 'gateway4', 'ipv4_cidr'), ('ipv6', 'gateway6', 'ipv6_ula_prefix')):
            if parent[address] and parent[network] and db.execute(
                    'SELECT 1 FROM net_ip_pools WHERE network_id=? AND family=?', (network_id, family)).fetchone():
                result.append(f'{parent[address]}/{ipaddress.ip_network(parent[network]).prefixlen}')
        if not result:
            raise config.invalid('network_id has no gateway and pool')
        return result

    def create(self, data):
        if set(data) - (FIELDS | {'network_id', 'role'}) or data.get('role', 'inbound_gateway') != 'inbound_gateway':
            raise config.invalid('inbound draft')
        network_id = data.get('network_id')
        if not isinstance(network_id, str):
            raise config.invalid('network_id')
        fields = self._parameters(data)
        self._check_published_port(fields)
        with self.transaction() as db:
            addresses = self._addresses(db, network_id)
            row = self._insert(db, 'inbound_gateway', network_id, fields, addresses, [])
            audit(db, self.network.now(), 'admin', 'wireguard.create', row['id'], {'role': row['role']})
            return self._public(row)

    def edit(self, interface_id, data):
        if set(data) - (FIELDS | {'confirm', 'revision'}) or data.get('confirm') is not True:
            raise config.invalid('confirmation')
        with self.transaction() as db:
            row = self._find(db, interface_id)
            if type(data.get('revision')) is not int or data['revision'] != row['revision']:
                raise NetError('POLICY_STALE', 'WireGuard draft changed', 409)
            if row['role'] == 'inbound_gateway':
                fields = self._parameters(data, dict(row))
                self._check_published_port(fields)
                addresses = self._addresses(db, row['network_id'])
            else:
                if 'endpoint' in data or not isinstance(data.get('backend', row['backend']), str):
                    raise config.invalid('outbound fields')
                backend = data.get('backend', row['backend'])
                if backend not in config.BACKENDS:
                    raise config.invalid('backend')
                fields = {'backend': backend, 'endpoint': None, 'listen_port': config.integer(
                    data.get('listen_port', row['listen_port']), 'listen_port', 0, 65535),
                    'mtu': config.integer(data.get('mtu', row['mtu']), 'mtu', 1280, 9000)}
                addresses = json.loads(row['addresses_json'])
            db.execute('''UPDATE wg_interfaces SET backend=?,listen_port=?,endpoint=?,mtu=?,addresses_json=?,
                        revision=revision+1,updated_at=? WHERE id=?''',
                       (fields['backend'], fields['listen_port'], fields['endpoint'], fields['mtu'],
                        json.dumps(addresses), self._now(), row['id']))
            candidate = self._find(db, row['id'])
            self._record(db, candidate)
            audit(db, self.network.now(), 'admin', 'wireguard.edit', row['id'], {'revision': candidate['revision']})
            return self._public(candidate)

    def import_upstream(self, data):
        if set(data) - {'config', 'confirm', 'backend', 'fingerprint'}:
            raise config.invalid('import request')
        text, backend = data.get('config'), data.get('backend', 'auto')
        if backend not in config.BACKENDS:
            raise config.invalid('backend')
        spec, secrets = config.parse(text)
        fingerprint = hashlib.sha256((backend + '\n' + text).encode()).hexdigest()
        if data.get('confirm') is not True:
            return {'preview': {**spec, 'backend': backend}, 'fingerprint': fingerprint, 'imported': False}
        if data.get('fingerprint') != fingerprint:
            raise config.invalid('confirmation fingerprint')
        public = self.runtime.public_key(secrets['private_key'])
        if any(peer['public_key'] == public for peer in spec['peers']):
            raise config.invalid('local key matches upstream peer')
        encrypted = self.runtime.encrypt(secrets)
        with self.transaction() as db:
            row = self._insert(db, 'outbound_peer', None, {**spec, 'backend': backend},
                               spec['addresses'], spec['dns'], public, encrypted)
            for peer in spec['peers']:
                self._insert_peer(db, row['id'], peer)
            db.execute('INSERT INTO wg_import_sources VALUES (?,?,?)', (row['id'], fingerprint, self._now()))
            audit(db, self.network.now(), 'admin', 'wireguard.import', row['id'], {'role': row['role']})
            return {'interface': self._public(row), 'imported': True}

    def _insert_peer(self, db, interface_id, peer):
        peer_id = uuid4().hex
        db.execute('''INSERT INTO wg_peers (id,interface_id,device_id,lease_id,public_key,endpoint,
                    allowed_ips_json,keepalive_sec,idempotency_key,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)''',
                   (peer_id, interface_id, peer.get('device_id'), peer.get('lease_id'), peer['public_key'],
                    peer.get('endpoint'), json.dumps(peer['allowed_ips']), peer.get('keepalive', 0),
                    peer.get('idempotency_key'), self._now()))
        return peer_id

    def _spec(self, db, row, *, applied=False):
        spec = self._public(row)
        if applied and row['applied_revision'] is not None:
            revision = db.execute('SELECT spec_json FROM wg_config_revisions WHERE interface_id=? AND revision=?',
                                  (row['id'], row['applied_revision'])).fetchone()
            spec = json.loads(revision['spec_json'])
            spec['public_key'] = row['public_key']
        l3 = routing.enabled(self.runtime)
        gateways = {ipaddress.ip_interface(item).version: ipaddress.ip_interface(item) for item in spec['addresses']}
        spec['peers'] = []
        spec['leases'] = []
        by_key = {}
        rows = db.execute('''SELECT p.*, l.address, l.expires_at, l.state AS lease_state, d.status AS device_status
            FROM wg_peers p LEFT JOIN net_ip_leases l ON l.id=p.lease_id
            LEFT JOIN net_devices d ON d.id=p.device_id WHERE p.interface_id=?''', (row['id'],))
        for peer in rows:
            allowed = json.loads(peer['allowed_ips_json'])
            item = {'public_key': peer['public_key'], 'endpoint': peer['endpoint'],
                    'allowed_ips': allowed, 'keepalive': peer['keepalive_sec']}
            if peer['device_id']:
                if peer['device_status'] != 'active' or peer['lease_state'] != 'active':
                    continue
                ttl = int((parse_iso(peer['expires_at']) - self.network.now()).total_seconds()) if peer['expires_at'] else 2_592_000
                address = ipaddress.ip_address(peer['address'])
                gateway = gateways.get(address.version)
                if ttl <= 0 or not gateway or address not in gateway.network or address == gateway.ip:
                    continue
                spec['leases'].append({**item, 'device_id': peer['device_id'], 'lease_id': peer['lease_id'], 'address': str(address),
                                       'gateway': str(gateway.ip), 'ttl': ttl})
            if peer['public_key'] in by_key:
                by_key[peer['public_key']]['allowed_ips'] += allowed
            else:
                by_key[peer['public_key']] = item
                spec['peers'].append(item)
        if spec['role'] == 'outbound_peer':
            usable = routing.outbound(spec) if l3 else None
            spec['addresses'] = [usable[0] + '/32'] if usable else []
        elif l3 and spec['leases']:
            spec['routes'] = self._routes(db, spec)
        return spec

    def _routes(self, db, spec):
        from router.network.policy_engine import _active, _selected_node
        from router.network.egress_registry import EVIDENCE_TTL, _load_nodes

        now = self.network.now()
        result = []
        exits = {}
        nodes = _load_nodes(db, now)
        for lease in spec['leases']:
            if ':' in lease['address']:
                continue
            try:
                _, rules = _active(db, lease['device_id'])
                if rules['route_mode'] != 'router_gateway' or rules.get('require_ipv6'):
                    continue
                if rules.get('virtual_lease_id') not in (None, lease['lease_id']):
                    continue
                node = _selected_node(db, rules, now, nodes)
                if node['kind'] != 'wireguard_peer' or node['ip_family'] != 'ipv4':
                    continue
                upstream_id = node['upstream_ref']
                if upstream_id not in exits:
                    row = self._find(db, upstream_id)
                    exit_spec = self._spec(db, row, applied=True)
                    usable = routing.outbound(exit_spec)
                    link = self.runtime._owned(exit_spec) if row['desired_state'] == 'running' else None
                    exits[upstream_id] = (exit_spec, usable) if link and 'UP' in link.get('flags', []) and usable else None
                if not exits[upstream_id]:
                    continue
                exit_spec, (source, resolver) = exits[upstream_id]
                remaining = (min(parse_iso(rules['expires_at']), parse_iso(node['probed_at']) + EVIDENCE_TTL) - now)
                seconds = min(lease['ttl'], int(remaining.total_seconds()))
                if seconds > 0:
                    result.append((lease['address'], lease['gateway'], seconds, exit_spec['name'],
                                   routing.mark(exit_spec), source, resolver, node['udp_ok'],
                                   min(spec['mtu'], exit_spec['mtu'], 1420) - 40))
            except NetError:
                continue
        return result

    def reconcile(self, db, device_id=None, *, require_route=False):
        if not routing.enabled(self.runtime):
            return False
        rows = list(db.execute("""SELECT * FROM wg_interfaces WHERE role='inbound_gateway'
            AND desired_state='running' AND applied_revision IS NOT NULL"""))
        updated = False
        batches = []
        for row in rows:
            if device_id and not db.execute('SELECT 1 FROM wg_peers WHERE interface_id=? AND device_id=?',
                                           (row['id'], device_id)).fetchone():
                continue
            spec = self._spec(db, row, applied=True)
            if self.runtime._owned(spec):
                batches.append(spec)
                addresses = {peer['address'] for peer in spec['leases'] if peer['device_id'] == device_id}
                updated |= any(route[0] in addresses for route in spec.get('routes', ()))
        if require_route and not updated:
            raise NetError('WG_INTERFACE_NOT_READY', 'An active IPv4 WireGuard peer and verified WireGuard exit are required', 409)
        if batches:
            self.runtime.reconcile_rules(batches)
        return updated

    def probe_egress(self, upstream_id):
        if not routing.enabled(self.runtime):
            raise NetError('UPSTREAM_UNSUPPORTED', 'WireGuard routed egress verification is unavailable', 409)
        with self.store.connect() as db:
            row = self._find(db, upstream_id)
            spec = self._spec(db, row, applied=True)
            if row['desired_state'] != 'running' or self.runtime.status(spec)['state'] != 'running':
                raise NetError('WG_INTERFACE_NOT_READY', 'Start the WireGuard outbound first', 409)
        return self.runtime.probe(spec, self.network.quality.target, self.network.quality.udp_target)

    def refresh_egress(self):
        if not routing.enabled(self.runtime) or not self.network.quality.target:
            return
        from router.network.egress_registry import probe
        from router.network.policy_engine import switch_gateway

        now = time.monotonic()
        with self.store.connect() as db:
            candidates = [row['id'] for row in db.execute("""SELECT n.id FROM net_egress_nodes n
                JOIN wg_interfaces w ON w.id=n.upstream_ref
                WHERE n.kind='wireguard_peer' AND w.desired_state='running' ORDER BY n.id""")]
        if not candidates:
            return
        node_id = min(candidates, key=lambda item: self._probe_due.get(item, 0))
        if now < self._probe_due.get(node_id, 0):
            return
        self._probe_due[node_id] = now + 40
        try:
            observed = probe(self.network, 'monitor', node_id)
            if observed['status'] == 'verified' or not self.network.quality.config()['auto_switch_enabled']:
                return
            with self.store.connect() as db:
                devices = [dict(row) for row in db.execute("""SELECT subject_id AS id, revision, rules_json
                    FROM net_route_policies WHERE scope='device' AND status='active'""")]
            for device in devices:
                rules = json.loads(device['rules_json'])
                if (rules['route_mode'] == 'router_gateway' and rules.get('node_id') == node_id
                        and rules['fallback'] in ('same_region', 'allow_other_region')):
                    try:
                        switch_gateway(self.network, device['id'], device['revision'], automatic=True)
                    except NetError:
                        continue
        except NetError as exc:
            if exc.code not in ('WG_INTERFACE_NOT_READY', 'EGRESS_UNAVAILABLE'):
                LOGGER.warning('K7 egress verification reported %s', exc.code)

    def policy_dataplane(self, device_id):
        if not routing.enabled(self.runtime):
            return 'inactive'
        try:
            config = self.client_config({'id': device_id})
            return config['forwarding']
        except NetError:
            return 'inactive'

    def _observe(self, row):
        try:
            return self.runtime.status(row)
        except NetError as exc:
            return {'state': 'degraded', 'backend': None, 'port': None, 'peers': {}, 'reason': exc.code}

    def interfaces(self):
        with self.store.connect() as db:
            rows = db.execute('SELECT * FROM wg_interfaces ORDER BY created_at, id').fetchall()
        output = []
        for row in rows:
            state = self._observe(row)
            state.pop('peers')
            if row['desired_state'] == 'disabled' and state['state'] in ('stopped', 'unknown'):
                state['state'] = 'disabled'
            output.append({**self._public(row), 'actual_state': state['state'], 'runtime': state})
        return {'interfaces': output}

    def lifecycle(self, interface_id, action, data, actor='admin'):
        if data != {'confirm': True}:
            raise config.invalid('confirmation')
        with self.transaction() as db:
            row = self._find(db, interface_id)
            spec = self._spec(db, row)
            if action == 'stop':
                self.runtime.stop(spec)
                db.execute("UPDATE wg_interfaces SET desired_state='stopped',applied_revision=NULL WHERE id=?",
                           (interface_id,))
                state = {'state': 'stopped'}
            else:
                previous = self._spec(db, row, applied=True)
                if self.runtime.capabilities()['management_only']:
                    raise NetError('WIREGUARD_UNSUPPORTED', 'WireGuard isolated runtime is unavailable', 409)
                encrypted = row['encrypted_keys']
                if encrypted is None:
                    public, encrypted = self.runtime.generate()
                    previous['public_key'] = spec['public_key'] = public
                prior_state = self._observe(row)['state']
                replacing = prior_state in ('running', 'degraded')
                in_place = (action == 'apply' and prior_state == 'running' and row['applied_revision'] is not None
                            and all(spec[field] == previous[field] for field in ('listen_port', 'addresses', 'backend')))
                if replacing and not in_place:
                    self.runtime.stop(previous)
                try:
                    operation = self.runtime.reconfigure if in_place else self.runtime.start
                    state = operation(spec, encrypted)
                except NetError:
                    if replacing and row['applied_revision'] is not None:
                        try:
                            operation(previous, encrypted)
                        except NetError:
                            self.runtime.stop(previous)
                            raise NetError('CONFIG_APPLY_FAILED', 'WireGuard apply and rollback both failed', 409) from None
                    raise
                db.execute("""UPDATE wg_interfaces SET encrypted_keys=?,public_key=?,desired_state='running',
                              applied_revision=revision WHERE id=?""",
                           (encrypted, spec['public_key'], interface_id))
            audit(db, self.network.now(), actor, 'wireguard.' + action, interface_id,
                  {'revision': row['revision'], 'state': state['state']})
            return {key: value for key, value in state.items() if key != 'peers'}

    def recover(self):
        if not self.runtime._isolated():
            return
        with self.store.connect() as db:
            ids = [item['id'] for item in db.execute('SELECT id FROM wg_interfaces')]
        for interface_id in ids:
            try:
                with self.transaction() as db:
                    row = self._find(db, interface_id)
                    spec = self._spec(db, row, applied=True)
                    state = self.runtime.status(spec)['state']
                    if row['desired_state'] != 'running' or not row['encrypted_keys']:
                        if state != 'stopped':
                            self.runtime.stop(spec)
                        continue
                    if state == 'running':
                        self._sync(db, row)
                    else:
                        if state != 'stopped':
                            self.runtime.stop(spec)
                        self.runtime.start(spec, row['encrypted_keys'])
            except NetError as exc:
                LOGGER.warning('K7 recovery for %s reported %s', interface_id, exc.code)
        with self.transaction() as db:
            self.reconcile(db)

    def delete(self, interface_id, data):
        if data != {'confirm': True}:
            raise config.invalid('confirmation')
        with self.transaction() as db:
            row = self._find(db, interface_id)
            if row['desired_state'] == 'running':
                raise NetError('WG_INTERFACE_NOT_READY', 'Stop this WireGuard interface before deleting it', 409)
            egress_ids = {item['id'] for item in db.execute(
                "SELECT id FROM net_egress_nodes WHERE kind='wireguard_peer' AND upstream_ref=?", (interface_id,))}
            if egress_ids and any(egress_ids.intersection(json.loads(pool['node_ids']))
                                  for pool in db.execute('SELECT node_ids FROM net_egress_pools')):
                raise NetError('WG_ROUTE_CONFLICT', 'Remove the interface from its egress pools before deleting it', 409)
            if self.runtime._isolated():
                self.runtime.stop(row)
            for table in ('wg_runtime_snapshots', 'wg_peers', 'wg_import_sources', 'wg_config_revisions'):
                db.execute(f'DELETE FROM {table} WHERE interface_id=?', (interface_id,))
            db.execute('DELETE FROM wg_interfaces WHERE id=?', (interface_id,))
            db.executemany('DELETE FROM net_egress_probes WHERE node_id=?', ((item,) for item in egress_ids))
            db.executemany('DELETE FROM net_egress_nodes WHERE id=?', ((item,) for item in egress_ids))
            audit(db, self.network.now(), 'admin', 'wireguard.delete', interface_id, {})
        return {'deleted': True}

    def peers(self, device_id=None):
        with self.transaction() as db:
            params = () if device_id is None else (device_id,)
            rows = db.execute('SELECT * FROM wg_peers' + (' WHERE device_id=?' if params else ''), params).fetchall()
            observations = {item: self._observe(self._find(db, item)) for item in {row['interface_id'] for row in rows}}
            result = []
            for row in rows:
                sample = observations[row['interface_id']]['peers'].get(row['public_key'])
                item = {key: row[key] for key in ('id', 'interface_id', 'device_id', 'lease_id', 'public_key')}
                item.update(allowed_ips=json.loads(row['allowed_ips_json']), observed=sample)
                if sample:
                    db.execute('''INSERT INTO wg_runtime_snapshots VALUES (?,?,?,?,?,?)
                        ON CONFLICT(peer_id) DO UPDATE SET observed_at=excluded.observed_at,
                        last_handshake_at=excluded.last_handshake_at,rx_bytes=excluded.rx_bytes,tx_bytes=excluded.tx_bytes''',
                               (row['interface_id'], row['id'], self._now(), sample['last_handshake_at'],
                                sample['rx_bytes'], sample['tx_bytes']))
                result.append(item)
        return {'peers': result}

    def register(self, device, data):
        if set(data) != {'wg_public_key', 'lease_id', 'idempotency_key', 'policy_revision'}:
            raise config.invalid('peer request')
        public = config.key(data['wg_public_key'], 'wg_public_key')
        lease_id, idem, revision = data['lease_id'], data['idempotency_key'], data['policy_revision']
        if (not isinstance(lease_id, str) or not isinstance(idem, str) or
                not re.fullmatch(r'[a-zA-Z0-9_-]{8,96}', idem) or type(revision) is not int):
            raise config.invalid('lease, idempotency key or revision')
        with self.transaction() as db:
            current = db.execute('SELECT * FROM net_devices WHERE id=?', (device['id'],)).fetchone()
            if not current or current['status'] != 'active':
                raise NetError('DEVICE_REVOKED', 'Device credential has been revoked', 403)
            if (current['assignment_kind'] != 'l3_tunnel' or 'wireguard' not in json.loads(current['features_json'])
                    or current['public_key'] == public):
                raise NetError('CAPABILITY_UNSUPPORTED', 'A separate WireGuard public key and tunnel capability are required', 409)
            active = db.execute("""SELECT revision FROM net_route_policies WHERE scope='device' AND subject_id=?
                                AND status='active' ORDER BY revision DESC LIMIT 1""", (device['id'],)).fetchone()
            if not active or active['revision'] != revision:
                raise NetError('POLICY_STALE', 'Device policy revision has changed', 409)
            lease = db.execute('SELECT * FROM net_ip_leases WHERE id=? AND device_id=? AND state=\'active\'',
                               (lease_id, device['id'])).fetchone()
            if not lease or (lease['expires_at'] and lease['expires_at'] <= self._now()):
                raise NetError('WG_PEER_CONFLICT', 'An active lease owned by this device is required', 409)
            row = db.execute("SELECT * FROM wg_interfaces WHERE network_id=? AND role='inbound_gateway'",
                             (lease['network_id'],)).fetchone()
            if not row:
                raise NetError('WG_INTERFACE_NOT_READY', 'No WireGuard interface is assigned to this lease', 409)
            prior = db.execute('SELECT * FROM wg_peers WHERE lease_id=? OR (device_id=? AND idempotency_key=?)',
                               (lease_id, device['id'], idem)).fetchall()
            if prior:
                if len(prior) == 1 and (prior[0]['lease_id'], prior[0]['public_key'], prior[0]['idempotency_key']) == (lease_id, public, idem):
                    return {'id': prior[0]['id'], 'lease_id': lease_id}
                raise NetError('WG_PEER_CONFLICT', 'Lease or idempotency key already has a different peer', 409)
            if db.execute('SELECT 1 FROM wg_peers WHERE interface_id=? AND public_key=? AND device_id<>?',
                          (row['id'], public, device['id'])).fetchone() or row['public_key'] == public:
                raise NetError('WG_PEER_CONFLICT', 'WireGuard key is already assigned', 409)
            address = ipaddress.ip_address(lease['address'])
            addresses = json.loads(row['addresses_json'])
            if not any(address in ipaddress.ip_interface(item).network and address != ipaddress.ip_interface(item).ip
                       for item in addresses):
                raise NetError('WG_PEER_CONFLICT', 'Lease is outside the interface networks', 409)
            allowed = f'{address}/{address.max_prefixlen}'
            peer_id = self._insert_peer(db, row['id'], {'device_id': device['id'], 'lease_id': lease_id,
                                        'public_key': public, 'allowed_ips': [allowed], 'idempotency_key': idem})
            self._sync(db, row)
            audit(db, self.network.now(), device['id'], 'wireguard.peer.register', peer_id, {'lease_id': lease_id})
            return {'id': peer_id, 'lease_id': lease_id}

    def _sync(self, db, row):
        if row['desired_state'] != 'running':
            return
        try:
            self.runtime.sync(self._spec(db, row, applied=True), row['encrypted_keys'])
        except NetError:
            # Revocation must either remove the peer or take down the interface.
            self.runtime.stop(row)
            db.execute("UPDATE wg_interfaces SET desired_state='stopped',applied_revision=NULL WHERE id=?",
                       (row['id'],))

    def revoke_bound(self, db, *, device_id=None, lease_id=None, actor):
        column, value = ('lease_id', lease_id) if lease_id is not None else ('device_id', device_id)
        rows = db.execute(f'SELECT id,interface_id FROM wg_peers WHERE {column}=?', (value,)).fetchall()
        db.executemany('DELETE FROM wg_runtime_snapshots WHERE peer_id=?', ((row['id'],) for row in rows))
        db.execute(f'DELETE FROM wg_peers WHERE {column}=?', (value,))
        for interface_id in {row['interface_id'] for row in rows}:
            self._sync(db, self._find(db, interface_id))
        if rows:
            audit(db, self.network.now(), actor, 'wireguard.peer.revoke', value, {'count': len(rows)})
        return {'revoked': len(rows)}

    def revoke(self, *, device_id=None, lease_id=None, actor):
        with self.transaction() as db:
            return self.revoke_bound(db, device_id=device_id, lease_id=lease_id, actor=actor)

    def client_config(self, device):
        configs = []
        with self.store.connect() as db:
            ids = db.execute('SELECT DISTINCT interface_id FROM wg_peers WHERE device_id=?', (device['id'],)).fetchall()
            for item in ids:
                row = self._find(db, item['interface_id'])
                if row['desired_state'] != 'running' or row['applied_revision'] is None:
                    continue
                runtime = self._observe(row)
                if runtime['state'] != 'running':
                    continue
                spec = self._spec(db, row, applied=True)
                peers = [peer for peer in spec['leases'] if peer['device_id'] == device['id']
                         and peer['public_key'] in runtime['peers']]
                for public_key in sorted({peer['public_key'] for peer in peers}):
                    matching = [peer for peer in peers if peer['public_key'] == public_key]
                    from router.network.policy_engine import _active
                    _, policy = _active(db, device['id'])
                    selected_lease = policy.get('virtual_lease_id')
                    gateway = (routing.enabled(self.runtime) and policy['route_mode'] == 'router_gateway'
                               and (not selected_lease or any(peer['lease_id'] == selected_lease for peer in matching)))
                    routed = any(route[0] in {peer['address'] for peer in matching}
                                 for route in spec.get('routes', ()))
                    allowed = [str(ipaddress.ip_network(f"{peer['gateway']}/{ipaddress.ip_address(peer['gateway']).max_prefixlen}"))
                               for peer in matching]
                    dns = [peer['gateway'] for peer in matching if ':' not in peer['gateway']] if gateway else []
                    if gateway:
                        allowed = ['0.0.0.0/0', '::/0']
                    configs.append({
                        'revision': row['applied_revision'], 'lease_id': matching[0]['lease_id'],
                        'lease_ids': [peer['lease_id'] for peer in matching],
                        'scope': 'policy_gateway' if gateway else 'gateway_reachability_only',
                        'forwarding': 'configured' if routed else 'inactive',
                        'interface': {'address': [peer['allowed_ips'][0] for peer in matching], 'mtu': spec['mtu'], 'dns': dns},
                        'peer': {'public_key': spec['public_key'], 'endpoint': spec['endpoint'],
                                 'allowed_ips': allowed, 'persistent_keepalive': 25},
                    })
        if not configs:
            raise NetError('WG_INTERFACE_NOT_READY', 'No running WireGuard peer for this device', 409)
        configs.sort(key=lambda item: item['scope'] != 'policy_gateway')
        return {'schema_version': 'HW-NET-1', 'protocol': 'wireguard', 'device_id': device['id'],
                **configs[0], 'configs': configs,
                'security': {'block_ipv6_if_unsupported': True, 'allow_direct_fallback': False}}
