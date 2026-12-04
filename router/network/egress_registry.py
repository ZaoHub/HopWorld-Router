"""Egress nodes and pools. Node credentials stay in the existing upstream tables."""

import json
import re
import time
import uuid
from datetime import timedelta

from router.network.egress_probe import builtin, checked_endpoint, classify, local_addresses
from router.network.errors import NetError, iso, parse_iso
from router.network.migrations import audit, immediate


KINDS = {'local_direct', 'remote_proxy', 'wireguard_peer', 'remote_gateway'}
MODES = {'block', 'same_region', 'allow_other_region'}
COUNTRY = re.compile(r'[A-Z]{2}')
COOLDOWN_SECONDS = 60
EVIDENCE_TTL = timedelta(minutes=3)


def add_node(network, actor, payload):
    kind = payload.get('kind')
    if not isinstance(kind, str) or kind not in KINDS:
        raise NetError('BAD_REQUEST', 'Egress kind is invalid', 400, False)
    country = _country(payload.get('country_code'))
    region = _label(payload.get('region', ''))
    city = _label(payload.get('city', ''))
    upstream = payload.get('upstream_ref', '')
    if not isinstance(upstream, str) or len(upstream) > 200:
        raise NetError('BAD_REQUEST', 'Upstream reference is invalid', 400, False)
    capabilities = _capabilities(payload.get('capabilities'))
    if kind not in ('local_direct', 'wireguard_peer'):
        checked_endpoint(network.store, upstream)
    elif kind == 'local_direct' and upstream:
        raise NetError('BAD_REQUEST', 'Direct egress does not take an upstream reference', 400, False)
    now = network.now()
    node_id = str(uuid.uuid4())
    with immediate(network.store) as db:
        if kind == 'wireguard_peer':
            interface = db.execute("SELECT id FROM wg_interfaces WHERE id=? AND role='outbound_peer'", (upstream,)).fetchone()
            if not interface:
                raise NetError('UPSTREAM_UNSUPPORTED', 'A saved WireGuard outbound interface is required', 400)
            if db.execute("SELECT 1 FROM net_egress_nodes WHERE kind='wireguard_peer' AND upstream_ref=?", (upstream,)).fetchone():
                raise NetError('WG_PEER_CONFLICT', 'WireGuard outbound interface is already registered', 409)
            capabilities = dict.fromkeys(capabilities, False)
        db.execute(
            'INSERT INTO net_egress_nodes(id, upstream_ref, kind, country_code, region, city, capabilities, '
            'status, credential_ref, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
            (node_id, upstream, kind, country, region, city, json.dumps(capabilities), 'unknown',
             f'upstream:{upstream}' if upstream and kind != 'wireguard_peer' else '', iso(now)),
        )
        if kind == 'wireguard_peer':
            db.execute('UPDATE wg_peers SET upstream_id=? WHERE interface_id=?', (node_id, upstream))
        audit(db, now, actor, 'egress.add', node_id, {'kind': kind, 'country_code': country})
    return _views(network)['nodes']


def save_pool(network, actor, payload):
    name = payload.get('name')
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 80:
        raise NetError('BAD_REQUEST', 'Pool name is invalid', 400, False)
    country = _country(payload.get('country_code'))
    mode = payload.get('failure_mode', 'block')
    if mode not in MODES:
        raise NetError('BAD_REQUEST', 'Failure mode is invalid', 400, False)
    if mode == 'allow_other_region' and payload.get('confirm') is not True:
        raise NetError('CONFIG_APPLY_FAILED', 'Cross-region failover requires explicit confirmation', 409, False)
    node_ids = payload.get('node_ids', [])
    if not isinstance(node_ids, list) or not all(isinstance(item, str) for item in node_ids):
        raise NetError('BAD_REQUEST', 'Egress node list is invalid', 400, False)
    now = network.now()
    with immediate(network.store) as db:
        nodes = _load_nodes(db, now)
        _check_members(nodes, node_ids, country, mode)
        pool_id = payload.get('id')
        if pool_id:
            if not isinstance(pool_id, str) or db.execute('SELECT 1 FROM net_egress_pools WHERE id=?', (pool_id,)).fetchone() is None:
                raise NetError('NOT_FOUND', 'Egress pool was not found', 404, False)
            db.execute(
                'UPDATE net_egress_pools SET name=?, country_code=?, node_ids=?, failure_mode=? WHERE id=?',
                (name.strip(), country, json.dumps(node_ids), mode, pool_id),
            )
        else:
            pool_id = str(uuid.uuid4())
            db.execute(
                'INSERT INTO net_egress_pools(id, name, country_code, node_ids, failure_mode) VALUES (?,?,?,?,?)',
                (pool_id, name.strip(), country, json.dumps(node_ids), mode),
            )
        audit(db, now, actor, 'egress.pool', pool_id, {'failure_mode': mode, 'country_code': country})
    return _views(network)


def probe(network, actor, node_id, device_id=None):
    if device_id:
        now_mono = time.monotonic()
        with network.lock:
            if now_mono < network.probe_next.get(device_id, 0):
                raise NetError('EGRESS_UNAVAILABLE', 'Egress probe is cooling down', 409, True)
            network.probe_next[device_id] = now_mono + 30
    if not network.probe_slots.acquire(blocking=False):
        raise NetError('EGRESS_UNAVAILABLE', 'Egress probe capacity is full', 409, True)
    try:
        with immediate(network.store) as db:
            row = db.execute('SELECT * FROM net_egress_nodes WHERE id=?', (node_id,)).fetchone()
            if row is None:
                raise NetError('NOT_FOUND', 'Egress node was not found', 404, False)
            node = dict(row)
            if device_id:
                from router.network.policy_engine import _active
                _, rules = _active(db, device_id)
                pool = db.execute('SELECT node_ids FROM net_egress_pools WHERE id=?',
                                  (rules.get('egress_pool_id'),)).fetchone()
                if (rules['route_mode'] != 'router_gateway' or pool is None
                        or node_id not in json.loads(pool['node_ids']) or node['country_code'] != rules['country_code']):
                    raise NetError('NOT_FOUND', 'Egress node was not found', 404, False)
        transport = network.probe_transport or builtin
        try:
            raw = None
            if node['kind'] == 'wireguard_peer':
                raw = network.wireguard.probe_egress(node['upstream_ref'])
            if transport is builtin and node['kind'] == 'remote_proxy':
                raw = network.quality.egress_evidence(node['upstream_ref'])
            if raw is None:
                raw = transport(network.store, node) if transport is builtin else transport(node)
        except NetError:
            raise
        except (OSError, ValueError, TypeError):
            raw = {'tcp_ok': False, 'udp_ok': False, 'reason': 'probe_failed'}
        measured = classify(node, raw, local_addresses())
        now = network.now()
        observed_at = raw.get('verified_at') or iso(now)
        if measured['status'] == 'verified' and parse_iso(observed_at) <= now - EVIDENCE_TTL:
            measured.update(status='unknown', tcp_ok=False, udp_ok=False, reason='stale_evidence')
        measured['verified_at'] = observed_at if measured['status'] == 'verified' else None
        with immediate(network.store) as db:
            if device_id is None:
                db.execute(
                    'INSERT INTO net_egress_probes(id, node_id, ts, observed_ip, ip_family, geo_source, country_code, '
                    'tcp_ok, udp_ok, rtt_ms, loss, reason, ip_type) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                    (str(uuid.uuid4()), node_id, observed_at, measured['observed_ip'], measured['ip_family'],
                     measured['geo_source'], measured['country_code'], int(measured['tcp_ok']), int(measured['udp_ok']),
                     measured['rtt_ms'], measured['loss'], measured['reason'], measured['ip_type']),
                )
                db.execute('UPDATE net_egress_nodes SET status=? WHERE id=?', (measured['status'], node_id))
                if node['kind'] == 'wireguard_peer':
                    network.wireguard.reconcile(db)
            audit(db, now, actor, 'egress.probe', node_id, {
                'status': measured['status'], 'reason': measured['reason'], 'evidence': _evidence(measured),
            })
        return measured
    finally:
        network.probe_slots.release()


def choose(network, pool, country, current_id, last_switch, require_udp, require_ipv6):
    now = network.now()
    with immediate(network.store) as db:
        nodes = _load_nodes(db, now)
    return choose_nodes(nodes, pool, country, current_id, last_switch, now, require_udp, require_ipv6)


def choose_nodes(nodes, pool, country, current_id, last_switch, now, require_udp, require_ipv6, *, pinned=False, ip_type=None):
    raw_ids = pool['node_ids']
    if isinstance(raw_ids, str):
        raw_ids = json.loads(raw_ids)
    member_ids = set(raw_ids)
    members = [node for node in nodes if node['id'] in member_ids]
    mode = pool['failure_mode']
    if pool['country_code'] != country:
        raise NetError('EGRESS_UNAVAILABLE', 'Selected pool does not match the requested country', 409, False)
    if mode != 'allow_other_region':
        members = [node for node in members if node['country_code'] == country]
    if any(node['kind'] != 'local_direct' for node in members):
        members = [node for node in members if node['kind'] != 'local_direct']
    if current_id:
        members = [node for node in members if node['kind'] != 'local_direct' or node['id'] == current_id]
    verified = [node for node in members if node['status'] == 'verified' and (not ip_type or node.get('ip_type') == ip_type)]
    if require_udp:
        verified = [node for node in verified if node['udp_ok']]
    if require_ipv6:
        verified = [node for node in verified if node['ip_family'] == 'ipv6']
    verified.sort(key=lambda node: (node['country_code'] != country, node['id']))
    if pinned:
        verified = [node for node in verified if node['id'] == current_id]
    elif mode == 'block':
        verified = [node for node in verified if node['id'] == current_id] if current_id else verified[:1]
    if not verified:
        raise NetError('EGRESS_UNAVAILABLE', 'Selected region has no verified reachable egress', 409, True)
    current = next((node for node in verified if node['id'] == current_id), None)
    if current is not None:
        return current
    if last_switch is not None and (now - last_switch).total_seconds() < COOLDOWN_SECONDS:
        raise NetError('EGRESS_UNAVAILABLE', 'Egress switch is cooling down', 409, True)
    return verified[0]


def regions(network):
    with immediate(network.store) as db:
        nodes = _load_nodes(db, network.now())
    grouped = {}
    for node in nodes:
        bucket = grouped.setdefault(node['country_code'], [])
        bucket.append(node)
    result = []
    for country, items in sorted(grouped.items()):
        verified = [node for node in items if node['status'] == 'verified']
        result.append({
            'country_code': country,
            'configured_count': len(items),
            'verified_count': len(verified),
            'capabilities': {
                'tcp': any(node['tcp_ok'] for node in verified),
                'udp': any(node['udp_ok'] for node in verified),
                'ipv4': any(node['ip_family'] == 'ipv4' for node in verified),
                'ipv6': any(node['ip_family'] == 'ipv6' for node in verified),
            },
            'evidence': '实测' if verified else '未知',
        })
    return {'regions': result}


def pools_for_device(network):
    return {'egress_pools': _views(network)['pools']}


def admin_view(network):
    view = _views(network)
    view['upstreams'] = _upstreams(network.store)
    view['wireguard_routing'] = network.wireguard.runtime.capabilities()['egress_routing']
    with network.store.connect() as db:
        interfaces = db.execute("SELECT id,name FROM wg_interfaces WHERE role='outbound_peer' ORDER BY name").fetchall()
    interface_names = {row['id']: row['name'] for row in interfaces}
    registered = {node['upstream_ref'] for node in view['nodes'] if node['kind'] == 'wireguard_peer'}
    view['upstreams'].extend({'id': ref, 'title': name, 'protocol': 'WireGuard', 'kind': 'wireguard_peer'}
                              for ref, name in interface_names.items() if ref not in registered)
    for node in view['nodes']:
        if node['kind'] == 'wireguard_peer':
            node['title'] = interface_names.get(node['upstream_ref'], '')
    return view


def _views(network):
    with immediate(network.store) as db:
        nodes = _load_nodes(db, network.now())
        pools = []
        for row in db.execute('SELECT * FROM net_egress_pools ORDER BY name'):
            item = dict(row)
            item['node_ids'] = json.loads(item['node_ids'])
            pools.append(item)
    return {'nodes': [_public_node(node) for node in nodes], 'pools': pools}


def _load_nodes(db, now):
    nodes = []
    for row in db.execute('SELECT * FROM net_egress_nodes ORDER BY created_at'):
        node = dict(row)
        node['configured_capabilities'] = json.loads(node['capabilities'])
        probe = db.execute(
            'SELECT * FROM net_egress_probes WHERE node_id=? ORDER BY rowid DESC LIMIT 1', (node['id'],),
        ).fetchone()
        if probe is not None:
            node.update({
                'observed_ip': probe['observed_ip'],
                'ip_family': probe['ip_family'],
                'ip_type': probe['ip_type'],
                'geo_source': probe['geo_source'],
                'tcp_ok': bool(probe['tcp_ok']),
                'udp_ok': bool(probe['udp_ok']),
                'reason': probe['reason'],
                'probed_at': probe['ts'],
            })
            if node['status'] == 'verified' and parse_iso(probe['ts']) <= now - EVIDENCE_TTL:
                node.update(status='unknown', tcp_ok=False, udp_ok=False, reason='stale_evidence')
        else:
            node.update(observed_ip=None, ip_family=None, geo_source='', tcp_ok=False, udp_ok=False,
                        reason='', probed_at=None)
        nodes.append(node)
    return nodes


def _public_node(node):
    evidence = '实测' if node['status'] == 'verified' else ('拒绝' if node['status'] == 'rejected' else '未知')
    return {
        'id': node['id'],
        'upstream_ref': node['upstream_ref'],
        'kind': node['kind'],
        'country_code': node['country_code'],
        'region': node['region'],
        'city': node['city'],
        'city_evidence': '配置' if node['city'] else '未知',
        'configured_capabilities': node['configured_capabilities'],
        'status': node['status'],
        'credential_ref': node['credential_ref'],
        'measured': {
            'observed_ip': node['observed_ip'],
            'ip_family': node['ip_family'],
            'ip_type': node.get('ip_type') if evidence == '实测' else None,
            'tcp_ok': node['tcp_ok'],
            'udp_ok': node['udp_ok'],
            'geo_source': node['geo_source'],
            'evidence': evidence,
            'reason': node['reason'],
            'ts': node['probed_at'],
        },
    }


def _check_members(nodes, node_ids, country, mode):
    found = {node['id']: node for node in nodes}
    if any(node_id not in found for node_id in node_ids):
        raise NetError('UPSTREAM_UNSUPPORTED', 'Egress pool references a missing node', 400, False)
    if mode != 'allow_other_region':
        for node_id in node_ids:
            if found[node_id]['country_code'] != country:
                raise NetError('EGRESS_UNAVAILABLE', 'Pool members must stay in the pool country', 409, False)


def _upstreams(store):
    try:
        rows = store.nodes()
    except (OSError, ValueError):
        return []
    return [{'id': row['id'], 'title': row.get('title') or row['id'], 'protocol': row.get('protocol') or ''}
            for row in rows]


def _capabilities(value):
    if value is None:
        value = {}
    if not isinstance(value, dict):
        raise NetError('BAD_REQUEST', 'Egress capabilities are invalid', 400, False)
    cleaned = {}
    for key in ('tcp', 'udp', 'ipv4', 'ipv6'):
        item = value.get(key, False)
        if not isinstance(item, bool):
            raise NetError('BAD_REQUEST', 'Egress capabilities are invalid', 400, False)
        cleaned[key] = item
    return cleaned


def _country(value):
    if not isinstance(value, str) or not COUNTRY.fullmatch(value):
        raise NetError('BAD_REQUEST', 'Country code must be ISO 3166-1 alpha-2', 400, False)
    return value


def _label(value):
    if not isinstance(value, str) or len(value) > 80:
        raise NetError('BAD_REQUEST', 'Region label is invalid', 400, False)
    return value


def _evidence(measured):
    if measured['status'] == 'verified':
        return '实测'
    if measured['status'] == 'rejected':
        return '拒绝'
    return '未知'
