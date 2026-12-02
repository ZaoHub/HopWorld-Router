"""Build HW-NET-1 policy documents and publish monotonic revisions."""

from datetime import timedelta
import hashlib
import json

from router.network.egress_registry import _load_nodes, choose_nodes
from router.network.errors import NetError, iso, parse_iso
from router.network.identity import missing_features, required_features
from router.network import ipam
from router.network.migrations import audit, immediate
from router.network import policy_compiler


RANKS = {'block': 0, 'same_region': 1, 'allow_other_region': 2}
MODES = {'router_gateway', 'client_direct'}
FALLBACKS = set(RANKS)


def publish(network, device_id):
    with immediate(network.store) as db:
        now = network.now()
        ipam.sweep(db, now)
        document = _document(db, _load(db, device_id), now)
        policy_compiler.commit(network.directory, document)
    return document


def etag(document):
    raw = json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()
    return '"' + hashlib.sha256(raw).hexdigest()[:32] + '"'


def select(network, device, body, actor):
    if not isinstance(body, dict):
        raise NetError('BAD_REQUEST', 'Selection is invalid', 400, False)
    if body.get('allow_direct_fallback') is True:
        raise NetError('CONFIG_APPLY_FAILED', 'Direct fallback cannot be enabled', 409, False)
    if 'schema_version' in body and body['schema_version'] != 'HW-NET-1':
        raise NetError('CAPABILITY_UNSUPPORTED', 'Unknown schema version', 409, False)
    now = network.now()
    with immediate(network.store) as db:
        ipam.sweep(db, now)
        full = _load(db, device['id'])
        row, rules = _active(db, device['id'])
        if 'expected_revision' in body:
            revision = body['expected_revision']
            if type(revision) is not int:
                raise NetError('BAD_REQUEST', 'Expected revision is invalid', 400, False)
            if revision != row['revision']:
                raise NetError('POLICY_STALE', 'Policy revision is stale', 409, False)
        updated = _apply_rules(db, full, rules, body, now)
        if updated is rules:
            document = _document(db, full, now)
        else:
            updated = dict(updated)
            updated['issued_at'] = iso(now)
            updated['expires_at'] = iso(now + timedelta(hours=24))
            document = _assemble(db, full, updated, row['revision'] + 1, now)
            _replace(db, row, updated, now)
            audit(db, now, actor, 'policy.select', device['id'], {
                'revision': row['revision'] + 1,
                'route_mode': updated['route_mode'],
                'country_code': updated['country_code'],
                'selected_egress_id': updated['node_id'],
            })
        policy_compiler.commit(network.directory, document)
    return document


def rollback(network, device_id, actor):
    now = network.now()
    with immediate(network.store) as db:
        ipam.sweep(db, now)
        current, rules = _active(db, device_id)
        previous = db.execute(
            "SELECT * FROM net_route_policies WHERE scope='device' AND subject_id=? AND revision<? "
            'ORDER BY revision DESC LIMIT 1',
            (device_id, current['revision']),
        ).fetchone()
        if previous is None:
            raise NetError('CONFIG_APPLY_FAILED', 'No previous policy is available', 409, False)
        restored = json.loads(previous['rules_json'])
        restored['issued_at'] = iso(now)
        restored['expires_at'] = iso(now + timedelta(hours=24))
        full = _load(db, device_id)
        document = _assemble(db, full, restored, current['revision'] + 1, now)
        _replace(db, current, restored, now)
        audit(db, now, actor, 'policy.rollback', device_id, {'revision': current['revision'] + 1})
        policy_compiler.commit(network.directory, document)
    return document


def admin_view(network):
    with immediate(network.store) as db:
        now = network.now()
        ipam.sweep(db, now)
        devices = []
        for row in db.execute('SELECT * FROM net_devices ORDER BY created_at'):
            device = _load(db, row['id'])
            item = _monitor_row(db, device)
            try:
                item['policy'] = _document(db, device, now)
                item['error'] = None
            except NetError as exc:
                item['policy'] = None
                item['error'] = {'code': exc.code, 'message': exc.message, 'retryable': exc.retryable}
            devices.append(item)
    return {'devices': devices}


def monitor(network):
    return admin_view(network)


def _apply_rules(db, device, rules, body, now):
    route_mode = body.get('route_mode', rules['route_mode'])
    if not isinstance(route_mode, str) or route_mode not in MODES:
        raise NetError('BAD_REQUEST', 'route_mode is invalid', 400, False)
    fallback = body.get('fallback', rules['fallback'])
    if not isinstance(fallback, str) or fallback not in FALLBACKS:
        raise NetError('BAD_REQUEST', 'fallback is invalid', 400, False)
    country = body['country_code'] if 'country_code' in body else rules['country_code']
    pool_id = body['egress_pool_id'] if 'egress_pool_id' in body else rules['egress_pool_id']
    for flag in ('require_udp', 'require_ipv6'):
        if flag in body and not isinstance(body[flag], bool):
            raise NetError('BAD_REQUEST', f'{flag} is invalid', 400, False)
    updated = dict(rules)
    updated['route_mode'] = route_mode
    updated['fallback'] = fallback
    if route_mode == 'client_direct':
        updated['node_id'] = None
        updated['country_code'] = country if isinstance(country, str) else None
        updated['egress_pool_id'] = pool_id if isinstance(pool_id, str) else None
        return _unchanged(rules, updated)
    if not isinstance(country, str) or len(country) != 2 or not country.isalpha() or country != country.upper():
        raise NetError('BAD_REQUEST', 'Country code must be ISO 3166-1 alpha-2', 400, False)
    pool = _pool(db, pool_id)
    if RANKS[fallback] > RANKS[pool['failure_mode']]:
        raise NetError('CONFIG_APPLY_FAILED', 'Cross-region failover is not authorized', 409, False)
    if missing_features(device, route_mode):
        raise NetError('CAPABILITY_UNSUPPORTED', 'Client is missing required features', 409, False)
    same_selection = (rules['route_mode'] == 'router_gateway' and country == rules['country_code']
                      and pool_id == rules['egress_pool_id'])
    current_id = rules.get('node_id') if same_selection else None
    last = parse_iso(rules['last_switch_at']) if same_selection and rules.get('last_switch_at') else None
    for flag in ('require_udp', 'require_ipv6'):
        updated[flag] = body.get(flag, rules.get(flag, False))
    chosen = choose_nodes(
        _load_nodes(db, now), {**pool, 'failure_mode': fallback}, country, current_id, last, now,
        updated['require_udp'], updated['require_ipv6'],
    )
    updated['country_code'] = country
    updated['egress_pool_id'] = pool['id']
    updated['node_id'] = chosen['id']
    updated['allow_other_region'] = fallback == 'allow_other_region'
    if updated['allow_other_region'] and not same_selection and body.get('fallback') != fallback:
        raise NetError('CONFIG_APPLY_FAILED', 'Cross-region failover must be requested explicitly', 409, False)
    if chosen['id'] != rules.get('node_id'):
        updated['last_switch_at'] = iso(now)
    return _unchanged(rules, updated)


def _unchanged(rules, updated):
    keys = ('route_mode', 'country_code', 'egress_pool_id', 'node_id', 'fallback', 'last_switch_at', 'allow_other_region')
    capability_flags = ('require_udp', 'require_ipv6')
    if (all(updated.get(key) == rules.get(key) for key in keys)
            and all(updated.get(flag, False) == rules.get(flag, False) for flag in capability_flags)):
        return rules
    return updated


def _selected_node(db, rules, now):
    pool = _pool(db, rules.get('egress_pool_id'))
    if RANKS[rules['fallback']] > RANKS[pool['failure_mode']]:
        raise NetError('EGRESS_UNAVAILABLE', 'Selected pool no longer authorizes the policy fallback mode', 409, True)
    return choose_nodes(
        _load_nodes(db, now), {**pool, 'failure_mode': rules['fallback']}, rules.get('country_code'),
        rules.get('node_id'), None, now, rules.get('require_udp', False), rules.get('require_ipv6', False), pinned=True,
    )


def _document(db, device, now):
    row, rules = _active(db, device['id'])
    return _assemble(db, device, rules, row['revision'], now)


def _assemble(db, device, rules, revision, now):
    route_mode = rules['route_mode']
    leases = _leases(db, device['id'])
    v4 = next((item for item in leases if ':' not in item['address']), None)
    v6 = next((item for item in leases if ':' in item['address']
               and (v4 is None or item['network_id'] == v4['network_id'])), None)
    if route_mode == 'router_gateway':
        if missing_features(device, route_mode):
            raise NetError('CAPABILITY_UNSUPPORTED', 'Client is missing required features', 409, False)
        _selected_node(db, rules, now)
        parent = _gateway_network(db, v4 or v6)
        if parent is None or not parent['gateway4']:
            raise NetError('DNS_GUARD_FAILED', 'Gateway DNS resolver is missing', 409, False)
        if device['assignment_kind'] == 'logical_identity':
            assignment = {'kind': 'logical_identity', 'network_id': None, 'ipv4': None, 'ipv6': None, 'gateway_ipv4': None}
        else:
            assignment = {
                'kind': 'l3_tunnel',
                'network_id': parent['id'] if (v4 or v6) else None,
                'ipv4': f"{v4['address']}/32" if v4 else None,
                'ipv6': f"{v6['address']}/128" if v6 else None,
                'gateway_ipv4': parent['gateway4'],
            }
        dns = {'mode': 'tunnel_only', 'resolvers': [parent['gateway4']], 'block_outside_tunnel': True}
        security = {
            'kill_switch': True,
            'block_ipv6_if_unsupported': True,
            'allow_direct_fallback': False,
        }
        required = required_features(device, route_mode)
    else:
        if device['assignment_kind'] == 'logical_identity':
            assignment = {'kind': 'logical_identity', 'network_id': None, 'ipv4': None, 'ipv6': None, 'gateway_ipv4': None}
        else:
            assignment = {'kind': 'l3_tunnel', 'network_id': None, 'ipv4': None, 'ipv6': None, 'gateway_ipv4': None}
        dns = {'mode': 'passthrough', 'resolvers': [], 'block_outside_tunnel': False}
        security = {'kill_switch': False, 'block_ipv6_if_unsupported': False, 'allow_direct_fallback': False}
        required = []
    return {
        'schema_version': 'HW-NET-1',
        'policy_id': rules['policy_id'],
        'revision': revision,
        'issued_at': rules['issued_at'],
        'expires_at': rules['expires_at'],
        'device_id': device['id'],
        'route_mode': route_mode,
        'assignment': assignment,
        'selection': {
            'country_code': rules.get('country_code'),
            'egress_pool_id': rules.get('egress_pool_id'),
            'node_id': rules.get('node_id'),
        },
        'fallback': rules['fallback'],
        'dns': dns,
        'security': security,
        'required_features': required,
    }


def _monitor_row(db, device):
    leases = _leases(db, device['id'])
    address = leases[0]['address'] if leases else None
    if device['assignment_kind'] == 'logical_identity':
        address_evidence = '逻辑身份'
        address = None
    elif address:
        address_evidence = '配置'
    else:
        address_evidence = '未知'
    _row, rules = _active(db, device['id'])
    country = rules.get('country_code')
    egress = {'observed_ip': None, 'country_code': country, 'evidence': '配置' if country else '未知'}
    return {
        'id': device['id'],
        'name': device['name'],
        'platform': device['platform'],
        'status': device['status'],
        'assignment_kind': device['assignment_kind'],
        'address': address,
        'address_evidence': address_evidence,
        'egress': egress,
        'dns': device.get('dns_report') or '未知',
        'last_seen_at': device['last_seen_at'],
        'route_mode': rules['route_mode'],
        'revision': _row['revision'],
    }


def _replace(db, current, rules, now):
    db.execute("UPDATE net_route_policies SET status='superseded' WHERE id=?", (current['id'],))
    import uuid
    db.execute(
        'INSERT INTO net_route_policies(id, scope, subject_id, revision, rules_json, status, updated_at) '
        "VALUES (?,?,?,?,?,'active',?)",
        (str(uuid.uuid4()), 'device', current['subject_id'], current['revision'] + 1,
         json.dumps(rules, ensure_ascii=False), iso(now)),
    )


def _active(db, device_id):
    row = db.execute(
        "SELECT * FROM net_route_policies WHERE scope='device' AND subject_id=? AND status='active' "
        'ORDER BY revision DESC LIMIT 1',
        (device_id,),
    ).fetchone()
    if row is None:
        raise NetError('CONFIG_APPLY_FAILED', 'Device policy is missing', 409, False)
    return row, json.loads(row['rules_json'])


def _load(db, device_id):
    row = db.execute('SELECT * FROM net_devices WHERE id=?', (device_id,)).fetchone()
    if row is None:
        raise NetError('NOT_FOUND', 'Device was not found', 404, False)
    device = dict(row)
    device['features'] = json.loads(device['features_json'])
    return device


def _leases(db, device_id):
    return [
        dict(row) for row in db.execute(
            "SELECT * FROM net_ip_leases WHERE device_id=? AND state IN ('reserved','active','grace') ORDER BY created_at",
            (device_id,),
        )
    ]


def _gateway_network(db, lease):
    if lease is not None:
        return db.execute('SELECT * FROM net_virtual_networks WHERE id=?', (lease['network_id'],)).fetchone()
    return db.execute(
        "SELECT * FROM net_virtual_networks WHERE enabled=1 AND gateway4 IS NOT NULL ORDER BY created_at LIMIT 1",
    ).fetchone()


def _pool(db, pool_id):
    if not isinstance(pool_id, str):
        raise NetError('EGRESS_UNAVAILABLE', 'Selected region has no verified reachable egress', 409, True)
    row = db.execute('SELECT * FROM net_egress_pools WHERE id=?', (pool_id,)).fetchone()
    if row is None:
        raise NetError('EGRESS_UNAVAILABLE', 'Selected region has no verified reachable egress', 409, True)
    pool = dict(row)
    pool['node_ids'] = json.loads(pool['node_ids'])
    return pool
