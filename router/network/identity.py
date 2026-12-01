"""Device records and bearer tokens. Tokens are stored only as hashes."""

import hashlib
import hmac
import json
import secrets

from router.network.errors import AUTH_MESSAGE, NetError, iso, parse_iso
from router.network.migrations import immediate


FEATURES = (
    'l3_tunnel', 'proxy_only', 'tun', 'dns_guard', 'ipv6_route',
    'kill_switch', 'per_app_routing', 'wireguard', 'udp_transport',
)
TOKEN_PREFIX = 'hwn1.'
TOKEN_TTL = 12 * 3600
_DUMMY = hashlib.sha256(b'hopworld-net-dummy').hexdigest()


def negotiate(platform, features, mdm):
    if not isinstance(platform, str) or not platform.strip() or len(platform) > 40:
        raise NetError('CAPABILITY_UNSUPPORTED', 'Client platform is unsupported', 409, False)
    if not isinstance(features, list) or len(features) > 20 or not all(isinstance(item, str) for item in features):
        raise NetError('CAPABILITY_UNSUPPORTED', 'Client features are unsupported', 409, False)
    if not isinstance(mdm, bool):
        raise NetError('BAD_REQUEST', 'mdm must be a boolean', 400, False)
    granted = []
    for feature in features:
        if feature in FEATURES and feature not in granted:
            granted.append(feature)
    if platform.lower() == 'ios' and not mdm and 'per_app_routing' in granted:
        granted.remove('per_app_routing')
    if 'l3_tunnel' in granted:
        kind = 'l3_tunnel'
    elif 'proxy_only' in granted:
        kind = 'logical_identity'
    else:
        raise NetError('CAPABILITY_UNSUPPORTED', 'Client features are unsupported', 409, False)
    return platform.strip(), kind, granted


def required_features(device, route_mode):
    if route_mode != 'router_gateway':
        return []
    if device['assignment_kind'] == 'l3_tunnel':
        return ['l3_tunnel', 'dns_guard', 'kill_switch']
    return ['proxy_only', 'dns_guard']


def missing_features(device, route_mode):
    granted = device['features']
    return [feature for feature in required_features(device, route_mode) if feature not in granted]


def new_token():
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


def authenticate(network, token):
    if not isinstance(token, str) or not token.startswith(TOKEN_PREFIX) or len(token) > 200:
        hmac.compare_digest(_DUMMY, hashlib.sha256(b'').hexdigest())
        raise NetError('UNAUTHORIZED', AUTH_MESSAGE, 401, False)
    digest = hash_token(token)
    with immediate(network.store) as db:
        row = db.execute('SELECT * FROM net_devices WHERE token_hash=?', (digest,)).fetchone()
        if row is None or not hmac.compare_digest(row['token_hash'], digest):
            hmac.compare_digest(digest, _DUMMY)
            raise NetError('UNAUTHORIZED', AUTH_MESSAGE, 401, False)
        if row['status'] != 'active':
            raise NetError('DEVICE_REVOKED', 'Device credential has been revoked', 403, False)
        if parse_iso(row['token_expires_at']) <= network.now():
            raise NetError('UNAUTHORIZED', AUTH_MESSAGE, 401, False)
        seen = iso(network.now())
        db.execute('UPDATE net_devices SET last_seen_at=? WHERE id=?', (seen, row['id']))
    device = dict(row)
    device['last_seen_at'] = seen
    device['features'] = json.loads(device['features_json'])
    return device


DNS_REPORTS = {
    'unknown': '未知',
    'enforced': '客户端报告已执行',
    'failed': '客户端报告失败',
}


def heartbeat(network, device, payload):
    if not isinstance(payload, dict):
        raise NetError('BAD_REQUEST', 'Heartbeat is invalid', 400, False)
    report = payload.get('dns_guard', 'unknown')
    if report not in DNS_REPORTS:
        raise NetError('BAD_REQUEST', 'DNS report is invalid', 400, False)
    features = device['features']
    if 'features' in payload:
        _platform, _kind, features = negotiate(device['platform'], payload['features'], payload.get('mdm', False))
    os_version = payload.get('os_version', device.get('os_version', ''))
    app_version = payload.get('app_version', device.get('app_version', ''))
    if not isinstance(os_version, str) or not isinstance(app_version, str) or len(os_version) > 80 or len(app_version) > 80:
        raise NetError('BAD_REQUEST', 'Client version is invalid', 400, False)
    now = network.now()
    with immediate(network.store) as db:
        db.execute(
            'UPDATE net_devices SET features_json=?, os_version=?, app_version=?, dns_report=?, last_seen_at=? WHERE id=?',
            (json.dumps(features), os_version, app_version, DNS_REPORTS[report], iso(now), device['id']),
        )
    device = dict(device)
    device['features'] = features
    device['last_seen_at'] = iso(now)
    return {'ok': True, 'features': features, 'dns': DNS_REPORTS[report], 'evidence': '客户端报告'}


def public_view(device, lease=None):
    evidence = '逻辑身份' if device['assignment_kind'] == 'logical_identity' else ('配置' if lease else '未知')
    return {
        'device_id': device['id'],
        'name': device['name'],
        'platform': device['platform'],
        'status': device['status'],
        'online': device['status'] == 'active',
        'assignment_kind': device['assignment_kind'],
        'features': device['features'],
        'credential_version': device['credential_version'],
        'public_key': device['public_key'],
        'last_seen_at': device['last_seen_at'],
        'created_at': device['created_at'],
        'lease': None if lease is None else {
            'id': lease['id'],
            'address': lease['address'],
            'state': lease['state'],
            'expires_at': lease['expires_at'],
            'is_static': bool(lease['is_static']),
            'evidence': evidence,
        },
        'evidence': evidence,
    }
