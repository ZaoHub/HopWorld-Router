"""One-time pairing and device enrollment. Pairing codes are stored only as hashes."""

from datetime import timedelta
import hashlib
import hmac
import json
import secrets
import time
import uuid

from router.network.errors import NetError, PAIRING_MESSAGE, iso
from router.network.identity import TOKEN_TTL, hash_token, negotiate, new_token
from router.network.migrations import audit, immediate, pepper
from router.network.wireguard import routing


ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
DEFAULT_TTL = 300
DEFAULT_ATTEMPTS = 5
# shortcut: failed pairing counts live in this process, persist them if enroll is exposed beyond loopback.


def create_pairing(network, actor, ttl=DEFAULT_TTL, attempts=DEFAULT_ATTEMPTS):
    if type(ttl) is not int or not 30 <= ttl <= 900:
        raise NetError('BAD_REQUEST', 'Pairing lifetime is invalid', 400, False)
    if type(attempts) is not int or not 1 <= attempts <= 5:
        raise NetError('BAD_REQUEST', 'Pairing attempt limit is invalid', 400, False)
    code = ''.join(secrets.choice(ALPHABET) for _ in range(8))
    now = network.now()
    session_id = str(uuid.uuid4())
    with immediate(network.store) as db:
        digest = hmac.new(pepper(db), code.encode(), hashlib.sha256).hexdigest()
        db.execute(
            'INSERT INTO net_pairing_sessions(id, code_hash, expires_at, attempts_left, approved_by, consumed_at, created_at) '
            'VALUES (?,?,?,?,?,?,?)',
            (session_id, digest, iso(now + timedelta(seconds=ttl)), attempts, str(actor)[:120], None, iso(now)),
        )
        audit(db, now, actor, 'pairing.create', session_id, {'ttl_seconds': ttl, 'attempts': attempts})
    return {'id': session_id, 'code': code, 'expires_at': iso(now + timedelta(seconds=ttl)), 'attempts_left': attempts}


def enroll(network, payload, remote):
    if _blocked(network, remote):
        raise NetError('PAIRING_EXPIRED', PAIRING_MESSAGE, 410, False)
    if _contains_private(payload):
        _fail(network, remote)
        raise NetError('CAPABILITY_UNSUPPORTED', 'A private key must not be uploaded', 400, False)
    code = payload.get('pairing_code')
    if not isinstance(code, str) or not code or len(code) > 80:
        _fail(network, remote)
        raise NetError('PAIRING_EXPIRED', PAIRING_MESSAGE, 410, False)
    name = payload.get('name')
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 80:
        raise NetError('BAD_REQUEST', 'Device name is invalid', 400, False)
    public_key = payload.get('public_key')
    if not isinstance(public_key, str) or not 8 <= len(public_key) <= 1024 or 'PRIVATE' in public_key.upper():
        raise NetError('CAPABILITY_UNSUPPORTED', 'Device public key is invalid', 409, False)
    capabilities = payload.get('capabilities', payload)
    if not isinstance(capabilities, dict):
        raise NetError('BAD_REQUEST', 'Device capabilities are invalid', 400, False)
    platform, kind, features = negotiate(
        capabilities.get('platform'), capabilities.get('features'), payload.get('mdm', False),
    )
    text_field = _short_text(capabilities.get('os_version', ''), 'os_version')
    app_version = _short_text(capabilities.get('app_version', ''), 'app_version')
    now = network.now()
    token = new_token()
    token_expires_at = iso(now + timedelta(seconds=TOKEN_TTL))
    device_id = str(uuid.uuid4())
    policy_id = str(uuid.uuid4())
    with immediate(network.store) as db:
        digest = hmac.new(pepper(db), code.encode(), hashlib.sha256).hexdigest()
        session = db.execute('SELECT * FROM net_pairing_sessions WHERE code_hash=?', (digest,)).fetchone()
        pairing_id = payload.get('pairing_id')
        if session is None or not hmac.compare_digest(session['code_hash'], digest):
            if isinstance(pairing_id, str):
                _burn_session(db, pairing_id, now)
            _fail(network, remote)
            raise NetError('PAIRING_EXPIRED', PAIRING_MESSAGE, 410, False)
        if session['consumed_at'] or session['attempts_left'] <= 0 or session['expires_at'] <= iso(now):
            _fail(network, remote)
            raise NetError('PAIRING_EXPIRED', PAIRING_MESSAGE, 410, False)
        rules = {
            'policy_id': policy_id,
            'route_mode': 'client_direct',
            'country_code': None,
            'egress_pool_id': None,
            'node_id': None,
            'fallback': 'block',
            'last_switch_at': None,
            'allow_other_region': False,
            'issued_at': iso(now),
            'expires_at': iso(now + timedelta(hours=24)),
        }
        db.execute(
            'INSERT INTO net_devices(id, name, platform, os_version, app_version, public_key, features_json, '
            'credential_version, status, assignment_kind, token_hash, token_expires_at, last_seen_at, created_at) '
            'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            (device_id, name.strip(), platform, text_field, app_version, public_key, json.dumps(features),
             1, 'active', kind, hash_token(token), token_expires_at, iso(now), iso(now)),
        )
        db.execute(
            'INSERT INTO net_route_policies(id, scope, subject_id, revision, rules_json, status, updated_at) '
            "VALUES (?,?,?,?,?,'active',?)",
            (str(uuid.uuid4()), 'device', device_id, 1, json.dumps(rules), iso(now)),
        )
        db.execute(
            'UPDATE net_pairing_sessions SET consumed_at=?, attempts_left=0 WHERE id=?',
            (iso(now), session['id']),
        )
        audit(db, now, 'pairing', 'device.enroll', device_id, {'platform': platform, 'kind': kind})
    with network.lock:
        network.pairing_failures.pop(remote, None)
    from router.network.policy_engine import publish
    policy = publish(network, device_id)
    return {
        'device_id': device_id,
        'access_token': token,
        'expires_at': token_expires_at,
        'allowed_modes': ['client_direct', 'router_gateway']
        if {'wireguard', 'l3_tunnel', 'dns_guard', 'kill_switch'} <= set(features)
        and routing.enabled(network.wireguard.runtime) else ['client_direct'],
        'token': token,
        'token_expires_at': token_expires_at,
        'assignment_kind': kind,
        'features': features,
        'policy': policy,
    }


def rotate(network, device):
    now = network.now()
    token = new_token()
    with immediate(network.store) as db:
        version = device['credential_version'] + 1
        db.execute(
            'UPDATE net_devices SET token_hash=?, token_expires_at=?, credential_version=? WHERE id=? AND status=?',
            (hash_token(token), iso(now + timedelta(seconds=12 * 3600)), version, device['id'], 'active'),
        )
        audit(db, now, device['id'], 'device.rotate', device['id'], {'credential_version': version})
    return {
        'token': token,
        'token_expires_at': iso(now + timedelta(seconds=12 * 3600)),
        'credential_version': version,
    }


def revoke(network, device_id, actor):
    now = network.now()
    with immediate(network.store) as db:
        row = db.execute('SELECT * FROM net_devices WHERE id=?', (device_id,)).fetchone()
        if row is None:
            raise NetError('NOT_FOUND', 'Device was not found', 404, False)
        if row['status'] == 'active':
            network.wireguard.revoke_bound(db, device_id=device_id, actor=actor)
            db.execute("UPDATE net_devices SET status='revoked' WHERE id=?", (device_id,))
            from router.network import ipam
            ipam.release_device(db, device_id, now)
            from router.network.migrations import bump_device_policy
            bump_device_policy(db, device_id, now)
        audit(db, now, actor, 'device.revoke', device_id, {})
    return {'id': device_id, 'status': 'revoked'}


def _burn_session(db, pairing_id, now):
    row = db.execute('SELECT * FROM net_pairing_sessions WHERE id=?', (pairing_id,)).fetchone()
    if row is None or row['consumed_at']:
        return
    left = row['attempts_left'] - 1
    consumed = iso(now) if left <= 0 else None
    db.execute(
        'UPDATE net_pairing_sessions SET attempts_left=?, consumed_at=COALESCE(consumed_at, ?) WHERE id=?',
        (max(left, 0), consumed, pairing_id),
    )


def _contains_private(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in {'private_key', 'privatekey', 'secret_key'}:
                return True
            if _contains_private(item):
                return True
    elif isinstance(value, list):
        return any(_contains_private(item) for item in value)
    elif isinstance(value, str) and 'PRIVATE KEY' in value:
        return True
    return False


def _short_text(value, field):
    if not isinstance(value, str) or len(value) > 80:
        raise NetError('BAD_REQUEST', f'{field} is invalid', 400, False)
    return value


def _blocked(network, remote):
    now = time.monotonic()
    with network.lock:
        count, start = network.pairing_failures.get(remote, (0, now))
        return now - start <= 300 and count >= 5


def _fail(network, remote):
    now = time.monotonic()
    with network.lock:
        count, start = network.pairing_failures.get(remote, (0, now))
        if now - start > 300:
            count, start = 0, now
        network.pairing_failures[remote] = (count + 1, start)
