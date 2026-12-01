"""Full reset of the local network subscription.

Rotates the dedicated export token and the client credentials of the local
node, restarts the affected cores, and only then marks the reset successful.
The same Idempotency-Key returns the original task. A crash resumes toward
the same generation and never reloads revoked credentials.
"""

import json
import re
import secrets
import sqlite3
import threading
import time
import uuid
from pathlib import Path

STATE_KEY = 'subscription_reset_state'
IDLE = 'IDLE'
SUCCEEDED = 'SUCCEEDED'
LOCKED = 'FAILED_LOCKED'
IN_PROGRESS = ('PREPARE', 'REVOKING', 'TERMINATING', 'APPLYING', 'VERIFYING')
_KEY = re.compile(r'[!-~]{1,128}')
_PROBE_FIELDS = ('uuid', 'short_id', 'public_key', 'port', 'dest', 'server_name', 'egress', 'egress_mode')

_mutex = threading.Lock()


def state(store):
    with store.connect() as db:
        row = db.execute('SELECT value FROM settings WHERE key=?', (STATE_KEY,)).fetchone()
    if not row:
        return {'phase': IDLE, 'generation': 0}
    try:
        return json.loads(row[0])
    except ValueError:
        return {'phase': LOCKED, 'generation': 0, 'error': 'state_corrupt'}


def _save(store, current, db=None):
    payload = (STATE_KEY, json.dumps(current))
    if db is not None:
        db.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)', payload)
        return
    with store.connect() as own:
        own.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)', payload)


def _public(current):
    view = {'ok': current.get('phase') == SUCCEEDED, 'phase': current.get('phase', IDLE)}
    for key in ('generation', 'operation_id'):
        if key in current:
            view[key] = current[key]
    return view


def publishing_blocked(store):
    """True while a reset is running or locked: the dedicated export stays closed."""
    phase = state(store).get('phase')
    return phase in IN_PROGRESS or phase == LOCKED


def _audit(store, current, result, detail=''):
    # Redacted by construction: only ids, generations, phase and a short code.
    entry = {'time': int(time.time()), 'operation_id': current.get('operation_id'),
             'generation': current.get('generation'), 'phase': current.get('phase'),
             'result': result, 'detail': str(detail)[:200]}
    with store.connect() as db:
        db.execute('CREATE TABLE IF NOT EXISTS subscription_reset_audit (id INTEGER PRIMARY KEY, entry TEXT NOT NULL)')
        db.execute('INSERT INTO subscription_reset_audit (entry) VALUES (?)', (json.dumps(entry),))


def _rotated_local(settings):
    updated = dict(settings)
    updated['uuid'] = str(uuid.uuid4())
    updated['short_id'] = secrets.token_hex(4)
    updated['hy2_password'] = secrets.token_urlsafe(18)
    updated['tuic_password'] = secrets.token_urlsafe(18)
    if updated.get('native_hysteria_password'):
        updated['native_hysteria_password'] = secrets.token_urlsafe(18)
    return updated


def _rotated_profile(profile):
    updated = dict(profile)
    updated['uuid'] = str(uuid.uuid4())
    updated['password'] = secrets.token_urlsafe(24)
    updated['tuic_password'] = secrets.token_urlsafe(24)
    updated['short_id'] = secrets.token_hex(4)
    return updated


def _secrets_of(local, profiles):
    values = {local.get(k) for k in ('uuid', 'short_id', 'hy2_password', 'tuic_password',
                                      'native_hysteria_password')}
    for profile in profiles.values():
        values.update(profile.get(k) for k in ('uuid', 'password', 'tuic_password', 'short_id'))
    return {value for value in values if isinstance(value, str) and len(value) >= 8}


def _probe_snapshot(settings):
    snap = {key: settings[key] for key in _PROBE_FIELDS if key in settings}
    if settings.get('proxy_pool'):
        snap['proxy_pool'] = True
    return snap


def full_reset(store, idempotency_key):
    if not isinstance(idempotency_key, str) or not _KEY.fullmatch(idempotency_key):
        raise ValueError('需要有效的 Idempotency-Key')
    if not _mutex.acquire(blocking=False):
        current = state(store)
        if current.get('phase') in IN_PROGRESS or current.get('phase') == LOCKED or current.get('idempotency_key') == idempotency_key:
            return _public(current)
        raise ValueError('订阅正在重置，请稍后查看结果')
    try:
        with store._local_lock:
            current = state(store)
            if current.get('idempotency_key') == idempotency_key and current.get('phase') == SUCCEEDED:
                return _public(current)
            if current.get('phase') in IN_PROGRESS or current.get('phase') == LOCKED:
                return _converge(store, current)
            local = store.local_node_settings()
            profiles = store.independent_profiles()
            current = {
                'phase': 'TERMINATING', 'operation_id': secrets.token_hex(8),
                'idempotency_key': idempotency_key,
                'generation': int(current.get('generation', 0)) + 1, 'started': int(time.time()),
                'revoked': sorted(_secrets_of(local, profiles)), 'revoked_local': _probe_snapshot(local),
            }
            new_local = _rotated_local(local)
            new_profiles = {key: _rotated_profile(value) for key, value in profiles.items()}
            # One transaction: the dedicated token and every old credential are revoked together.
            with store.connect() as db:
                db.execute('UPDATE settings SET value=? WHERE key=?', (secrets.token_urlsafe(32), 'local_export_token'))
                db.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)',
                           (store_key('LOCAL_NODE_KEY'), json.dumps(new_local, ensure_ascii=False)))
                if profiles:
                    db.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)',
                               (store_key('CORE_PROFILES_KEY'), json.dumps(new_profiles)))
                _save(store, current, db)
            _audit(store, current, 'revoked')
            return _converge(store, current)
    finally:
        _mutex.release()


def store_key(name):
    from router import server
    return getattr(server, name)


def _apply_runtime(store):
    local = store.local_node_settings()
    profiles = store.independent_profiles()
    if local.get('enabled') and not profiles.get('xray-core', {}).get('enabled'):
        store.xray.apply(local)
        store._start_quic(local)
    for profile_id, profile in profiles.items():
        if profile.get('enabled'):
            store._apply_independent_profile(profile_id, profile)


def _text(path):
    try:
        return Path(path).read_text(encoding='utf-8')
    except OSError:
        return None


def _listener_ready(service, settings):
    from router.reset_verifier import _Failure, _endpoint, check_local_probe
    try:
        check_local_probe(service, settings)
        _endpoint(service, settings)
    except _Failure:
        return False
    return True


def _begin_session_proof(store, current):
    """Open a live proof when the running listener is the local VLESS/REALITY probe.

    shortcut: any other protocol or kernel has no session prover yet, so reset
    still finishes after the config text check. Upgrade when that kernel can
    prove an established session died.
    """
    before = current.get('revoked_local') or {}
    local = store.local_node_settings()
    if not before or not local.get('enabled') or store.independent_profiles().get('xray-core', {}).get('enabled'):
        return None
    service = store.xray
    old_uuid = before.get('uuid')
    if not isinstance(old_uuid, str):
        return None
    from router.reset_verifier import established_session, verify_forwarding
    running = _text(service.config_path) or ''
    new = local

    def verify():
        verify_forwarding(service, store.local_node_settings(), rejected_uuid=old_uuid)

    if old_uuid in running and _listener_ready(service, before):
        context = established_session(service, before)
        check_closed = context.__enter__()

        def close():
            context.__exit__(None, None, None)

        return close, check_closed, verify
    if local.get('uuid') in running and _listener_ready(service, new):
        return (lambda: None), (lambda: None), verify
    return None


def _verify(store, old_secrets):
    """Raise ValueError unless every running core holds only the new credentials."""
    local = store.local_node_settings()
    profiles = store.independent_profiles()
    checks = []
    if local.get('enabled') and not profiles.get('xray-core', {}).get('enabled'):
        checks.append((store.xray, [local['uuid']]))
        checks.append((store.singbox, [local['hy2_password'], local['tuic_password']]))
        if local.get('native_hysteria_enabled'):
            checks.append((store.hysteria, [local['native_hysteria_password']]))
    for profile_id, profile in profiles.items():
        if profile.get('enabled'):
            wanted = [profile[key] for key in ('uuid', 'password') if profile.get(key)]
            checks.append((store.publisher_runtime(profile_id), wanted))
    for service, wanted in checks:
        if not service.running():
            continue  # a stopped core accepts no connections
        text = _text(service.config_path)
        if text is None:
            raise ValueError('无法读取内核运行配置，无法确认旧凭证已撤销')
        if not any(item in text for item in wanted):
            raise ValueError('内核仍在使用旧配置')
        if any(secret in text for secret in old_secrets):
            raise ValueError('内核配置中仍包含旧凭证')


def _converge(store, current):
    closer = None
    try:
        current['phase'] = 'TERMINATING'
        _save(store, current)
        begun = _begin_session_proof(store, current)
        checker = verifier = None
        if begun:
            closer, checker, verifier = begun
        current['phase'] = 'APPLYING'
        _save(store, current)
        _apply_runtime(store)
        if checker:
            checker()
        current['phase'] = 'VERIFYING'
        _save(store, current)
        _verify(store, set(current.get('revoked') or ()))
        if verifier:
            verifier()
        if closer:
            close, closer = closer, None
            close()
    except (OSError, ValueError, sqlite3.Error) as error:
        if closer:
            close, closer = closer, None
            try:
                close()
            except (OSError, ValueError):
                pass
        current.update(phase=LOCKED, error=type(error).__name__,
                       retries=int(current.get('retries', 0)) + 1)
        _save(store, current)
        _audit(store, current, 'failed', error)
        raise ValueError('重置未完成：旧凭证已撤销，新凭证尚未全部生效，订阅已锁定，请重试') from None
    current.update(phase=SUCCEEDED, finished=int(time.time()))
    current.pop('error', None)
    _save(store, current)
    _audit(store, current, 'succeeded')
    return _public(current)


def resume_pending(store):
    """Call at startup: finish a reset interrupted by a crash or restart."""
    with _mutex, store._local_lock:
        current = state(store)
        if current.get('phase') in IN_PROGRESS or current.get('phase') == LOCKED:
            try:
                _converge(store, current)
            except ValueError:
                pass
