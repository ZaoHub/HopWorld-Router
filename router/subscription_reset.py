"""Full reset of the local network subscription.

Rotates the dedicated export token and the client credentials of the local
node, plus the public subscription token when requested. Restarts the affected
cores before marking the reset successful.
The same Idempotency-Key returns the original task. A crash resumes toward
the same generation and never reloads revoked credentials.
"""

import hashlib
import json
import logging
import re
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from router.operation_history import save_config
from router.xray_service import _atomic_write

STATE_KEY = 'subscription_reset_state'
IDLE = 'IDLE'
SUCCEEDED = 'SUCCEEDED'
LOCKED = 'FAILED_LOCKED'
NOT_EXECUTED = 'NOT_EXECUTED'
IN_PROGRESS = ('PREPARE', 'REVOKING', 'TERMINATING', 'APPLYING', 'VERIFYING')
_KEY = re.compile(r'[!-~]{1,128}')
_PROBE_FIELDS = ('uuid', 'short_id', 'public_key', 'port', 'dest', 'server_name', 'egress', 'egress_mode')

_mutex = threading.Lock()


def state(store):
    with store.connect() as db:
        db.execute('BEGIN')
        row = db.execute('SELECT value FROM settings WHERE key=?', (STATE_KEY,)).fetchone()
        token = db.execute("SELECT value FROM settings WHERE key='local_export_token'").fetchone()
        try:
            current = json.loads(row[0]) if row else {'phase': IDLE, 'generation': 0}
            if not isinstance(current, dict):
                raise ValueError('invalid reset state')
        except (TypeError, ValueError):
            return {'phase': LOCKED, 'generation': 0, 'reason': '重置记录损坏'}
        digest = hashlib.sha256(token[0].encode()).hexdigest() if token else ''
        try:
            marker = json.loads(_watermark_path(store).read_text())
            generation = marker['generation']
            current_generation = current.get('generation', 0)
            # The in-flight revoke commit may be exactly one version ahead of
            # the last successfully verified generation.
            in_flight = (current.get('revocation_committed') is True and
                         current.get('phase') in (*IN_PROGRESS, LOCKED) and
                         current_generation == generation + 1)
            if in_flight or (current_generation == generation and marker['token_digest'] == digest):
                return current
        except FileNotFoundError:
            if not (current.get('revocation_committed') and current.get('phase') == SUCCEEDED):
                return current
        except (KeyError, OSError, TypeError, ValueError):
            pass
    return {'phase': LOCKED, 'generation': current.get('generation', 0),
            'reason': '订阅数据库与独立撤销水位不一致，需要核对备份和凭证'}


def _watermark_path(store):
    return store.data_dir / 'local-subscription-reset.watermark'


def _publish_watermark(store, current):
    token = store.token('local_export_token')
    marker = {'generation': current['generation'], 'token_digest': hashlib.sha256(token.encode()).hexdigest()}
    _atomic_write(_watermark_path(store), json.dumps(marker).encode())


def _save(store, current, db=None):
    payload = (STATE_KEY, json.dumps(current))
    if db is not None:
        db.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)', payload)
        return
    with store.connect() as own:
        own.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)', payload)


def _public(current):
    view = {'ok': current.get('phase') == SUCCEEDED, 'phase': current.get('phase', IDLE)}
    for key in ('generation', 'operation_id', 'reason'):
        if key in current:
            view[key] = current[key]
    if current.get('include_public'):
        view['include_public'] = True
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


def _secrets_of_local(local):
    return {local[key] for key in ('uuid', 'hy2_password', 'tuic_password', 'native_hysteria_password')
            if local.get(key)}


@contextmanager
def _database_lock(store):
    # A separate SQLite database keeps the lease across runtime steps while the
    # main database commits and publishes each phase. A dead process releases it.
    db = sqlite3.connect(store.path + '.reset-lock', timeout=0)
    try:
        try:
            db.execute('BEGIN IMMEDIATE')
        except sqlite3.OperationalError as exc:
            code = getattr(exc, 'sqlite_errorcode', None)
            if code not in (None, sqlite3.SQLITE_BUSY) or (code is None and str(exc) != 'database is locked'):
                raise
            yield False
        else:
            yield True
    finally:
        db.close()


def _prepare(store, local, profiles, current):
    if profiles.get('xray-core', {}).get('enabled'):
        raise ValueError('没有可独立重置的本地订阅节点')
    owned = _secrets_of_local(local)
    if any(owned.intersection(profile.get(key) for key in ('uuid', 'password', 'tuic_password'))
           for profile in profiles.values()):
        raise ValueError('本地订阅与独立发布实例共享凭证，请先迁移为独立授权')
    for name, service in (('sing-box-local', store.singbox), ('hysteria-local', store.hysteria)):
        if service.running():
            current['instances'][name] = {'old_auth': 'unconfirmed', 'old_sessions': 'unconfirmed'}
    if len(current['instances']) > 1:
        raise ValueError('本地 Hysteria 2 或 TUIC 尚无法验证旧会话断开，暂不能执行完全重置')
    if store.xray.running():
        if not local.get('enabled') or not _listener_ready(store.xray, local):
            raise ValueError('无法确认本地 Xray 入口归属与转发路径，请先迁移到受支持的独立入口')
        store.xray.reset_preflight(local)
        from router.reset_verifier import verify_forwarding
        verify_forwarding(store.xray, local)
        return True
    return False


def _probe_snapshot(settings):
    snap = {key: settings[key] for key in _PROBE_FIELDS if key in settings}
    if settings.get('proxy_pool'):
        snap['proxy_pool'] = True
    return snap


def full_reset(store, idempotency_key, *, include_public=False):
    if not isinstance(idempotency_key, str) or not _KEY.fullmatch(idempotency_key):
        raise ValueError('需要有效的 Idempotency-Key')
    if not _mutex.acquire(blocking=False):
        current = state(store)
        if current.get('phase') in IN_PROGRESS or current.get('phase') == LOCKED or current.get('idempotency_key') == idempotency_key:
            return _public(current)
        raise ValueError('订阅正在重置，请稍后查看结果')
    try:
        with store._local_lock, _database_lock(store) as acquired:
            current = state(store)
            if not acquired:
                if current.get('phase') in IN_PROGRESS or current.get('phase') == LOCKED:
                    return _public(current)
                raise ValueError('订阅正在重置，请稍后查看结果')
            with store.connect() as db:
                receipt = db.execute('SELECT value FROM settings WHERE key=?',
                                     ('subscription_reset_receipt:' + idempotency_key,)).fetchone()
                if receipt:
                    result = json.loads(receipt[0])
                    if include_public != result.get('include_public', False):
                        raise ValueError('请求密钥已用于其他重置操作')
                    return result
            if current.get('idempotency_key') == idempotency_key and include_public != current.get('include_public', False):
                raise ValueError('请求密钥已用于其他重置操作')
            if current.get('phase') == LOCKED or current.get('phase') in IN_PROGRESS:
                if current.get('phase') == 'PREPARE':
                    _cancel_prepare(store, current, '上次准备中断，原授权仍有效')
                elif current.get('operation_id'):
                    result = _converge(store, current)
                    if not include_public or current.get('include_public'):
                        return result
                else:
                    raise ValueError('重置状态无法确认，订阅已锁定')
            if current.get('idempotency_key') == idempotency_key and current.get('phase') in (SUCCEEDED, NOT_EXECUTED):
                return _public(current)
            local = store.local_node_settings()
            profiles = store.independent_profiles()
            generation = int(current.get('generation', 0))
            current = {
                'phase': 'PREPARE', 'operation_id': secrets.token_hex(8),
                'idempotency_key': idempotency_key, 'generation': generation,
                'target_generation': generation + 1, 'started': int(time.time()),
                'include_public': include_public,
                'revocation_committed': False, 'targets': [local.get('name') or '本地网络节点'],
                'instances': {'xray-local': {'old_auth': 'unconfirmed', 'old_sessions': 'unconfirmed'}},
            }
            _save(store, current)
            try:
                current['isolated_xray'] = _prepare(store, local, profiles, current)
                new_local = _rotated_local(local)
                before = store._legacy_links(local, profiles)
                after = store._legacy_links(new_local, profiles)
                current.update(phase='REVOKING', generation=current['target_generation'],
                               revocation_committed=True, revoked_local=_probe_snapshot(local))
                with store.connect() as db:
                    db.execute('BEGIN IMMEDIATE')
                    db.execute('UPDATE settings SET value=? WHERE key=?',
                               (secrets.token_urlsafe(32), 'local_export_token'))
                    if include_public:
                        db.execute('UPDATE settings SET value=? WHERE key=?',
                                   (secrets.token_urlsafe(32), 'token'))
                    save_config(db, store_key('LOCAL_NODE_KEY'), new_local)
                    from router.server import node_id
                    for old, new in zip(before, after):
                        db.execute('INSERT OR IGNORE INTO disabled_nodes(id) SELECT ? FROM disabled_nodes WHERE id=?',
                                   (node_id(new), node_id(old)))
                    _save(store, current, db)
            except (OSError, ValueError, sqlite3.Error) as exc:
                # Re-read the transaction marker before deciding which side of
                # the revoke commit to recover on.
                persisted = state(store)
                if persisted.get('operation_id') == current['operation_id'] and persisted.get('revocation_committed'):
                    return _converge(store, persisted)
                message = str(exc) if isinstance(exc, ValueError) else '无法准备重置'
                persisted['instances'] = current['instances']
                _cancel_prepare(store, persisted, message)
                return _public(persisted)
            _audit(store, current, 'revoked')
            return _converge(store, current)
    finally:
        _mutex.release()


def _cancel_prepare(store, current, message):
    current.update(phase=NOT_EXECUTED, reason=message, finished=int(time.time()))
    _save(store, current)
    _audit(store, current, 'preflight_failed')


def store_key(name):
    from router import server
    return getattr(server, name)


def _apply_runtime(store, current):
    local = store.local_node_settings()
    if current.get('isolated_xray'):
        store.xray.reset_apply(local)
    elif local.get('enabled'):
        store.xray.apply(local, rollback=False)


def _text(path):
    try:
        return Path(path).read_text(encoding='utf-8')
    except OSError:
        return None


def _listener_ready(service, settings):
    from router.reset_verifier import _Failure, _endpoint
    try:
        _endpoint(service, settings)
    except _Failure:
        return False
    return True


def _begin_session_proof(store, current):
    """Open a live proof when the running listener is the local VLESS/REALITY probe.

    shortcut: the verifier currently covers direct Xray with a local REALITY
    target. Add an adapter before allowing active QUIC or other Xray layouts.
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
        return (lambda: None), None, verify
    return None


def _verify(store, previous_uuid):
    local = store.local_node_settings()
    if store.xray.running():
        text = _text(store.xray.config_path)
        if text is None or local['uuid'] not in text or (previous_uuid and previous_uuid in text):
            raise ValueError('无法确认 Xray 入口使用新凭证')


def _converge(store, current):
    closer = None
    try:
        current['phase'] = 'TERMINATING'
        _save(store, current)
        begun = _begin_session_proof(store, current)
        checker = verifier = None
        if begun:
            closer, checker, verifier = begun
        instance = current.setdefault('instances', {}).setdefault('xray-local', {})
        if current.get('isolated_xray'):
            store.xray.reset_stop()
            if checker:
                checker()
                checker = None
                instance['old_sessions'] = 'verified'
                _save(store, current)
        current['phase'] = 'APPLYING'
        _save(store, current)
        _apply_runtime(store, current)
        if checker:
            checker()
        current['phase'] = 'VERIFYING'
        _save(store, current)
        previous_uuid = (current.get('revoked_local') or {}).get('uuid')
        _verify(store, previous_uuid)
        if verifier:
            verifier()
            instance['old_auth'] = 'verified'
        elif store.xray.running() and previous_uuid:
            from router.reset_verifier import verify_forwarding
            verify_forwarding(store.xray, store.local_node_settings(), rejected_uuid=previous_uuid)
            instance['old_auth'] = 'verified'
        if current.get('isolated_xray') and instance.get('old_sessions') != 'verified':
            raise ValueError('无法取得 Xray 旧会话已终止的验证证据')
        if closer:
            close, closer = closer, None
            close()
        _publish_watermark(store, current)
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
        try:
            if current.get('isolated_xray') or store.xray.running():
                store.xray.reset_stop()
        except (OSError, ValueError) as isolation_error:
            logging.getLogger(__name__).error('无法确认本地 Xray 入口已停止：%s', type(isolation_error).__name__)
        _audit(store, current, 'failed', type(error).__name__)
        raise ValueError('重置未完成，订阅已锁定；旧认证与旧会话状态请查看任务结果') from None
    current.update(phase=SUCCEEDED, finished=int(time.time()))
    current.pop('error', None)
    current.pop('revoked', None)
    current.pop('revoked_local', None)
    with store.connect() as db:
        _save(store, current, db)
        db.execute('INSERT OR IGNORE INTO settings VALUES (?, ?)',
                   ('subscription_reset_receipt:' + current['idempotency_key'], json.dumps(_public(current))))
    _audit(store, current, 'succeeded')
    return _public(current)


def resume_pending(store):
    """Call at startup: finish a reset interrupted by a crash or restart."""
    with _mutex, store._local_lock, _database_lock(store) as acquired:
        if not acquired:
            return
        current = state(store)
        if current.get('phase') == 'PREPARE':
            _cancel_prepare(store, current, '上次准备中断，原授权仍有效')
            store.restore_local_node()
        elif current.get('phase') == LOCKED and not current.get('operation_id'):
            logger = logging.getLogger(__name__)
            logger.error('本地订阅进入安全锁定：%s', current.get('reason', '无法核对任务'))
            for stop in (store.xray.reset_stop, store.singbox.stop, store.hysteria.stop):
                try:
                    stop()
                except (OSError, ValueError) as error:
                    logger.error('无法确认本地入口已停止：%s', type(error).__name__)
        elif current.get('operation_id') and (current.get('phase') in IN_PROGRESS or current.get('phase') == LOCKED):
            try:
                _converge(store, current)
            except ValueError:
                pass
