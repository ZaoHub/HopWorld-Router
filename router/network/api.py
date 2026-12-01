"""HTTP entry for /api/v1/net. Device tokens and admin sessions are not interchangeable."""

import ipaddress
import json
import uuid
from urllib.parse import urlsplit

from router.network import enrollment, identity, ipam
from router.network.egress_registry import add_node, admin_view, pools_for_device, probe, regions, save_pool
from router.network.errors import AUTH_MESSAGE, NetError
from router.network.identity import authenticate, heartbeat, public_view
from router.network.migrations import _REQUEST_ID, immediate
from router.network.policy_engine import etag, monitor, publish, rollback, select


def handle(network, handler):
    request_id = 'req-' + uuid.uuid4().hex[:16]
    token = _REQUEST_ID.set(request_id)
    try:
        path = urlsplit(handler.path).path
        if not path.startswith('/api/v1/net'):
            raise NetError('NOT_FOUND', 'Request was not found', 404, False)
        parts = [part for part in path.removeprefix('/api/v1/net').split('/') if part]
        body = _body(handler)
        _dispatch(network, handler, parts, body)
    except NetError as error:
        _fail(handler, error, request_id)
    except json.JSONDecodeError:
        _fail(handler, NetError('BAD_REQUEST', 'Request body must be a JSON object', 400, False), request_id)
    finally:
        _REQUEST_ID.reset(token)


def _dispatch(network, handler, parts, body):
    method = handler.command
    if method == 'POST' and parts == ['pairings']:
        _admin(handler, write=True)
        _send(handler, enrollment.create_pairing(
            network, 'admin', body.get('ttl_seconds', enrollment.DEFAULT_TTL),
            body.get('attempts', enrollment.DEFAULT_ATTEMPTS),
        ))
        return
    if method == 'POST' and parts == ['devices', 'enroll']:
        if not _channel_ok(handler):
            raise NetError('UNAUTHORIZED', 'Enrollment requires HTTPS', 403, False)
        _send(handler, enrollment.enroll(network, body, handler.client_address[0]))
        return
    if method == 'GET' and parts == ['devices', 'me']:
        device = _device(network, handler)
        leases = ipam.list_device(network, device)['leases']
        _send(handler, public_view(device, leases[0] if leases else None))
        return
    if method == 'DELETE' and len(parts) == 2 and parts[0] == 'devices':
        _delete_device(network, handler, parts[1])
        return
    if method == 'GET' and parts == ['regions']:
        _device(network, handler)
        _send(handler, regions(network))
        return
    if method == 'GET' and parts == ['egress-pools']:
        _device(network, handler)
        _send(handler, pools_for_device(network))
        return
    if method == 'GET' and parts == ['policies', 'active']:
        device = _device(network, handler)
        document = publish(network, device['id'])
        tag = etag(document)
        if _etag_matches(handler.headers.get('If-None-Match'), tag):
            handler.reply(304, '', headers={'ETag': tag})
            return
        handler.reply(200, json.dumps(document, ensure_ascii=False), headers={'ETag': tag})
        return
    if method == 'PUT' and parts == ['devices', 'me', 'selection']:
        device = _device(network, handler)
        _send(handler, select(network, device, body, device['id']))
        return
    if method == 'POST' and parts == ['devices', 'me', 'leases']:
        device = _device(network, handler)
        _send(handler, ipam.allocate(
            network, device, body.get('family', 'ipv4'), body.get('network_id'),
            handler.headers.get('Idempotency-Key') or body.get('idempotency_key'),
        ))
        return
    if method == 'GET' and parts == ['devices', 'me', 'leases']:
        device = _device(network, handler)
        _send(handler, ipam.list_device(network, device))
        return
    if method == 'POST' and parts == ['devices', 'me', 'heartbeat']:
        device = _device(network, handler)
        _send(handler, heartbeat(network, device, body))
        return
    if method == 'POST' and parts == ['devices', 'me', 'credentials', 'rotate']:
        device = _device(network, handler)
        _send(handler, enrollment.rotate(network, device))
        return
    if method == 'POST' and parts == ['diagnostics', 'egress']:
        if any(key in body for key in ('url', 'target', 'host', 'endpoint')):
            raise NetError('UPSTREAM_UNSUPPORTED', 'Probe targets are not caller-supplied', 400, False)
        device = _device(network, handler)
        if not isinstance(body.get('node_id'), str):
            raise NetError('BAD_REQUEST', 'Egress node is invalid', 400, False)
        _send(handler, _public_probe(probe(network, device['id'], body['node_id'], device['id'])))
        return
    if parts[:1] == ['admin']:
        _admin(handler, write=method != 'GET')
        _admin_route(network, handler, method, parts[1:], body)
        return
    raise NetError('NOT_FOUND', 'Request was not found', 404, False)


def _admin_route(network, handler, method, parts, body):
    if method == 'GET' and parts == ['ip-pools']:
        _send(handler, ipam.list_admin(network))
    elif method == 'POST' and parts == ['ip-pools']:
        _send(handler, ipam.create_pool(network, 'admin', body))
    elif method == 'GET' and parts == ['egress-nodes']:
        _send(handler, admin_view(network))
    elif method == 'POST' and parts == ['egress-nodes']:
        _send(handler, {'nodes': add_node(network, 'admin', body)})
    elif method == 'POST' and parts == ['egress-pools']:
        _send(handler, save_pool(network, 'admin', body))
    elif method == 'POST' and len(parts) == 3 and parts[0] == 'egress-nodes' and parts[2] == 'probe':
        _send(handler, _public_probe(probe(network, 'admin', parts[1])))
    elif method == 'GET' and parts == ['audit-events']:
        _send(handler, _audits(network))
    elif method == 'GET' and parts == ['devices']:
        _send(handler, monitor(network))
    elif method == 'GET' and parts == ['policies']:
        _send(handler, monitor(network))
    elif method == 'POST' and parts == ['policies']:
        device = _device_row(network, body.get('device_id'))
        _send(handler, select(network, device, body, 'admin'))
    elif method == 'POST' and parts == ['policies', 'rollback']:
        if body.get('confirm') is not True:
            raise NetError('BAD_REQUEST', 'Rollback requires confirmation', 400, False)
        if not isinstance(body.get('device_id'), str):
            raise NetError('BAD_REQUEST', 'Device is invalid', 400, False)
        _send(handler, rollback(network, body['device_id'], 'admin'))
    elif method == 'POST' and len(parts) == 3 and parts[0] == 'leases' and parts[2] == 'release':
        _send(handler, ipam.release(network, 'admin', parts[1], body.get('confirm')))
    elif method == 'POST' and parts == ['static-leases']:
        _send(handler, ipam.bind_static(network, 'admin', body.get('device_id'), body.get('address')))
    else:
        raise NetError('NOT_FOUND', 'Request was not found', 404, False)


def _delete_device(network, handler, device_id):
    header = handler.headers.get('Authorization', '')
    if header.startswith('Bearer '):
        device = authenticate(network, header[7:].strip())
        if device['id'] != device_id:
            raise NetError('UNAUTHORIZED', AUTH_MESSAGE, 401, False)
        actor = device['id']
    else:
        _admin(handler, write=True)
        actor = 'admin'
    _send(handler, enrollment.revoke(network, device_id, actor))


def _device(network, handler):
    header = handler.headers.get('Authorization', '')
    if not header.startswith('Bearer '):
        raise NetError('UNAUTHORIZED', AUTH_MESSAGE, 401, False)
    return authenticate(network, header[7:].strip())


def _device_row(network, device_id):
    if not isinstance(device_id, str):
        raise NetError('BAD_REQUEST', 'Device is invalid', 400, False)
    with immediate(network.store) as db:
        row = db.execute('SELECT * FROM net_devices WHERE id=?', (device_id,)).fetchone()
    if row is None:
        raise NetError('NOT_FOUND', 'Device was not found', 404, False)
    device = dict(row)
    device['features'] = json.loads(device['features_json'])
    return device


def _admin(handler, write):
    if not handler.authorized(quiet=True):
        raise NetError('UNAUTHORIZED', AUTH_MESSAGE, 401, False)
    if write:
        origin = handler.headers.get('Origin', '')
        host = handler.headers.get('Host', '')
        if not host or origin not in {f'http://{host}', f'https://{host}'}:
            raise NetError('UNAUTHORIZED', AUTH_MESSAGE, 403, False)


def _channel_ok(handler):
    try:
        remote = ipaddress.ip_address(handler.client_address[0])
    except ValueError:
        return False
    return remote.is_loopback or bool(getattr(handler.server, 'tls', None))


def _body(handler):
    if handler.command in ('GET', 'DELETE', 'HEAD'):
        return {}
    try:
        length = int(handler.headers.get('Content-Length', '0'))
    except ValueError:
        raise NetError('BAD_REQUEST', 'Request body is too large', 400, False) from None
    if length < 0 or length > 16384:
        raise NetError('BAD_REQUEST', 'Request body is too large', 400, False)
    raw = handler.rfile.read(length) if length else b'{}'
    if not raw:
        return {}
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise NetError('BAD_REQUEST', 'Request body must be a JSON object', 400, False)
    return data


def _audits(network):
    with immediate(network.store) as db:
        rows = db.execute(
            'SELECT id, actor, action, target, ts, details_redacted FROM net_audit_events ORDER BY rowid DESC LIMIT 200',
        ).fetchall()
    return {'events': [{
        'id': row['id'], 'actor': row['actor'], 'action': row['action'], 'target': row['target'],
        'ts': row['ts'], 'details_redacted': json.loads(row['details_redacted']),
    } for row in rows]}


def _public_probe(measured):
    shown = dict(measured)
    if shown.get('status') != 'verified':
        shown['observed_ip'] = None
    shown['evidence'] = '实测' if shown.get('status') == 'verified' else (
        '拒绝' if shown.get('status') == 'rejected' else '未知')
    return shown


def _etag_matches(header, tag):
    if not header:
        return False
    wanted = set()
    for part in header.split(','):
        item = part.strip()
        if item.startswith('W/'):
            item = item[2:].strip()
        wanted.add(item)
    return tag in wanted or '*' in wanted


def _send(handler, payload, headers=None):
    if isinstance(payload, dict) and payload.get('schema_version') == 'HW-NET-1':
        headers = {'ETag': etag(payload)}
    handler.reply(200, json.dumps(payload, ensure_ascii=False), headers=headers)


def _fail(handler, error, request_id):
    handler.reply(error.status, json.dumps({'error': {
        'code': error.code,
        'message': error.message,
        'retryable': error.retryable,
        'request_id': request_id,
    }}, ensure_ascii=False))
