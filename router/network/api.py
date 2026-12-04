"""HTTP entry for /api/v1/net. Device tokens and admin sessions are not interchangeable."""

import ipaddress
import json
import uuid
from urllib.parse import parse_qsl, urlsplit

from router.network import enrollment, identity, ipam
from router.network.egress_registry import add_node, admin_view, pools_for_device, probe, regions, save_pool
from router.network.errors import AUTH_MESSAGE, NetError
from router.network.identity import authenticate, heartbeat, public_view
from router.network.migrations import _REQUEST_ID, immediate
from router.network.policy_engine import etag, monitor, publish, rollback, select
from router.network.wireguard import api as wireguard_api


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
    if method == 'GET' and parts == ['wireguard', 'capabilities']:
        if handler.headers.get('Authorization', '').startswith('Bearer '):
            _wireguard_device(network, handler)
        else:
            _admin(handler, write=False)
        _send(handler, network.wireguard.runtime.capabilities())
        return
    if parts[:3] == ['devices', 'me', 'wireguard']:
        device = _wireguard_device(network, handler)
        _send(handler, wireguard_api.device(network.wireguard, device, method, parts[3:], body),
              headers={'Cache-Control': 'no-store'})
        return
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
        _send(handler, enrollment.enroll(network, body, handler.client_address[0]),
              headers={'Cache-Control': 'no-store'})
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
        headers = _policy_headers(document, network)
        if _etag_matches(handler.headers.get('If-None-Match'), headers['ETag']):
            handler.reply(304, '', headers=headers)
            return
        handler.reply(200, json.dumps(document, ensure_ascii=False), headers=headers)
        return
    if method == 'PUT' and parts == ['devices', 'me', 'selection']:
        device = _device(network, handler)
        document = select(network, device, body, device['id'])
        _send(handler, document, headers=_policy_headers(document, network))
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
    if method == 'GET' and len(parts) == 2 and parts[0] == 'acceleration':
        _acceleration(network, handler, parts[1])
        return
    raise NetError('NOT_FOUND', 'Request was not found', 404, False)


def _admin_route(network, handler, method, parts, body):
    if parts[:1] == ['wireguard']:
        _send(handler, wireguard_api.admin(network.wireguard, method, parts[1:], body,
              secure=(handler.secure_management_request() or handler.local_initialization())
              if parts[1:] in (['upstreams', 'import'], ['userspace-install']) else False),
              headers={'Cache-Control': 'no-store'})
    elif parts[:1] in (['quality'], ['acceleration']):
        _quality_admin(network.quality, handler, method, parts, body)
    elif method == 'GET' and parts == ['ip-pools']:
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
        document = select(network, device, body, 'admin')
        _send(handler, document, headers=_policy_headers(document, network))
    elif method == 'POST' and parts == ['policies', 'rollback']:
        if body.get('confirm') is not True:
            raise NetError('BAD_REQUEST', 'Rollback requires confirmation', 400, False)
        if not isinstance(body.get('device_id'), str):
            raise NetError('BAD_REQUEST', 'Device is invalid', 400, False)
        document = rollback(network, body['device_id'], 'admin')
        _send(handler, document, headers=_policy_headers(document, network))
    elif method == 'POST' and len(parts) == 3 and parts[0] == 'leases' and parts[2] == 'release':
        _send(handler, ipam.release(network, 'admin', parts[1], body.get('confirm')))
    elif method == 'POST' and parts == ['virtual-nodes']:
        fields = {'lease_id', 'device_id', 'country_code', 'egress_pool_id'}
        if (any(not isinstance(body.get(field), str) or not body[field] for field in fields)
                or type(body.get('expected_revision')) is not int
                or set(body) - fields - {'ip_type', 'expected_revision'}):
            raise NetError('BAD_REQUEST', 'Lease, region, pool and current revision are required', 400)
        device = _device_row(network, body.get('device_id'))
        document = select(network, device, {**body, 'route_mode': 'router_gateway', 'fallback': 'block',
                          'require_ipv6': False}, 'admin', virtual_lease=body['lease_id'])
        _send(handler, document, headers={'Cache-Control': 'no-store'})
    elif method == 'POST' and parts == ['static-leases']:
        _send(handler, ipam.bind_static(network, 'admin', body.get('device_id'), body.get('address')))
    else:
        raise NetError('NOT_FOUND', 'Request was not found', 404, False)


def _query(handler):
    try:
        return dict(parse_qsl(urlsplit(handler.path).query, keep_blank_values=True, max_num_fields=20))
    except ValueError:
        raise NetError('BAD_REQUEST', 'Invalid quality query', 400, False) from None


def _quality_admin(quality, handler, method, parts, body):
    query = _query(handler)
    section, *path = parts
    if method == 'GET' and path == ['config']:
        _send(handler, quality.config())
    elif method == 'PUT' and path == ['config']:
        _send(handler, quality.save_config(body))
    elif section == 'quality' and method == 'GET' and path == ['summary']:
        _send(handler, quality.summary())
    elif section == 'quality' and method == 'GET' and path == ['agents']:
        _send(handler, {'agents': [{'id': 'router-local', 'kind': 'local'}]})
    elif section == 'quality' and method == 'GET' and path == ['upstreams']:
        _send(handler, quality.upstreams(query))
    elif section == 'quality' and method == 'GET' and len(path) == 2 and path[0] == 'upstreams':
        _send(handler, quality.detail(path[1]))
    elif section == 'quality' and method == 'GET' and len(path) == 3 and path[0] == 'upstreams':
        if path[2] == 'series':
            _send(handler, quality.series(path[1], query))
        elif path[2] == 'events':
            _send(handler, quality.events(query, node_id=path[1]))
        else:
            raise NetError('NOT_FOUND', 'Request was not found', 404, False)
    elif section == 'quality' and method == 'GET' and len(path) == 2 and path[0] == 'probes':
        _send(handler, quality.task(path[1]))
    elif section == 'quality' and method == 'POST' and len(path) == 3 and path[0] == 'upstreams' and path[2] == 'probe':
        _send(handler, quality.enqueue(path[1], body))
    elif section == 'acceleration' and method == 'POST' and path == ['probes', 'run'] and set(body) == {'node_id'}:
        _send(handler, quality.enqueue(body['node_id'], {}))
    elif section == 'acceleration' and method == 'POST' and path == ['switch']:
        if set(body) != {'device_id', 'expected_revision', 'node_id', 'confirm'} or body['confirm'] is not True:
            raise NetError('BAD_REQUEST', 'A confirmed device, revision and WireGuard target are required', 400, False)
        from router.network.policy_engine import switch_gateway
        _send(handler, switch_gateway(quality.network, body['device_id'], body['expected_revision'], body['node_id']))
    else:
        raise NetError('NOT_FOUND', 'Request was not found', 404, False)


def _acceleration(network, handler, action):
    quality = network.quality
    query = _query(handler)
    bearer = handler.headers.get('Authorization', '').startswith('Bearer ')
    if bearer:
        device = _device(network, handler)
    else:
        _admin(handler, write=False)
        device = _device_row(network, query['device_id']) if query.get('device_id') else None
    if action == 'events':
        _send(handler, quality.events(query, device_id=device['id'] if device else None))
    elif action == 'paths':
        _send(handler, quality.device_paths(device) if device else quality.upstreams(query))
    elif action in ('status', 'recommendation'):
        if device:
            _send(handler, quality.recommendation(device))
        elif action == 'status':
            _send(handler, quality.summary())
        else:
            raise NetError('BAD_REQUEST', 'A device is required', 400, False)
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


def _wireguard_device(network, handler):
    if not (handler.secure_management_request() or handler.local_initialization()):
        raise NetError('UNAUTHORIZED', 'WireGuard device requests require HTTPS or local management', 403)
    return _device(network, handler)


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
        headers = {**_policy_headers(payload), **(headers or {})}
    handler.reply(200, json.dumps(payload, ensure_ascii=False), headers=headers)


def _policy_headers(document, network=None):
    headers = {'ETag': etag(document)}
    if document.get('route_mode') == 'router_gateway':
        headers['X-HopWorld-Dataplane'] = (network.wireguard.policy_dataplane(document['device_id'])
                                             if network else 'inactive')
    return headers


def _fail(handler, error, request_id):
    handler.reply(error.status, json.dumps({'error': {
        'code': error.code,
        'message': error.message,
        'retryable': error.retryable,
        'request_id': request_id,
    }}, ensure_ascii=False))
