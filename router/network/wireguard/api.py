"""Route handlers share HW-NET-1 authentication, error envelopes and request IDs."""

from router.network.errors import NetError


def admin(service, method, path, data, *, secure):
    if path == ['interfaces']:
        if method == 'GET':
            return service.interfaces()
        if method == 'POST':
            return service.create(data)
    if len(path) == 2 and path[0] == 'interfaces' and method == 'PATCH':
        return service.edit(path[1], data)
    if len(path) == 3 and path[0] == 'interfaces' and method == 'POST' and path[2] in ('apply', 'stop', 'restart'):
        return service.lifecycle(path[1], path[2], data)
    if len(path) == 3 and path[0] == 'interfaces' and method == 'POST' and path[2] == 'delete':
        return service.delete(path[1], data)
    if path == ['peers'] and method == 'GET':
        return service.peers()
    if len(path) == 2 and path[0] == 'peers' and method == 'POST' and data == {'confirm': True}:
        return service.revoke(lease_id=path[1], actor='admin')
    if path == ['upstreams', 'import'] and method == 'POST':
        if not secure:
            raise NetError('UNAUTHORIZED', 'WireGuard import requires HTTPS or local management', 403)
        return service.import_upstream(data)
    raise NetError('NOT_FOUND', 'Request was not found', 404)


def device(service, identity, method, path, data):
    if path == ['peer']:
        if method == 'POST':
            return service.register(identity, data)
        if method == 'DELETE':
            return service.revoke(device_id=identity['id'], actor=identity['id'])
    if path == ['config'] and method == 'GET':
        return service.client_config(identity)
    if path == ['status'] and method == 'GET':
        return service.peers(identity['id'])
    raise NetError('NOT_FOUND', 'Request was not found', 404)
