"""Route handlers share HW-NET-1 authentication, error envelopes and request IDs."""

import subprocess

from router.network.errors import NetError


INSTALL_UNIT = 'hopworld-k7-userspace-install.service'


def _installation(service, *, start=False):
    if service.runtime.capabilities()['platform'] != 'Linux':
        return {'state': 'unavailable'}
    try:
        result = subprocess.run(
            ['/usr/bin/systemctl', 'show', '-p', 'LoadState,ActiveState,Result', INSTALL_UNIT],
            capture_output=True, text=True, check=True, timeout=4,
        )
        properties = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
        if properties.get('LoadState') != 'loaded':
            return {'state': 'unavailable'}
        if properties.get('ActiveState') in ('activating', 'active', 'deactivating'):
            return {'state': 'installing'}
        if start:
            subprocess.run(
                ['/usr/bin/sudo', '-n', '/usr/bin/systemctl', 'start', '--no-block', INSTALL_UNIT],
                capture_output=True, check=True, timeout=4,
            )
            return {'state': 'installing'}
    except (OSError, subprocess.SubprocessError):
        if start:
            raise NetError('CONFIG_APPLY_FAILED', '无法启动 K7 后端安装服务', 503) from None
        return {'state': 'unavailable'}
    return {'state': 'failed' if properties.get('ActiveState') == 'failed' else 'idle'}


def admin(service, method, path, data, *, secure):
    if path == ['userspace-install']:
        if method == 'GET':
            return _installation(service)
        if method == 'POST':
            if not secure or data != {'confirm': True}:
                raise NetError('UNAUTHORIZED', '安装须由管理员通过 HTTPS 或本机确认', 403)
            result = _installation(service, start=True)
            if result['state'] == 'unavailable':
                raise NetError('WIREGUARD_UNSUPPORTED', '服务器尚未启用页面安装服务', 409)
            return result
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
