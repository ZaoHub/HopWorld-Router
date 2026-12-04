"""Run K7 network operations in a dedicated namespace for the regular Router UI."""

import base64
import json
import logging
import os
import socket
import socketserver
import sqlite3
from pathlib import Path

from router.network.errors import NetError
from router.network.wireguard.runtime import Runtime

MAX_MESSAGE = 2 * 1024 * 1024
OPERATIONS = {
    'capabilities', 'version', 'public_key', 'encrypt', 'generate', '_owned', 'status',
    'start', 'stop', 'sync', 'reconfigure', 'reconcile_rules', 'probe',
}
LOGGER = logging.getLogger(__name__)


def encode(value):
    if isinstance(value, bytes):
        return {'__bytes__': base64.b64encode(value).decode('ascii')}
    if isinstance(value, sqlite3.Row):
        return dict(value)
    raise TypeError(type(value).__name__)


def decode(value):
    if value.keys() == {'__bytes__'}:
        return base64.b64decode(value['__bytes__'], validate=True)
    return value


def read(stream):
    message = stream.readline(MAX_MESSAGE + 1)
    if len(message) > MAX_MESSAGE or not message.endswith(b'\n'):
        raise ValueError('Invalid worker message size')
    return json.loads(message, object_hook=decode)


def write(stream, value):
    stream.write(json.dumps(value, default=encode).encode() + b'\n')
    stream.flush()


class RemoteRuntime:
    def __init__(self, path):
        self.path = path

    def _request(self, operation, *args):
        try:
            with socket.socket(socket.AF_UNIX) as conn:
                conn.settimeout(45)
                conn.connect(self.path)
                with conn.makefile('rwb') as stream:
                    write(stream, [operation, args])
                    reply = read(stream)
        except (OSError, ValueError):
            raise NetError('WIREGUARD_UNSUPPORTED', 'K7 worker is unavailable', 409) from None
        if 'error' in reply:
            raise NetError(*reply['error'])
        return reply['result']

    def __getattr__(self, operation):
        if operation not in OPERATIONS:
            raise AttributeError(operation)
        return lambda *args: self._request(operation, *args)

    def capabilities(self):
        try:
            return {**self._request('capabilities'), 'published_udp_port': 51820}
        except NetError:
            return {
                'platform': 'Linux', 'isolated_namespace': False, 'secrets_ready': False,
                'management_only': True, 'gateway_forwarding': False, 'egress_routing': False,
                'backends': {'kernel_wireguard': {'eligible': False}, 'wireguard_go': {'eligible': False}},
                'tools': {}, 'reason': 'K7 后台服务未运行，请检查服务器上的 hopworld-k7 服务',
            }

    def _isolated(self):
        return self.capabilities()['isolated_namespace']

    def forwarding_enabled(self):
        return self.capabilities()['gateway_forwarding']


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(3)
        try:
            action, args = read(self.rfile)
            if action not in OPERATIONS or not isinstance(args, list):
                raise ValueError('Invalid worker method')
        except (OSError, ValueError, TypeError):
            return

        try:
            result = getattr(self.server.runtime, action)(*args)
            reply = {'result': result}
        except NetError as exc:
            reply = {'error': [exc.code, exc.message, exc.status, exc.retryable]}
        except Exception:
            LOGGER.error('K7 worker operation %s failed', action)
            reply = {'error': ['CONFIG_APPLY_FAILED', 'K7 worker operation failed', 409]}
        try:
            write(self.wfile, reply)
        except OSError:
            return


def main():
    path = Path(os.environ['HOPWORLD_WG_WORKER_SOCKET'])
    runtime = Runtime()
    if not runtime.capabilities()['gateway_forwarding']:
        raise SystemExit('K7 worker requires an isolated network namespace and IPv4 forwarding')
    path.unlink(missing_ok=True)
    with socketserver.UnixStreamServer(str(path), Handler, bind_and_activate=False) as server:
        server.runtime = runtime
        server.server_bind()
        path.chmod(0o660)
        server.server_activate()
        if address := os.environ.get('NOTIFY_SOCKET'):
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as conn:
                conn.sendto(b'READY=1', '\0' + address[1:] if address.startswith('@') else address)
        server.serve_forever()


if __name__ == '__main__':
    main()
