"""Verify reset against a real isolated VLESS/REALITY server and client.

Run with HOPWORLD_XRAY pointing to the Xray executable. All traffic is loopback.
"""

import os
from pathlib import Path
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread

from router import subscription_reset
from router.server import Store
from router.xray_service import XrayService


def serve_target(listener, context):
    def handshake(peer):
        with peer:
            try:
                peer.settimeout(2)
                with context.wrap_socket(peer, server_side=True) as stream:
                    stream.recv(4096)
            except OSError:
                pass

    while True:
        try:
            peer, _ = listener.accept()
        except OSError:
            return
        Thread(target=handshake, args=(peer,), daemon=True).start()


def main():
    binary = os.environ.get('HOPWORLD_XRAY')
    if not binary:
        raise SystemExit('Set HOPWORLD_XRAY to the Xray executable')
    with TemporaryDirectory() as temporary, socket.create_server(('127.0.0.1', 0)) as target:
        root = Path(temporary)
        cert, key = root / 'cert.pem', root / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=reality.test', '-keyout', key, '-out', cert],
                       check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.set_alpn_protocols(['h2'])
        context.load_cert_chain(cert, key)
        Thread(target=serve_target, args=(target, context), daemon=True).start()
        with socket.create_server(('127.0.0.1', 0)) as reserved:
            port = reserved.getsockname()[1]
        xray = XrayService(root, str(Path(binary).resolve()))
        store = Store(root / 'router.db', xray=xray)
        settings = store.local_node_settings()
        private_key, public_key = xray.generate_keys()
        settings.update(enabled=True, port=port, public_host='127.0.0.1', auto_public_host=False,
                        private_key=private_key, public_key=public_key, server_name='reality.test',
                        dest=f'127.0.0.1:{target.getsockname()[1]}', short_id='abcd1234',
                        legacy_singbox_enabled=False, egress_mode='default')
        store.save_local_node_settings(settings)
        old_token = store.token('local_export_token')
        old_public_token = store.token()
        try:
            xray.apply(settings)
            result = subscription_reset.full_reset(store, 'isolated-reality-e2e', include_public=True)
            assert result['ok'], result
            state = subscription_reset.state(store)
            assert state['instances']['xray-local'] == {'old_auth': 'verified', 'old_sessions': 'verified'}
            assert store.local_export(old_token)[0] == 404
            assert store.local_export(store.token('local_export_token'))[0] == 200
            assert store.token() != old_public_token
            print('Old stream terminated, old credentials rejected, new credentials forwarded successfully.')
        finally:
            xray.stop()


if __name__ == '__main__':
    main()
