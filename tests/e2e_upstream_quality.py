"""Exercise all three probe stages through a real Xray child and a controlled TLS fixture.

Run with HOPWORLD_XRAY set. Only this fixture allows the loopback test addresses.
"""

from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import selectors
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from unittest.mock import patch

from router.network import quality_probe
from router.server import Store


@contextmanager
def server(handler, tls=None):
    with ThreadingHTTPServer(('127.0.0.1', 0), handler) as http:
        if tls:
            http.socket = tls.wrap_socket(http.socket, server_side=True)
        worker = threading.Thread(target=http.serve_forever, daemon=True)
        worker.start()
        try:
            yield http
        finally:
            http.shutdown()
            worker.join(timeout=5)


class Echo(BaseHTTPRequestHandler):
    requests = []

    def do_GET(self):
        self.requests.append((self.path, self.headers['Host']))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"ip":"8.8.4.4","country_code":"JP","geo_source":"loopback fixture"}\n')

    def log_message(self, *_args):
        pass


class Upstream(BaseHTTPRequestHandler):
    connections = []
    echo_port = None

    def do_CONNECT(self):
        self.connections.append(self.path)
        if self.path != '127.0.0.1:443':
            self.send_error(403)
            return
        with socket.create_connection(('127.0.0.1', self.echo_port), timeout=5) as echo, selectors.DefaultSelector() as sel:
            self.send_response_only(200)
            self.end_headers()
            self.wfile.flush()
            for left, right in ((self.connection, echo), (echo, self.connection)):
                sel.register(left, selectors.EVENT_READ, right)
            while True:
                ready = sel.select(5)
                if not ready:
                    return
                for key, _ in ready:
                    try:
                        data = key.fileobj.recv(16384)
                        if not data:
                            return
                        key.data.sendall(data)
                    except OSError:
                        return

    def log_message(self, *_args):
        pass


def udp_check(store, directory):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(('127.0.0.1', 0))
        receiver.settimeout(8)
        received = []

        def echo_datagrams():
            for index in range(3):
                data, peer = receiver.recvfrom(256)
                received.append(data)
                if index != 1:
                    receiver.sendto(data, peer)

        worker = threading.Thread(target=echo_datagrams, daemon=True)
        worker.start()
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0))
            port = reserve.getsockname()[1]
        path = directory / 'socks-upstream.json'
        path.write_text(json.dumps({
            'log': {'loglevel': 'none'},
            'inbounds': [{'listen': '127.0.0.1', 'port': port, 'protocol': 'socks',
                          'settings': {'auth': 'noauth', 'udp': True, 'ip': '127.0.0.1'}}],
            'outbounds': [{'protocol': 'freedom'}],
        }))
        process = subprocess.Popen([os.environ['HOPWORLD_XRAY'], 'run', '-c', str(path)],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 3
            while True:
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=.1):
                        break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(.05)
            stages = quality_probe.collect(store, f'socks5://127.0.0.1:{port}',
                                           ('echo.test', '127.0.0.2', '/exit'), receiver.getsockname())
            worker.join(timeout=2)
            udp = stages[-1]
            assert udp['segment'] == 'proxy_to_trusted_udp' and udp['udp_ok'], stages
            assert (udp['packets_sent'], udp['packets_received'], udp['packet_loss_ratio']) == (3, 2, 1/3), udp
            assert len(set(received)) == 3
            print('Xray SOCKS5 loopback fixture: 3 UDP challenges, 2 verified replies, 1 deliberately dropped')
        finally:
            process.terminate()
            process.wait(timeout=5)


def main():
    if not os.environ.get('HOPWORLD_XRAY'):
        raise SystemExit('Set HOPWORLD_XRAY to an installed Xray binary')
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        key, cert = directory / 'key.pem', directory / 'cert.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-keyout', str(key), '-out', str(cert), '-subj', '/CN=echo.test',
                        '-addext', 'subjectAltName=DNS:echo.test'], check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        echo = stack.enter_context(server(Echo, tls))
        Upstream.echo_port = echo.server_port
        store = Store(directory / 'router.db')
        q = store.network.quality
        stack.enter_context(patch.dict(os.environ, {'SSL_CERT_FILE': str(cert)}))
        stack.enter_context(patch.object(quality_probe, 'resolve_public', return_value=[ipaddress.ip_address('127.0.0.1')]))
        stack.enter_context(patch.object(quality_probe, 'public_ip', side_effect=lambda address: None if address.is_loopback
                                         else quality_probe.assert_public(address)))
        stack.enter_context(patch.object(quality_probe, 'local_addresses', return_value=set()))
        with server(Upstream) as upstream:
            link = f'http://127.0.0.1:{upstream.server_port}'
            store.add_manual(link)
            node = q.upstreams({})['upstreams'][0]['node_id']
            q.target = ('echo.test', '127.0.0.1', '/exit')
            q.target_ref = quality_probe.target_ref(q.target)
            q.save_config({'revision': 0, 'enabled': True})
            job = q.enqueue(node, {})
            assert q.tick()
            stages = q.task(job['task_id'])['samples']
            assert [row['success'] for row in stages] == [True, True, True], stages
            assert [row['route_verified'] for row in stages] == [False, True, True]
            assert stages[-1]['observed_ip'] == '8.8.4.4'
            assert q.egress_evidence(node)['country_code'] == 'JP'
            assert Upstream.connections == ['127.0.0.1:443']
            assert Echo.requests == [('/exit', 'echo.test')]
            print('Xray loopback fixture: L1 TCP, L2 pinned tunnel and TLS, L3 echo succeeded')
        stages = quality_probe.collect(store, link, q.target)
        assert not any(row['success'] for row in stages), stages
        assert Echo.requests == [('/exit', 'echo.test')]
        print('Stopped pinned upstream: probe failed, echo receiver saw no direct fallback')
        udp_check(store, directory)


if __name__ == '__main__':
    main()
