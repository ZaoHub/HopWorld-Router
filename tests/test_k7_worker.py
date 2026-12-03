import socketserver
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from router.network.errors import NetError
from router.network.wireguard.worker import Handler, RemoteRuntime


class WorkerTest(unittest.TestCase):
    def test_round_trip_and_fail_closed_when_socket_is_unavailable(self):
        class Runtime:
            def capabilities(self):
                return {'isolated_namespace': True, 'gateway_forwarding': True}

            def generate(self):
                return 'public', b'age\x00ciphertext'

            def start(self, spec, encrypted):
                if encrypted != b'age\x00ciphertext':
                    raise NetError('WG_CONFIG_INVALID', 'Wrong ciphertext', 409)
                return dict(state='running', name=spec['name'])

        with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
            socket = str(Path(tmp) / 'k7.sock')
            client = RemoteRuntime(socket)
            with socketserver.UnixStreamServer(socket, Handler) as server:
                server.runtime = Runtime()
                thread = threading.Thread(target=server.serve_forever)
                thread.start()
                try:
                    self.assertTrue(client.forwarding_enabled())
                    _, encrypted = client.generate()
                    with sqlite3.connect(':memory:') as db:
                        db.row_factory = sqlite3.Row
                        row = db.execute("SELECT 'wg-test' AS name").fetchone()
                    self.assertEqual(client.start(row, encrypted), {'state': 'running', 'name': 'wg-test'})
                    with self.assertRaises(NetError) as failure:
                        client.start({}, b'wrong')
                    self.assertEqual(failure.exception.code, 'WG_CONFIG_INVALID')
                    with self.assertRaises(AttributeError):
                        client.call('nft', '-f', '/tmp/script')
                finally:
                    server.shutdown()
                    thread.join()
            self.assertFalse(client.forwarding_enabled())
