import base64
from contextlib import closing
from copy import deepcopy
import gzip
import hashlib
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import socketserver
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from router.components.registry import load_catalog, validate
from router.components.service import Components
from router.core_install import _asset
from router.network.wireguard.runtime import Runtime
from router.network.wireguard.worker import Handler, RemoteRuntime
from router.server import Store, make_handler

API = '/api/v1/components'


class ComponentTests(unittest.TestCase):
    def setUp(self):
        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.store = Store(self.root / 'router.db')

    def test_manifest_and_new_component(self):
        catalog = load_catalog()
        self.assertEqual(list(catalog)[:7], [f'K{number}' for number in range(1, 8)])
        self.assertEqual(len(catalog), 14)
        self.assertEqual({cid: adapter.slug for cid, adapter in self.store.components.adapters.items()}, dict(
            zip(list(catalog)[:7], ('sing-box', 'xray-core', 'mihomo', 'hysteria2', 'shadowsocks-rust', 'tuic-server', 'wireguard'))))
        extension = deepcopy(catalog['mesh-nebula'])
        extension.update(component_id='mesh-fixture', slug='mesh-fixture', display_name_en='Fixture', adapter_module='fixture')
        path = self.root / 'catalog.json'
        path.write_text(json.dumps([*catalog.values(), extension]))
        adapter = SimpleNamespace(
            status=lambda row, sampled: {'installed': True, 'installed_version': '1.0.0',
                                        'service_state': 'stopped', 'latest_probe_at': sampled},
            probe_host=lambda row: {'install_allowed': True},
        )
        factory = SimpleNamespace(create_adapter=lambda store, item: adapter)
        with patch.dict('sys.modules', {'router.components.adapters.fixture': factory}):
            extended = Components(self.store, load_catalog(path))
        result = extended.list({'q': ['fixture'], 'category': ['mesh']})
        self.assertEqual(result['counts']['catalog'], 15)
        self.assertEqual(result['items'][0]['component_id'], 'mesh-fixture')
        self.assertTrue(result['items'][0]['runtime']['installed'])
        extension['summary_zh'] = '太短'
        with self.assertRaisesRegex(ValueError, '50～100'):
            validate(extension)
        extension = deepcopy(catalog['K1'])
        extension['official']['project_url'] = 'https://github.com@untrusted.invalid/foo'
        with self.assertRaisesRegex(ValueError, '链接'):
            validate(extension)
        extension = deepcopy(catalog['K1'])
        extension['protocol_capabilities'][0]['direction'] = 'unspecified'
        with self.assertRaisesRegex(ValueError, '能力声明'):
            validate(extension)

    def test_migration_preserves_existing_settings_and_saves_private_snapshot(self):
        database = self.root / 'legacy.db'
        with closing(sqlite3.connect(database)) as db, db:
            db.executescript("""
                CREATE TABLE sources(id INTEGER PRIMARY KEY, name TEXT, url TEXT, links TEXT, updated INTEGER, error TEXT);
                CREATE TABLE manual_nodes(id TEXT PRIMARY KEY, link TEXT);
                CREATE TABLE disabled_nodes(id TEXT PRIMARY KEY);
                CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT);
                INSERT INTO settings VALUES('token', 'legacy-token'),
                    ('upstream_identity_v1', 'true'),
                    ('independent_core_profiles', '{"mihomo":{"port":23889,"password":"fixture-private-value"}}');
                INSERT INTO manual_nodes VALUES('fixture', 'ss://fixture');
            """)
        legacy = Store(database)
        again = Store(database)
        self.assertEqual(again.token(), 'legacy-token')
        self.assertEqual(legacy.independent_profiles()['mihomo']['password'], 'fixture-private-value')
        backup = self.root / 'legacy.db-before-hw-comp-1.db'
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        with closing(sqlite3.connect(backup)) as db:
            self.assertEqual(db.execute("SELECT link FROM manual_nodes").fetchone()[0], 'ss://fixture')
            self.assertEqual(db.execute("SELECT count(*) FROM sqlite_master WHERE name='component_catalog'").fetchone()[0], 0)
        with again.connect() as db:
            self.assertEqual(db.execute("SELECT revision FROM schema_migrations WHERE feature='HW-COMP-1'").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name LIKE 'component_%'").fetchone()[0], 7)

    def test_catalog_keeps_all_entries_with_a_managed_or_unavailable_k7_worker(self):
        with TemporaryDirectory(dir='/tmp') as directory:
            address = str(Path(directory) / 'control.sock')
            self.store.network.wireguard.runtime = RemoteRuntime(address)
            worker = Runtime()
            worker.capabilities = lambda: {'tools': {'wg': True, 'ip': True}, 'management_only': False,
                                           'reason': 'fixture worker'}
            worker.call = lambda *args: CompletedProcess(args, 0, b'wireguard-tools vfixture\n')
            with socketserver.UnixStreamServer(address, Handler) as server:
                server.runtime = worker
                thread = threading.Thread(target=server.serve_forever)
                thread.start()
                try:
                    result = self.store.components.list({})
                    self.assertEqual(result['total'], 14)
                    self.assertEqual(result['items'][6]['runtime']['installed_version'], 'wireguard-tools vfixture')
                    self.assertEqual(self.store.components.read('K7', '', {})['runtime']['service_state'], 'stopped')
                finally:
                    server.shutdown()
                    thread.join()
            result = self.store.components.list({})
            self.assertEqual(result['total'], 14)
            k7 = result['items'][6]['runtime']
            self.assertIsNone(k7['installed_version'])
            self.assertEqual(k7['service_state'], 'unknown')

    def test_http_auth_filters_and_status(self):
        server = ThreadingHTTPServer(('127.0.0.1', 0), make_handler(self.store, 'fixture-component-password'))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        base = f'http://127.0.0.1:{server.server_port}'

        def request(path, data=None, authenticated=True, origin=True):
            headers = {}
            if authenticated:
                headers['Authorization'] = 'Basic ' + base64.b64encode(b'admin:fixture-component-password').decode()
            if origin:
                headers['Origin'] = base
            with urlopen(Request(base + path, data=json.dumps(data).encode() if data is not None else None,
                                 headers=headers), timeout=5) as response:
                return json.load(response)

        with self.assertRaises(HTTPError) as caught:
            request(API, authenticated=False)
        self.assertEqual(caught.exception.code, 401)
        with self.assertRaises(HTTPError) as caught:
            request(API + '/K7/jobs', {}, origin=False)
        self.assertEqual(caught.exception.code, 403)
        job = request(API + '/K7/jobs', {'action': 'install', 'request_id': 'test-job-7', 'confirm': True})
        self.assertEqual(self._wait(job)['result']['code'], 'MANUAL_ACTION_REQUIRED')
        with self.assertRaises(HTTPError) as caught:
            request(API + '/K1/jobs', {'action': 'install', 'request_id': 'test-job-1'})
        self.assertEqual(json.load(caught.exception)['code'], 'CONFIRMATION_REQUIRED')
        query = request(API + '?category=native_vpn&limit=2&offset=1')
        self.assertEqual(query['total'], 5)
        self.assertEqual(len(query['items']), 2)
        detail = request(API + '/K7')
        self.assertEqual(detail['runtime']['service_state'], 'unknown')
        self.assertIsInstance(detail['runtime']['installed'], bool)
        self.assertTrue(detail['managed'])
        self.assertEqual(detail['protocol_number'], '07')
        self.assertIsNone(request(API + '/K7/metrics')['cpu'])
        self.assertEqual(request(API + '/K1/configs/validate', {'profile': {
            'public_host': '192.0.2.1', 'port': 12345, 'public_listener': False,
            'egress': 'direct', 'upstream_id': '',
        }})['valid'], True)
        self.assertEqual(self.store.independent_profiles(), {})
        self.assertEqual(len(request('/api/v1/system')['cores']), 6)

    def _wait(self, job):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            current = self.store.components.get_job(job['job_id'])
            if current['status'] not in ('queued', 'running'):
                return current
            time.sleep(0.025)
        self.fail(f"任务超时 {job['job_id']} {current['status']} {current['result']}")

    def test_install_idempotency_and_verified_rollback(self):
        service = self.store.components
        payload = gzip.compress(b'#!/bin/sh\necho Mihomo v9.0.0\n')
        asset = _asset('mihomo', 'v9.0.0', None, None)[0]
        release = {'tag_name': 'v9.0.0', 'assets': [{'name': asset,
            'browser_download_url': 'https://github.com/MetaCubeX/mihomo/releases/test',
            'digest': 'sha256:' + hashlib.sha256(payload).hexdigest()}]}
        args = {'request_id': 'install-fixture', 'action': 'upgrade', 'confirm': True}
        binary = self.root / 'bin' / 'mihomo'
        binary.parent.mkdir()
        previous = b'#!/bin/sh\necho Mihomo v1.0.0\n'
        binary.write_bytes(previous)
        binary.chmod(0o755)
        with patch('router.core_install._locked_release', return_value=release), patch('router.core_install._download', return_value=payload):
            job = service.submit('K3', args, 'admin')
            duplicate = service.submit('K3', args, 'admin')
            with self.assertRaisesRegex(ValueError, '用于其他操作'):
                service.submit('K3', {**args, 'action': 'stop'}, 'admin')
            complete = self._wait(job)
        self.assertEqual(job['job_id'], duplicate['job_id'])
        self.assertEqual(complete['status'], 'succeeded', complete)
        self.assertEqual(complete['rollback_ref'], job['job_id'])
        self.assertTrue(binary.is_file())
        self.assertTrue(service.read('K3', '', {})['runtime']['installed'])
        rollback_args = {'request_id': 'rollback-fixture', 'action': 'rollback', 'confirm': True,
                         'revision_id': complete['rollback_ref']}
        original = binary.read_bytes()
        binary.write_bytes(b'modified')
        self.assertEqual(self._wait(service.submit('K3', rollback_args, 'admin'))['result']['code'], 'ROLLBACK_FAILED')
        self.assertEqual(binary.read_bytes(), b'modified')
        binary.write_bytes(original)
        reverted = self._wait(service.submit('K3', {**rollback_args, 'request_id': 'rollback-second'}, 'admin'))
        self.assertEqual(reverted['status'], 'succeeded', reverted)
        self.assertEqual(binary.read_bytes(), previous)
        self.assertEqual(service.read('K3', '', {})['runtime']['installed_version'], 'v1.0.0')
        events = service.logs('K3', None, {'source': ['audit']})
        self.assertEqual(events['total'], 6)
        self.assertEqual(events['items'][0]['actor'], 'admin')

    def test_config_save_failure_restores_running_instance(self):
        service = self.store.components
        proposed = {'public_host': '192.0.2.9', 'port': 23889, 'public_listener': False,
                    'egress': 'direct', 'upstream_id': ''}
        previous = {**proposed, 'port': 23888, 'enabled': True, 'password': 'old-private-fixture'}
        self.store._save_independent_profiles({'mihomo': previous})
        with (patch.object(self.store.publisher_runtime('mihomo'), 'running', return_value=True),
              patch.object(self.store, '_apply_independent_profile') as apply,
              patch.object(self.store, 'apply_security_profile') as restore,
              patch.object(self.store, '_save_independent_profiles', side_effect=sqlite3.OperationalError)):
            job = service.submit('K3', {'action': 'configure', 'profile': proposed,
                                       'request_id': 'configure-fixture', 'confirm': True}, 'admin')
            self.assertEqual(self._wait(job)['status'], 'failed')
        self.assertEqual(apply.call_args.args[1]['port'], proposed['port'])
        restore.assert_called_once_with('mihomo', previous, None)
        self.assertEqual(self.store.independent_profiles()['mihomo'], previous)
        self.assertNotIn('old-private-fixture', json.dumps(service.logs('K3', None, {})))

    def test_cancelled_job_and_log_redaction(self):
        service = self.store.components
        reached = threading.Event()
        release = threading.Event()

        def run(action, data, instance, progress, backup):
            progress({'stage': 'download', 'received': 1, 'total': 100})
            reached.set()
            release.wait(2)
            progress({'stage': 'check', 'received': 100, 'total': 100})
            return {}

        with patch.object(service.adapters['K1'], 'run', run):
            job = service.submit('K1', {'request_id': 'cancel-fixture', 'action': 'install', 'confirm': True}, 'admin')
            self.assertTrue(reached.wait(2))
            with self.assertRaisesRegex(ValueError, '另一个任务'):
                service.submit('K1', {'request_id': 'busy-fixture', 'action': 'stop', 'confirm': True}, 'admin')
            service.cancel(job['job_id'], 'admin')
            release.set()
            self.assertEqual(self._wait(job)['status'], 'cancelled')
        with patch.object(self.store, 'core_logs', return_value='[ERROR] permission denied ss://SuperSecret'):
            logs = service.read('K1', 'logs', {'source': ['process'], 'level': ['error']})
        self.assertEqual(logs['items'][0]['message'], '权限不足')
        self.assertNotIn('SuperSecret', json.dumps(logs))


if __name__ == '__main__':
    unittest.main()
