import base64
import json
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
from contextlib import closing, contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from router import subscription_reset
from router.reset_verifier import _Failure
from router.server import Store, make_handler
from router.subscription import decode_subscription


class LocalSubscriptionResetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / 'db'
        self.store = Store(self.db)
        self.store.xray.apply = lambda settings, rollback=True: ''
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), make_handler(self.store, 'a-long-safe-password'))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.root = f'http://127.0.0.1:{self.server.server_port}'
        self.auth = 'Basic ' + base64.b64encode(b'admin:a-long-safe-password').decode()
        self.third_party = 'vless://third-party-secret@node.example:443#Third'
        self.store.add_manual(self.third_party)
        settings = self.store.local_node_settings()
        settings.update({
            'enabled': True, 'legacy_singbox_enabled': False, 'public_host': '203.0.113.10',
            'private_key': 'a' * 43, 'public_key': 'b' * 43, 'name': '本地节点',
            'uuid': str(uuid.uuid4()), 'short_id': 'abcd1234',
            'hy2_password': 'h' * 16, 'tuic_password': 't' * 16,
        })
        self.store.save_local_node_settings(settings)
        ike = self.store.ikev2_settings()
        ike.update(enabled=True, psk='unchanged-psk-value', public_host='203.0.113.10')
        self.store.save_ikev2_settings(ike)
        self.old_uuid = settings['uuid']
        self.global_token = self.store.token()
        self.old_local = self.store.token('local_export_token')

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp.cleanup()

    def request(self, path, data=None, headers=None):
        extra = {'Authorization': self.auth, 'Origin': self.root}
        if data is not None:
            extra['Content-Type'] = 'application/json'
        if headers:
            extra.update(headers)
        req = Request(self.root + path, data=json.dumps(data).encode() if data is not None else None, headers=extra)
        return urlopen(req, timeout=10)

    def reset(self, key):
        with self.request('/api/local-node/reset', {}, {'Idempotency-Key': key}) as response:
            self.assertEqual(response.status, 200)
            return json.load(response)

    def exported(self, path):
        code, _, body = self.fetch(path)
        self.assertEqual(code, 200)
        return decode_subscription(body)

    def fetch(self, path):
        req = Request(self.root + path)
        try:
            response = urlopen(req, timeout=10)
        except HTTPError as error:
            return error.code, error.headers, error.read()
        with response:
            return response.status, response.headers, response.read()

    def test_r01_old_local_url_dies_and_aggregate_keeps_third_party(self):
        self.reset('r01-key')
        status, headers, _ = self.fetch(f'/s/local/{self.old_local}')
        self.assertEqual(status, 404)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertEqual(self.store.token(), self.global_token)
        self.assertEqual(self.store.ikev2_settings()['psk'], 'unchanged-psk-value')
        links = self.exported(f'/s/{self.global_token}')
        self.assertIn(self.third_party, links)
        self.assertNotIn(self.old_uuid, '\n'.join(links))
        new_local = self.store.token('local_export_token')
        self.assertNotEqual(new_local, self.old_local)
        exported = '\n'.join(self.exported(f'/s/local/{new_local}'))
        self.assertIn(self.store.local_node_settings()['uuid'], exported)
        self.assertNotIn(self.old_uuid, exported)

    def test_r04_saved_old_credential_is_absent_from_every_export(self):
        self.reset('r04-key')
        new_uuid = self.store.local_node_settings()['uuid']
        self.assertNotEqual(new_uuid, self.old_uuid)
        for path in (f'/s/local/{self.store.token("local_export_token")}', f'/s/{self.global_token}'):
            text = '\n'.join(self.exported(path))
            self.assertNotIn(self.old_uuid, text)
            self.assertIn(new_uuid, text)
        view = json.load(self.request('/api/local-node/reset'))
        self.assertEqual(view['task']['phase'], 'SUCCEEDED')
        self.assertTrue(view['url'].endswith('/s/local/' + self.store.token('local_export_token')))
        self.assertNotIn(self.old_uuid, json.dumps(view))
        self.assertNotIn('revoked', json.dumps(view))

    def test_public_reset_revokes_both_addresses_and_rotates_local_credentials_once(self):
        headers = {'Idempotency-Key': 'combined-reset'}
        path = '/api/v1/public-subscription/reset'
        self.assertEqual(self.fetch(f'/s/{self.global_token}')[0], 200)
        with self.request(path, {}, headers) as response:
            result = json.load(response)
        self.assertTrue(result['ok'])
        self.assertEqual(self.fetch(f'/s/{self.global_token}')[0], 404)
        self.assertEqual(self.fetch(f'/s/local/{self.old_local}')[0], 404)
        new_token = self.store.token()
        new_uuid = self.store.local_node_settings()['uuid']
        links = self.exported(f'/s/{new_token}')
        self.assertIn(self.third_party, links)
        self.assertNotIn(self.old_uuid, '\n'.join(links))
        self.assertIn(new_uuid, '\n'.join(links))
        self.assertNotEqual(new_uuid, self.old_uuid)
        with self.request(path, {}, headers) as response:
            self.assertEqual(json.load(response), result)
        self.assertEqual(self.store.token(), new_token)
        self.assertEqual(self.store.local_node_settings()['uuid'], new_uuid)

    def test_public_reset_preflight_failure_leaves_both_secrets_valid(self):
        with patch.object(self.store.singbox, 'running', return_value=True):
            with self.request('/api/v1/public-subscription/reset', {}, {'Idempotency-Key': 'combined-failed'}) as response:
                self.assertEqual(json.load(response)['phase'], 'NOT_EXECUTED')
        self.assertEqual(self.fetch(f'/s/{self.global_token}')[0], 200)
        self.assertEqual(self.store.local_node_settings()['uuid'], self.old_uuid)

    def test_r06_every_historical_token_and_credential_stays_revoked(self):
        tokens = [self.old_local]
        uuids = [self.old_uuid]
        for index in range(3):
            self.reset(f'r06-{index}')
            tokens.append(self.store.token('local_export_token'))
            uuids.append(self.store.local_node_settings()['uuid'])
        self.assertEqual(len(set(tokens)), 4)
        self.assertEqual(len(set(uuids)), 4)
        self.assertEqual(self.store.token(), self.global_token)
        current = tokens[-1]
        for expired in tokens[:-1]:
            self.assertEqual(self.fetch(f'/s/local/{expired}')[0], 404)
        text = '\n'.join(self.exported(f'/s/local/{current}'))
        self.assertIn(uuids[-1], text)
        for expired in uuids[:-1]:
            self.assertNotIn(expired, text)
        replay = self.reset('r06-2')
        self.assertEqual(replay['generation'], 3)
        self.assertEqual(self.store.token('local_export_token'), current)

    def test_independent_credentials_and_disabled_local_node_are_preserved(self):
        profile = {'uuid': str(uuid.uuid4()), 'enabled': True, 'password': 'independent-password'}
        self.store._save_independent_profiles({'mihomo': profile})
        original = self.store.local_link()
        from router.server import node_id
        self.store.set_node_enabled(node_id(original), False)
        with patch.object(self.store, '_apply_independent_profile',
                          side_effect=AssertionError('independent publisher must remain running')):
            self.reset('scoped')
        self.assertEqual(self.store.independent_profiles(), {'mihomo': profile})
        status, _, body = self.fetch(f'/s/local/{self.store.token("local_export_token")}')
        self.assertEqual((status, body), (200, b''))
        self.assertNotEqual(original, self.store.local_link())

    def test_shared_credential_and_live_quic_block_before_revoke(self):
        self.store._save_independent_profiles({'mihomo': {'uuid': self.old_uuid}})
        failure = self.reset('shared')
        self.assertEqual(failure['phase'], 'NOT_EXECUTED')
        self.assertIn('共享凭证', failure['reason'])
        self.store._save_independent_profiles({})
        with patch.object(self.store.singbox, 'running', return_value=True):
            failure = self.reset('quic')
        self.assertEqual(failure['phase'], 'NOT_EXECUTED')
        self.assertIn('TUIC', failure['reason'])
        self.assertEqual(self.store.local_node_settings()['uuid'], self.old_uuid)
        self.assertEqual(self.store.token('local_export_token'), self.old_local)
        self.assertEqual(self.fetch(f'/s/local/{self.old_local}')[0], 200)

    def test_receipt_remains_idempotent_after_another_reset(self):
        first = self.reset('first')
        second = self.reset('second')
        token = self.store.token('local_export_token')
        self.assertEqual(self.reset('first'), first)
        self.assertEqual(self.store.token('local_export_token'), token)
        self.assertEqual(subscription_reset.state(self.store)['operation_id'], second['operation_id'])

    def test_other_process_cannot_rotate_while_sqlite_lease_is_held(self):
        script = (
            'import sqlite3, sys;'
            'db = sqlite3.connect(sys.argv[1]);'
            'db.execute("BEGIN IMMEDIATE");'
            'print("locked", flush=True);'
            'sys.stdin.read()'
        )
        with subprocess.Popen([sys.executable, '-c', script, str(self.db) + '.reset-lock'],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
            try:
                self.assertEqual(process.stdout.readline().strip(), 'locked')
                with self.assertRaises(HTTPError) as error:
                    self.reset('cross-process')
                self.assertEqual(error.exception.code, 400)
                self.assertEqual(self.store.token('local_export_token'), self.old_local)
            finally:
                process.stdin.close()
                self.assertEqual(process.wait(timeout=5), 0)
        self.assertTrue(self.reset('cross-process')['ok'])

    def test_restore_cannot_publish_an_older_generation(self):
        with closing(sqlite3.connect(':memory:')) as backup:
            with self.store.connect() as live:
                live.backup(backup)
            self.reset('restore-proof')
            with self.store.connect() as live:
                backup.backup(live)
        state = subscription_reset.state(self.store)
        self.assertEqual(state['phase'], 'FAILED_LOCKED')
        self.assertIn('撤销水位', state['reason'])
        self.assertEqual(self.fetch(f'/s/local/{self.old_local}')[0], 503)

    def test_missing_watermark_locks_a_previously_reset_snapshot(self):
        self.reset('missing-watermark')
        subscription_reset._watermark_path(self.store).unlink()
        self.assertEqual(subscription_reset.state(self.store)['phase'], 'FAILED_LOCKED')
        self.assertEqual(self.fetch(f'/s/local/{self.store.token("local_export_token")}')[0], 503)

    def test_r08_restart_resumes_the_same_generation(self):
        def fail_once(settings, rollback=True):
            self.store.xray.apply = lambda settings, rollback=True: ''
            raise OSError('killed')

        self.store.xray.apply = fail_once
        with self.assertRaises(HTTPError) as error:
            self.reset('r08-key')
        self.assertEqual(error.exception.code, 400)
        rotated = self.store.local_node_settings()['uuid']
        token = self.store.token('local_export_token')
        self.assertNotEqual(rotated, self.old_uuid)
        self.assertEqual(subscription_reset.state(self.store)['phase'], 'FAILED_LOCKED')
        self.assertEqual(self.fetch(f'/s/local/{self.old_local}')[0], 404)
        self.assertEqual(self.fetch(f'/s/local/{token}')[0], 503)
        hidden = json.load(self.request('/api/local-node/reset'))
        self.assertNotIn('url', hidden)

        restarted = Store(self.db)
        restarted.xray.apply = lambda settings, rollback=True: ''
        subscription_reset.resume_pending(restarted)
        self.assertEqual(subscription_reset.state(restarted)['phase'], 'SUCCEEDED')
        self.assertEqual(subscription_reset.state(restarted)['generation'], 1)
        self.assertEqual(restarted.local_node_settings()['uuid'], rotated)
        self.assertEqual(restarted.token('local_export_token'), token)
        self.assertEqual(self.store.token(), self.global_token)
        text = '\n'.join(self.exported(f'/s/local/{token}'))
        self.assertIn(rotated, text)
        self.assertNotIn(self.old_uuid, text)

    def test_r09_duplicate_and_conflicting_keys_do_not_rotate_twice(self):
        entered = threading.Event()
        release = threading.Event()

        def slow(settings, rollback=True):
            entered.set()
            self.assertTrue(release.wait(5))

        self.store.xray.apply = slow
        box = {}

        def run():
            try:
                box['result'] = self.reset('same-key')
            except Exception as exc:
                box['error'] = exc

        worker = threading.Thread(target=run)
        worker.start()
        try:
            self.assertTrue(entered.wait(5))
            duplicate = self.reset('same-key')
            other = self.reset('other-key')
        finally:
            release.set()
            worker.join(5)
        self.assertNotIn('error', box)
        self.assertFalse(worker.is_alive())
        self.assertEqual(duplicate['operation_id'], box['result']['operation_id'])
        self.assertEqual(other['operation_id'], box['result']['operation_id'])
        self.assertEqual(subscription_reset.state(self.store)['generation'], 1)
        self.assertEqual(self.reset('same-key')['generation'], 1)
        self.assertEqual(subscription_reset.state(self.store)['generation'], 1)

    def test_missing_idempotency_key_changes_nothing(self):
        with self.assertRaises(HTTPError) as error:
            self.reset('')
        self.assertEqual(error.exception.code, 400)
        self.assertEqual(self.store.token('local_export_token'), self.old_local)
        self.assertEqual(self.store.local_node_settings()['uuid'], self.old_uuid)
        self.assertEqual(subscription_reset.state(self.store)['phase'], 'IDLE')

    def test_live_proof_runs_only_for_the_local_probe_and_before_success(self):
        events = []
        self.store.xray.config_path.write_text(self.old_uuid, encoding='utf-8')

        def apply(settings, rollback=True):
            events.append('apply')

        self.store.xray.apply = apply

        @contextmanager
        def session(service, settings):
            events.append(('open', settings['uuid']))
            yield lambda: events.append('closed')

        def verify(service, settings, rejected_uuid=None):
            events.append(('verify', rejected_uuid, settings['uuid']))

        with patch.object(subscription_reset, '_listener_ready', return_value=True), \
                patch('router.reset_verifier.established_session', session), \
                patch('router.reset_verifier.verify_forwarding', verify):
            self.reset('proof-key')
        new_uuid = self.store.local_node_settings()['uuid']
        self.assertEqual(events, [
            ('open', self.old_uuid), 'apply', 'closed', ('verify', self.old_uuid, new_uuid),
        ])
        self.assertEqual(subscription_reset.state(self.store)['phase'], 'SUCCEEDED')

        events.clear()
        self.store.xray.apply = lambda settings, rollback=True: ''
        with patch('router.reset_verifier.established_session', side_effect=AssertionError('should skip')), \
                patch('router.reset_verifier.verify_forwarding', side_effect=AssertionError('should skip')):
            self.reset('ordinary-key')
        self.assertEqual(events, [])

    def test_live_proof_failure_locks_without_publishing(self):
        path = self.store.xray.config_path
        path.write_text(self.old_uuid, encoding='utf-8')
        with patch.object(subscription_reset, '_listener_ready', return_value=True), \
                patch('router.reset_verifier.established_session', side_effect=_Failure('refused')):
            with self.assertRaises(HTTPError) as error:
                self.reset('proof-fail')
        self.assertEqual(error.exception.code, 400)
        self.assertEqual(subscription_reset.state(self.store)['phase'], 'FAILED_LOCKED')
        token = self.store.token('local_export_token')
        self.assertEqual(self.fetch(f'/s/local/{self.old_local}')[0], 404)
        self.assertEqual(self.fetch(f'/s/local/{token}')[0], 503)

    def test_resume_verifies_old_uuid_when_new_config_is_already_running(self):
        seen = {}
        original = subscription_reset._rotated_local

        def rotated(settings):
            updated = original(settings)
            seen['uuid'] = updated['uuid']
            self.store.xray.config_path.write_text(updated['uuid'], encoding='utf-8')
            return updated

        def verify(service, settings, rejected_uuid=None):
            seen['rejected'] = rejected_uuid

        with patch.object(subscription_reset, '_rotated_local', rotated), \
                patch.object(subscription_reset, '_listener_ready', return_value=True), \
                patch('router.reset_verifier.established_session', side_effect=AssertionError('old session is already gone')), \
                patch('router.reset_verifier.verify_forwarding', verify):
            self.reset('resume-proof')
        self.assertEqual(seen['rejected'], self.old_uuid)
        self.assertNotEqual(seen['rejected'], seen['uuid'])


if __name__ == '__main__':
    unittest.main()
