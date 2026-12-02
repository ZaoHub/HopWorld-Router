import json
import unittest
from pathlib import Path
from unittest.mock import patch

from router.network.errors import NetError
from router.network.policy_compiler import commit
from router.network.policy_engine import publish, rollback, select
from tests.net_support import Api, measured, open_store, pool, shift


def enroll(store, features):
    from router.network.enrollment import create_pairing, enroll as register
    created = create_pairing(store.network, 'test')
    return register(store.network, {
        'pairing_code': created['code'], 'name': 'mac', 'platform': 'macos', 'public_key': 'pubkey-macos-1',
        'features': features, 'mdm': False,
    }, '127.0.0.1')


def verified_pool(store):
    from router.network.egress_registry import add_node, save_pool
    pool(store)
    store.network.probe_transport = lambda item: measured(item)
    created = add_node(store.network, 'test', {'kind': 'local_direct', 'country_code': 'JP'})
    from router.network.egress_registry import probe
    probe(store.network, 'test', created[-1]['id'])
    return save_pool(store.network, 'test', {
        'name': 'JP', 'country_code': 'JP', 'node_ids': [created[-1]['id']], 'failure_mode': 'same_region',
    })['pools'][0]


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp, self.store = open_store()

    def tearDown(self):
        self.temp.cleanup()

    def test_revision_etag_and_stale_update(self):
        enrolled = enroll(self.store, ['l3_tunnel', 'dns_guard', 'kill_switch'])
        self.assertEqual(enrolled['policy']['revision'], 1)
        self.assertEqual(enrolled['policy']['route_mode'], 'client_direct')
        self.assertIsNone(enrolled['policy']['assignment']['ipv4'])
        chosen = verified_pool(self.store)
        first = select(self.store.network, {'id': enrolled['device_id']}, {
            'route_mode': 'router_gateway', 'country_code': 'JP', 'egress_pool_id': chosen['id'],
            'fallback': 'same_region', 'expected_revision': 1,
        }, enrolled['device_id'])
        self.assertEqual(first['revision'], 2)
        self.assertFalse(first['security']['allow_direct_fallback'])
        self.assertTrue(first['security']['block_ipv6_if_unsupported'])
        same = select(self.store.network, {'id': enrolled['device_id']}, {
            'route_mode': 'router_gateway', 'country_code': 'JP', 'egress_pool_id': chosen['id'],
            'fallback': 'same_region', 'expected_revision': 2,
        }, enrolled['device_id'])
        self.assertEqual(same['revision'], 2)
        with self.assertRaises(NetError) as stale:
            select(self.store.network, {'id': enrolled['device_id']}, {
                'route_mode': 'router_gateway', 'country_code': 'JP', 'egress_pool_id': chosen['id'],
                'expected_revision': 1,
            }, enrolled['device_id'])
        self.assertEqual(stale.exception.code, 'POLICY_STALE')

    def test_public_resolver_is_dns_guard_failure(self):
        enrolled = enroll(self.store, ['proxy_only', 'dns_guard'])
        document = publish(self.store.network, enrolled['device_id'])
        document['route_mode'] = 'router_gateway'
        document['dns'] = {'mode': 'passthrough', 'resolvers': ['8.8.8.8'], 'block_outside_tunnel': False}
        document['security']['kill_switch'] = True
        from router.network.leak_guard import check
        with self.assertRaises(NetError) as raised:
            check(document)
        self.assertEqual(raised.exception.code, 'DNS_GUARD_FAILED')

    def test_direct_fallback_and_unknown_schema_are_rejected(self):
        enrolled = enroll(self.store, ['proxy_only', 'dns_guard'])
        with self.assertRaises(NetError) as direct:
            select(self.store.network, {'id': enrolled['device_id']}, {'allow_direct_fallback': True}, 'device')
        self.assertEqual(direct.exception.code, 'CONFIG_APPLY_FAILED')
        with self.assertRaises(NetError) as schema:
            select(self.store.network, {'id': enrolled['device_id']}, {'schema_version': 'HW-NET-0'}, 'device')
        self.assertEqual(schema.exception.code, 'CAPABILITY_UNSUPPORTED')

    def test_failed_validation_keeps_the_previous_file_and_rollback_publishes_a_newer_revision(self):
        enrolled = enroll(self.store, ['proxy_only', 'dns_guard'])
        chosen = verified_pool(self.store)
        select(self.store.network, {'id': enrolled['device_id']}, {
            'route_mode': 'router_gateway', 'country_code': 'JP', 'egress_pool_id': chosen['id'],
            'fallback': 'block',
        }, 'device')
        active = Path(self.store.data_dir) / 'network' / 'active.json'
        before = active.read_bytes()
        broken = json.loads(before)
        broken['security']['allow_direct_fallback'] = True
        with self.assertRaises(NetError) as failed:
            commit(self.store.network.directory, broken)
        self.assertEqual(failed.exception.code, 'CONFIG_APPLY_FAILED')
        self.assertEqual(active.read_bytes(), before)
        rolled = rollback(self.store.network, enrolled['device_id'], 'admin')
        self.assertGreater(rolled['revision'], json.loads(before)['revision'])
        self.assertEqual(rolled['route_mode'], 'client_direct')
        with self.assertRaises(NetError) as missing:
            rollback(self.store.network, 'missing', 'admin')
        self.assertIn(missing.exception.code, {'NOT_FOUND', 'CONFIG_APPLY_FAILED'})

    def test_gateway_without_features_is_not_reported_as_applied(self):
        enrolled = enroll(self.store, ['proxy_only'])
        chosen = verified_pool(self.store)
        with self.assertRaises(NetError) as raised:
            select(self.store.network, {'id': enrolled['device_id']}, {
                'route_mode': 'router_gateway', 'country_code': 'JP', 'egress_pool_id': chosen['id'],
            }, 'device')
        self.assertEqual(raised.exception.code, 'CAPABILITY_UNSUPPORTED')
        current = publish(self.store.network, enrolled['device_id'])
        self.assertEqual(current['route_mode'], 'client_direct')

    def test_explicit_pool_switch_is_allowed_with_default_block_fallback(self):
        from router.network.egress_registry import add_node, probe, save_pool

        enrolled = enroll(self.store, ['proxy_only', 'dns_guard'])
        device = {'id': enrolled['device_id']}
        network = self.store.network
        jp = verified_pool(self.store)
        us_node = add_node(network, 'test', {'kind': 'local_direct', 'country_code': 'US'})[-1]
        probe(network, 'test', us_node['id'])
        us = save_pool(network, 'test', {
            'name': 'US', 'country_code': 'US', 'node_ids': [us_node['id']],
        })['pools'][-1]
        select(network, device, {'route_mode': 'router_gateway', 'country_code': 'JP', 'egress_pool_id': jp['id']}, 'test')
        switched = select(network, device, {'country_code': 'US', 'egress_pool_id': us['id']}, 'test')
        self.assertEqual(switched['selection']['node_id'], us_node['id'])
        self.assertEqual(switched['revision'], 3)
        shift(self.store, 180)
        with self.assertRaises(NetError) as stale:
            publish(network, device['id'])
        self.assertEqual(stale.exception.code, 'EGRESS_UNAVAILABLE')

    def test_snapshot_write_failure_keeps_previous_policy_revision(self):
        enrolled = enroll(self.store, ['proxy_only', 'dns_guard'])
        device = {'id': enrolled['device_id']}
        network = self.store.network
        chosen = verified_pool(self.store)
        active = network.directory / 'active.json'
        before = active.read_bytes()
        with patch('router.network.policy_compiler.os.replace', side_effect=OSError):
            with self.assertRaises(NetError) as failed:
                select(network, device, {
                    'route_mode': 'router_gateway', 'country_code': 'JP', 'egress_pool_id': chosen['id'],
                }, 'test')
        self.assertEqual(failed.exception.code, 'CONFIG_APPLY_FAILED')
        self.assertEqual(active.read_bytes(), before)
        self.assertEqual(publish(network, device['id'])['revision'], 1)

    def test_gateway_api_reports_inactive_forwarding_on_policy_and_304(self):
        api = Api()
        self.addCleanup(api.close)
        enrolled = enroll(api.store, ['proxy_only', 'dns_guard'])
        chosen = verified_pool(api.store)
        token = enrolled['token']
        selection = api.request('/api/v1/net/devices/me/selection', {
            'route_mode': 'router_gateway', 'country_code': 'JP', 'egress_pool_id': chosen['id'],
        }, 'PUT', token=token, origin=False)
        self.assertEqual(selection[0], 200, selection[2])
        self.assertEqual(selection[1]['X-HopWorld-Dataplane'], 'inactive')
        unchanged = api.request('/api/v1/net/policies/active', token=token,
                                headers={'If-None-Match': selection[1]['ETag']})
        self.assertEqual(unchanged[0], 304)
        self.assertEqual(unchanged[1]['X-HopWorld-Dataplane'], 'inactive')


if __name__ == '__main__':
    unittest.main()
