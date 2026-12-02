import unittest
from unittest.mock import patch

from router.network.egress_probe import assert_public, classify
from router.network.egress_registry import add_node, choose_nodes, probe, save_pool
from router.network.errors import NetError
from router.network.policy_engine import select
from tests.net_support import measured, open_store, pool, shift


def node(country, kind='local_direct', status='verified', **extra):
    item = {
        'id': extra.get('id', country.lower()), 'kind': kind, 'country_code': country, 'status': status,
        'udp_ok': extra.get('udp_ok', False), 'ip_family': extra.get('ip_family', 'ipv4'),
    }
    return item


class EgressTests(unittest.TestCase):
    def setUp(self):
        self.temp, self.store = open_store()

    def tearDown(self):
        self.temp.cleanup()

    def test_selection_without_measurement_is_an_error(self):
        from router.network.enrollment import create_pairing, enroll
        pool(self.store)
        created = add_node(self.store.network, 'test', {'kind': 'local_direct', 'country_code': 'JP', 'city': 'Tokyo'})
        save_pool(self.store.network, 'test', {
            'name': 'JP', 'country_code': 'JP', 'node_ids': [created[-1]['id']], 'failure_mode': 'same_region',
        })
        pairing = create_pairing(self.store.network, 'test')
        enrolled = enroll(self.store.network, {
            'pairing_code': pairing['code'], 'name': 'mac', 'platform': 'macos', 'public_key': 'pubkey-macos-1',
            'features': ['proxy_only', 'dns_guard'], 'mdm': False,
        }, '127.0.0.1')
        pools = save_pool(self.store.network, 'test', {
            'name': 'JP', 'country_code': 'JP', 'node_ids': [created[-1]['id']], 'failure_mode': 'same_region',
        })
        with self.assertRaises(NetError) as raised:
            select(self.store.network, {'id': enrolled['device_id']}, {
                'route_mode': 'router_gateway', 'country_code': 'JP',
                'egress_pool_id': pools['pools'][0]['id'], 'fallback': 'same_region',
            }, 'device')
        self.assertEqual(raised.exception.code, 'EGRESS_UNAVAILABLE')
        self.assertNotIn('8.8.8.8', str(raised.exception))
        self.assertNotIn('Tokyo', str(raised.exception))

    def test_tcp_success_does_not_prove_udp_or_country(self):
        import ipaddress
        with self.assertRaises(NetError) as private:
            assert_public(ipaddress.ip_address('169.254.169.254'))
        self.assertEqual(private.exception.code, 'UPSTREAM_UNSUPPORTED')
        classified = classify(
            {'country_code': 'JP'},
            {'observed_ip': '8.8.8.8', 'tcp_ok': True, 'udp_ok': False, 'geo_source': '', 'country_code': None},
            set(),
        )
        self.assertEqual(classified['status'], 'unknown')
        self.assertFalse(classified['udp_ok'])
        mismatch = classify({'country_code': 'JP'}, measured({'country_code': 'JP'}, country='US'), set())
        self.assertEqual(mismatch['status'], 'rejected')

    def test_failover_stays_in_country_and_does_not_use_direct(self):
        from datetime import datetime, timedelta, timezone
        now = datetime(2026, 12, 2, tzinfo=timezone.utc)
        remote = node('JP', 'remote_proxy', id='b')
        other = node('US', 'remote_proxy', id='a')
        direct = node('JP', 'local_direct', id='c')
        pool_row = {'id': 'pool', 'country_code': 'JP', 'node_ids': ['a', 'b', 'c'], 'failure_mode': 'same_region'}
        chosen = choose_nodes([remote, other, direct], pool_row, 'JP', None, None, now, False, False)
        self.assertEqual(chosen['id'], 'b')
        with self.assertRaises(NetError):
            choose_nodes(
                [node('JP', 'remote_proxy', status='rejected', id='b'), other, direct],
                pool_row, 'JP', 'b', now, now, False, False,
            )
        cooled = choose_nodes(
            [node('JP', 'remote_proxy', status='rejected', id='b'), node('JP', 'remote_proxy', id='d'), direct],
            {**pool_row, 'node_ids': ['b', 'c', 'd']}, 'JP', 'b', now - timedelta(seconds=61), now, False, False,
        )
        self.assertEqual(cooled['id'], 'd')
        with self.assertRaises(NetError) as udp:
            choose_nodes([node('JP', 'remote_proxy', id='b', udp_ok=False)], {
                'node_ids': ['b'], 'failure_mode': 'same_region', 'country_code': 'JP',
            }, 'JP', None, None, now, True, False)
        self.assertEqual(udp.exception.code, 'EGRESS_UNAVAILABLE')

    def test_probe_transport_can_verify_without_builtin_claiming_geography(self):
        created = add_node(self.store.network, 'test', {'kind': 'local_direct', 'country_code': 'JP'})
        self.store.network.probe_transport = lambda item: measured(item)
        result = probe(self.store.network, 'test', created[-1]['id'])
        self.assertEqual(result['status'], 'verified')
        self.assertEqual(result['geo_source'], 'test-fixture')
        self.assertFalse(result['udp_ok'])

    def test_cached_probe_cannot_extend_its_evidence_lifetime(self):
        from router.network.errors import iso
        from router.network.egress_registry import regions

        network = self.store.network
        created = add_node(network, 'test', {'kind': 'local_direct', 'country_code': 'JP'})[-1]
        observed_at = iso(network.now())
        network.probe_transport = lambda item: {**measured(item), 'verified_at': observed_at}
        shift(self.store, 120)
        self.assertEqual(probe(network, 'test', created['id'])['verified_at'], observed_at)
        shift(self.store, 60)
        self.assertEqual(regions(network)['regions'][0]['verified_count'], 0)
        result = probe(network, 'test', created['id'])
        self.assertEqual((result['status'], result['reason'], result['verified_at']),
                         ('unknown', 'stale_evidence', None))

    def test_declared_address_family_cannot_override_observation(self):
        result = classify({'country_code': 'JP'}, measured({'country_code': 'JP'}, family='ipv6'), set())
        self.assertEqual(result['reason'], 'ip_family_mismatch')
        self.assertEqual(result['status'], 'rejected')

    def test_other_region_is_only_a_fallback_and_removed_remote_cannot_fall_back_to_direct(self):
        now = self.store.network.now()
        remote = node('JP', 'remote_proxy', id='b')
        other = node('US', 'remote_proxy', id='a')
        direct = node('JP', id='c')
        mixed = {'country_code': 'JP', 'failure_mode': 'allow_other_region', 'node_ids': ['a', 'b']}
        self.assertEqual(choose_nodes([remote, other], mixed, 'JP', None, None, now, False, False)['id'], 'b')
        self.assertEqual(choose_nodes([other], mixed, 'JP', 'b', None, now, False, False)['id'], 'a')
        with self.assertRaises(NetError):
            choose_nodes([remote, other], mixed, 'US', None, None, now, False, False)
        with self.assertRaises(NetError):
            choose_nodes([direct], {**mixed, 'node_ids': ['c']}, 'JP', 'b', None, now, False, False)

    def test_configured_public_ingress_is_rejected_before_probe(self):
        self.store.add_manual('socks5://8.8.8.8:1080#Router%20entry')
        upstream = self.store.nodes()[0]['id']
        with patch.object(self.store, 'quality_local_hosts', return_value={'8.8.8.8'}):
            with self.assertRaisesRegex(NetError, 'loops back'):
                add_node(self.store.network, 'test',
                         {'kind': 'remote_proxy', 'upstream_ref': upstream, 'country_code': 'JP'})


if __name__ == '__main__':
    unittest.main()
