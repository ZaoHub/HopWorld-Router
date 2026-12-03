import ipaddress
import os
import socket
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from tests.net_support import Api, measured, open_store, pool, shift
from router.network import quality_metrics, quality_probe
from router.network.enrollment import create_pairing, enroll
from router.network.egress_registry import add_node, probe, save_pool
from router.network.migrations import immediate
from router.network.policy_engine import select

BASE = '/api/v1/net/admin/quality'
ACC = '/api/v1/net/acceleration'


def enroll_test_device(store):
    pairing = create_pairing(store.network, 'test')
    return enroll(store.network, {
        'pairing_code': pairing['code'], 'name': 'mac', 'platform': 'macos', 'public_key': 'pubkey-macos-1',
        'features': ['proxy_only', 'dns_guard'], 'mdm': False,
    }, '127.0.0.1')


def evidence(network, rtt, *, address='8.8.8.8', error=None):
    return dict(segment='proxy_to_trusted_target', protocol='vless', core_instance_id='xray-core',
                entry_ip=address, ip_family='ipv4', measurement_layer='application',
                started_at=network.now(), finished_at=network.now(), timeout_ms=5000,
                success=error is None, error_code=error, rtt_ms=rtt,
                observed_ip='8.8.4.4' if error is None else None)


class QualityTests(unittest.TestCase):
    def setUp(self):
        self.temp, self.store = open_store()
        self.addCleanup(self.temp.cleanup)
        self.network = self.store.network
        self.q = self.network.quality
        self.network.now = lambda: datetime(2026, 12, 2, 0, 0, tzinfo=timezone.utc)
        self.store.add_manual('vless://5a869b4d-5008-42cf-aaeb-1deae68d54c1@8.8.8.8:443#Test')
        self.node = self.q.upstreams({})['upstreams'][0]['node_id']

    def probe(self, rtt, *, address='8.8.8.8', error=None):
        self.q.collect = lambda *_args: [evidence(self.network, rtt, address=address, error=error)]
        job = self.q.enqueue(self.node, {})
        self.assertTrue(self.q.tick())
        self.assertEqual(self.q.task(job['task_id'])['status'], 'done')
        shift(self.store, 15)
        return job

    def test_metrics_and_stale_path(self):
        self.assertFalse(self.q.config()['enabled'])
        self.q.save_config({'revision': 0, 'enabled': True})
        for rtt in (20, 35, 25):
            self.probe(rtt)
        self.probe(None, error='probe_timeout')
        node = self.q.detail(self.node)
        m = node['metrics']
        self.assertEqual((m['rtt_p50_ms'], m['rtt_p95_ms'], m['jitter_ms']), (25, 35, 12.5))
        self.assertIsNone(m['rtt_ms'])
        self.assertEqual(m['probe_timeout_ratio'], .25)
        self.assertIsNone(m['packet_loss_ratio'])
        self.assertIsNone(m['score'])
        self.probe(50, address='9.9.9.9')
        self.probe(40)
        self.assertEqual(self.q.detail(self.node)['metrics']['sample_count'], 1)
        self.assertIsNone(self.q.detail(self.node)['metrics']['jitter_ms'])
        history = self.q.series(self.node, {'range': '30d'})
        self.assertEqual(len(history['points']), 3)
        shift(self.store, 180)
        self.assertEqual(self.q.detail(self.node)['status'], 'stale')
        self.assertIsNone(self.q.detail(self.node)['metrics']['rtt_ms'])

    def test_sampling_and_confidence(self):
        self.q.save_config({'revision': 0, 'enabled': True})
        for rtt in range(20, 40):
            self.probe(rtt)
        node = self.q.detail(self.node)
        self.assertEqual(node['status'], 'healthy')
        self.assertEqual(node['metrics']['confidence'], 'low')
        self.assertEqual(node['metrics']['loss_metric_type'], 'probe_timeout_ratio')
        self.assertTrue(node['route_verified'])
        self.assertIsNone(node['exit']['verified_country_code'])
        self.assertIsNone(node['udp_ok'])
        self.assertFalse(node['selection']['eligible'])
        for _ in range(3):
            self.probe(None, error='probe_timeout')
        self.assertEqual(self.q.detail(self.node)['status'], 'unavailable')
        self.probe(29)
        self.assertEqual(self.q.detail(self.node)['status'], 'recovering')

    def test_switch_hysteresis(self):
        cases = [([30, 30, 30], [40, 41, 42], True),
                 ([30, 30, 30], [50, 36, 50], False),
                 ([30, 30], [50, 50], False)]
        for current, candidate, expected in cases:
            self.assertEqual(quality_metrics.sustained_gain(current, candidate, 10), expected)

    def test_failed_path_recommendation_is_scoped_and_unapplied(self):
        pool(self.store)
        self.store.add_manual('vless://5a869b4d-5008-42cf-aaeb-1deae68d54c2@8.8.4.4:443#Standby')
        self.store.add_manual('vless://5a869b4d-5008-42cf-aaeb-1deae68d54c3@9.9.9.9:443#Other country'.replace(' ', '%20'))
        upstreams = self.q.upstreams({})['upstreams']
        self.network.probe_transport = lambda node: measured(node, ip='8.8.4.4')
        ids = {}
        for node in upstreams:
            country = 'US' if node['title'] == 'Other country' else 'JP'
            created = add_node(self.network, 'test',
                               {'kind': 'remote_proxy', 'upstream_ref': node['node_id'], 'country_code': country})
            item = next(item for item in created if item['upstream_ref'] == node['node_id'])
            ids[item['id']] = node
            probe(self.network, 'test', item['id'])
        egress_pool = save_pool(self.network, 'test', {
            'name': 'JP', 'country_code': 'JP', 'node_ids': list(ids), 'failure_mode': 'allow_other_region',
            'confirm': True,
        })['pools'][0]
        device = {'id': enroll_test_device(self.store)['device_id']}
        policy = select(self.network, device, {
            'route_mode': 'router_gateway', 'fallback': 'same_region',
            'country_code': 'JP', 'egress_pool_id': egress_pool['id'],
        }, 'test')
        active = self.network.directory / 'active.json'
        before = active.read_bytes()
        self.q.save_config({'revision': 0, 'enabled': True, 'auto_switch_enabled': True})
        self.assertEqual(self.q.recommendation(device)['reason'], 'cooldown')
        shift(self.store, 65)
        config = self.q.config()
        current = policy['selection']['node_id']
        expected = None
        for egress_id, node in ids.items():
            failed = current == egress_id
            if not failed and node['title'] != 'Other country':
                expected = egress_id
            node_id = node['node_id']
            link = self.store.node_link(node_id)
            with immediate(self.store) as db:
                job = self.q._enqueue(db, 'test', node_id, self.network.now())
                for index in range(3 if failed else 20):
                    self.q._record(db, {'id': job, 'node_id': node_id}, link,
                                   evidence(self.network, None if failed else 20 + index % 2,
                                            error='probe_timeout' if failed else None), config)
        result = self.q.recommendation(device)
        self.assertEqual(result['candidate_egress_id'], expected)
        self.assertEqual(result['reason'], 'confirmed_failure')
        self.assertEqual(result['execution_reason'], 'proxy_advisory_only')
        self.assertFalse(result['applied'])
        self.assertEqual(active.read_bytes(), before)
        self.assertEqual(len(self.q.device_paths(device)['paths']), 2)
        shift(self.store, 181)
        self.assertIsNone(self.q.recommendation(device)['candidate_egress_id'])

    def test_disable_reenable_requires_fresh_quality(self):
        self.q.save_config({'revision': 0, 'enabled': True})
        self.probe(35)
        self.store.set_node_enabled(self.node, False)
        self.assertEqual(self.q.detail(self.node)['status'], 'disabled')
        self.store.set_node_enabled(self.node, True)
        self.assertIsNone(self.q.detail(self.node)['metrics']['rtt_ms'])
        self.assertEqual(len(self.q.series(self.node, {'range': '1h'})['points']), 1)

    def test_admin_egress_reuses_pinned_geography_and_udp(self):
        self.q.save_config({'revision': 0, 'enabled': True})
        egress = add_node(self.network, 'test',
                          {'kind': 'remote_proxy', 'upstream_ref': self.node, 'country_code': 'JP'})[-1]
        self.q.udp_target = ('8.8.4.4', 33333)
        self.q.udp_target_ref = quality_probe.target_ref(self.q.udp_target)
        tls = {**evidence(self.network, 23), 'verified_country_code': 'JP', 'geo_source': 'Test GeoDB'}
        udp = {**evidence(self.network, 25), 'segment': 'proxy_to_trusted_udp', 'measurement_layer': 'transport',
               'udp_ok': True, 'packets_sent': 3, 'packets_received': 2, 'packet_loss_ratio': 1/3,
               'observed_ip': None}
        self.q.collect = lambda *_args: [tls, udp]
        self.q.enqueue(self.node, {})
        self.assertTrue(self.q.tick())
        self.assertEqual(self.q.detail(self.node)['udp_metrics']['packet_loss_ratio'], 1/3)
        self.assertIsNone(self.q.detail(self.node)['metrics']['packet_loss_ratio'])
        measured = probe(self.network, 'admin', egress['id'])
        self.assertEqual(measured['status'], 'verified')
        self.assertTrue(measured['udp_ok'])
        self.assertEqual(measured['country_code'], 'JP')
        device_id = enroll_test_device(self.store)['device_id']
        from router.network.errors import NetError
        with self.assertRaises(NetError) as rejected:
            probe(self.network, device_id, egress['id'], device_id)
        self.assertEqual(rejected.exception.status, 404)
        shift(self.store, 181)
        self.assertIsNone(self.q.egress_evidence(self.node))

    def test_background_approval_is_independent(self):
        self.q.save_config({'revision': 0, 'enabled': True})
        self.q.target = ('echo.example', '8.8.8.8', '/')
        self.q.collect = lambda *_args: [evidence(self.network, 20)]
        self.assertTrue(self.q.tick())
        self.assertFalse(self.q.config()['auto_switch_enabled'])
        self.assertFalse(self.q.config()['dataplane_available'])
        self.assertFalse(self.q.tick())
        with self.store.connect() as db:
            self.assertEqual(db.execute("SELECT revision FROM schema_migrations WHERE feature='hw-upq-1'").fetchone()[0], 1)

    def test_safe_target_parsing(self):
        for ip in ('169.254.169.254', '127.0.0.1', '::1', '::ffff:8.8.8.8', '64:ff9b::a9fe:a9fe'):
            with patch.dict(os.environ, {'HOPWORLD_QUALITY_HTTPS_URL': 'https://echo.example/ip',
                                         'HOPWORLD_QUALITY_HTTPS_IP': ip}):
                self.assertIsNone(quality_probe.target_from_env())
        with patch.dict(os.environ, {'HOPWORLD_QUALITY_HTTPS_URL': 'https://echo.example/ip',
                                     'HOPWORLD_QUALITY_HTTPS_IP': '8.8.8.8'}):
            self.assertEqual(quality_probe.target_from_env(), ('echo.example', '8.8.8.8', '/ip'))
        with patch.object(quality_probe, 'resolve_public', return_value=[ipaddress.ip_address('8.8.8.8')]), \
                patch.object(self.store, 'quality_local_hosts', return_value={'8.8.8.8'}), \
                patch.object(socket, 'create_connection') as connection:
            rows = quality_probe.collect(self.store, self.store.node_link(self.node), self.q.target)
        self.assertEqual(rows[-1]['error_code'], 'proxy_loop')
        connection.assert_not_called()


class QualityApiTests(unittest.TestCase):
    def test_permission_config_job_and_wireguard_gate(self):
        api = Api()
        self.addCleanup(api.close)
        api.store.add_manual('http://user:password@8.8.8.8:3128#Example')
        q = api.store.network.quality
        self.assertEqual(api.request(BASE + '/config', auth=False)[0], 401)
        self.assertEqual(api.request(BASE + '/config', {'revision': 0, 'enabled': True}, 'PUT', origin=False)[0], 403)
        self.assertEqual(api.request(BASE + '/config', {'revision': 0, 'enabled': True}, 'PUT')[0], 200)
        self.assertEqual(api.request(BASE + '/config', {'revision': 0, 'enabled': False}, 'PUT')[0], 409)
        status, _, result = api.request(BASE + '/upstreams?q=Example&limit=1')
        self.assertEqual(status, 200)
        self.assertEqual(result['total'], 1)
        self.assertNotIn('password', str(result))
        node = result['upstreams'][0]['node_id']
        target = BASE + '/upstreams/' + node + '/probe'
        self.assertEqual(api.request(target, {'url': 'http://127.0.0.1'})[0], 400)
        status, _, job = api.request(target, {})
        self.assertEqual(status, 200)
        self.assertEqual(api.request(target, {})[0], 429)
        q.collect = lambda *_args: [evidence(api.store.network, 20)]
        self.assertTrue(q.tick())
        result = api.request(BASE + '/probes/' + job['task_id'])[2]
        self.assertEqual(result['status'], 'done')
        self.assertNotIn('password', str(result))
        self.assertEqual(api.request(ACC + '/paths', token='invalid')[0], 401)
        self.assertEqual(api.request(ACC + '/paths')[0], 200)
        switch = '/api/v1/net/admin/acceleration/switch'
        self.assertEqual(api.request(switch, {})[0], 400)
        self.assertEqual(api.request(switch, {'device_id': 'test', 'expected_revision': 1,
                                              'node_id': node, 'confirm': True})[0], 409)
        self.assertFalse(api.request(ACC + '/status')[2]['config']['dataplane_available'])


if __name__ == '__main__':
    unittest.main()
