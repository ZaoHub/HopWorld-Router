import ipaddress
import unittest
from unittest.mock import patch

from tests.net_support import Api, pool


POLICY_KEYS = {
    'schema_version', 'policy_id', 'revision', 'issued_at', 'expires_at', 'device_id', 'route_mode',
    'assignment', 'selection', 'fallback', 'dns', 'security', 'required_features',
}


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.api = Api()

    def tearDown(self):
        self.api.close()

    def test_pool_suggestions_avoid_overlaps_and_use_the_default_gateway(self):
        path = '/api/v1/net/admin/ip-pools'
        occupied = [ipaddress.ip_network('10.253.0.0/23'), ipaddress.ip_network('fd01::/64')]
        with patch('router.network.ipam.local_networks', return_value=(occupied, False)):
            pool(self.api.store, '10.253.2.128/25', name='existing')
            status, _, view = self.api.request(path)
            self.assertEqual(status, 200, view)
            self.assertEqual(view['conflict_check'], 'complete')
            first = view['suggested_ipv4_pools'][0]
            self.assertEqual(first, {'cidr': '10.253.3.0/24', 'gateway': '10.253.3.1'})
            status, _, result = self.api.request(path, {'name': 'recommended', 'cidr': first['cidr']})
            self.assertEqual(status, 200, result)
            updated = self.api.request(path)[2]
            self.assertNotIn(first, updated['suggested_ipv4_pools'])
            network = next(item for item in updated['networks'] if item['name'] == 'recommended')
            self.assertEqual(network['gateway4'], first['gateway'])

    def enroll(self, features):
        _status, _headers, pairing = self.api.request('/api/v1/net/pairings', {})
        status, headers, body = self.api.request('/api/v1/net/devices/enroll', {
            'pairing_code': pairing['code'], 'name': 'mac', 'platform': 'macos',
            'public_key': 'pubkey-macos-1', 'features': features, 'mdm': False,
        }, origin=False)
        self.assertEqual(status, 200, body)
        self.token = body['token']
        return body, headers

    def test_policy_document_and_etag(self):
        body, _headers = self.enroll(['proxy_only', 'dns_guard'])
        self.assertEqual(set(body['policy']), POLICY_KEYS)
        self.assertEqual(body['policy']['schema_version'], 'HW-NET-1')
        self.assertIsNone(body['policy']['assignment']['ipv4'])
        status, headers, document = self.api.request('/api/v1/net/policies/active', token=self.token, auth=False, origin=False)
        self.assertEqual(status, 200)
        tag = next(value for key, value in headers.items() if key.lower() == 'etag')
        again, again_headers, empty = self.api.request(
            '/api/v1/net/policies/active', token=self.token, auth=False, origin=False,
            headers={'If-None-Match': tag},
        )
        self.assertEqual(again, 304)
        self.assertEqual(next(value for key, value in again_headers.items() if key.lower() == 'etag'), tag)
        self.assertEqual(empty, {})
        self.assertEqual(document['device_id'], body['device_id'])

    def test_hopworld_enrollment_capabilities_and_legacy_token_aliases(self):
        pairing = self.api.request('/api/v1/net/pairings', {})[2]
        status, headers, body = self.api.request('/api/v1/net/devices/enroll', {
            'pairing_code': pairing['code'], 'name': 'HopWorld', 'public_key': 'pubkey-hw-net',
            'capabilities': {'platform': 'ios', 'os_version': '18', 'app_version': '1.0',
                             'features': ['proxy_only', 'per_app_routing']},
        }, origin=False)
        self.assertEqual(status, 200, body)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertEqual(body['allowed_modes'], ['client_direct'])
        self.assertEqual(body['features'], ['proxy_only'])
        self.assertEqual(body['access_token'], body['token'])
        self.assertEqual(body['expires_at'], body['token_expires_at'])
        self.assertEqual(self.api.request('/api/v1/net/devices/me', token=body['access_token'])[0], 200)

    def test_every_required_error_code_has_the_contract_shape(self):
        missing = self.api.request('/api/v1/net/devices/me', auth=False, origin=False)
        self.assertEqual(missing[2]['error']['code'], 'UNAUTHORIZED')
        body, _headers = self.enroll(['l3_tunnel', 'dns_guard', 'kill_switch'])
        self.api.request(f"/api/v1/net/devices/{body['device_id']}", method='DELETE', token=self.token, auth=False, origin=False)
        revoked = self.api.request('/api/v1/net/devices/me', token=self.token, auth=False, origin=False)
        self.assertEqual(revoked[2]['error']['code'], 'DEVICE_REVOKED')
        expired = self.api.request('/api/v1/net/devices/enroll', {
            'pairing_code': 'NOPE', 'name': 'mac', 'platform': 'macos', 'public_key': 'pubkey-macos-1',
            'features': ['proxy_only'], 'mdm': False,
        }, origin=False)
        self.assertEqual(expired[2]['error']['code'], 'PAIRING_EXPIRED')
        unsupported = self.api.request('/api/v1/net/devices/enroll', {
            'pairing_code': self.api.request('/api/v1/net/pairings', {})[2]['code'],
            'name': 'mac', 'platform': 'macos', 'public_key': 'pubkey-macos-1', 'features': ['tun'], 'mdm': False,
        }, origin=False)
        self.assertEqual(unsupported[2]['error']['code'], 'CAPABILITY_UNSUPPORTED')
        conflict = self.api.request('/api/v1/net/admin/ip-pools', {'name': 'public', 'cidr': '1.2.3.0/24', 'family': 'ipv4'})
        self.assertEqual(conflict[2]['error']['code'], 'IP_CONFLICT')
        pool(self.api.store, '10.253.8.0/30', name='tiny', lease_ttl_seconds=3600)
        holders = []
        allocations = []
        for index in range(2):
            paired = self.api.request('/api/v1/net/pairings', {})[2]
            enrolled = self.api.request('/api/v1/net/devices/enroll', {
                'pairing_code': paired['code'], 'name': f'n{index}', 'platform': 'macos',
                'public_key': f'pubkey-{index}-long', 'features': ['l3_tunnel', 'dns_guard', 'kill_switch'], 'mdm': False,
            }, origin=False)[2]
            holders.append(enrolled['token'])
            allocations.append(self.api.request(
                '/api/v1/net/devices/me/leases', {'family': 'ipv4', 'idempotency_key': f'k{index}'},
                token=enrolled['token'], auth=False, origin=False,
            ))
        self.assertEqual(allocations[0][0], 200, allocations[0][2])
        self.assertEqual(allocations[1][2]['error']['code'], 'IP_POOL_EXHAUSTED')
        self.assertTrue(allocations[1][2]['error']['retryable'])
        stale = self.api.request('/api/v1/net/devices/me/selection', {
            'route_mode': 'client_direct', 'expected_revision': 0,
        }, method='PUT', token=holders[1], auth=False, origin=False)
        self.assertEqual(stale[2]['error']['code'], 'POLICY_STALE')
        unavailable = self.api.request('/api/v1/net/devices/me/selection', {
            'route_mode': 'router_gateway', 'country_code': 'JP', 'egress_pool_id': 'missing',
        }, method='PUT', token=holders[1], auth=False, origin=False)
        self.assertEqual(unavailable[2]['error']['code'], 'EGRESS_UNAVAILABLE')
        upstream = self.api.request('/api/v1/net/admin/egress-nodes', {
            'kind': 'remote_proxy', 'country_code': 'JP', 'upstream_ref': 'missing-upstream',
        })
        self.assertEqual(upstream[2]['error']['code'], 'UPSTREAM_UNSUPPORTED')
        for code in ('DNS_GUARD_FAILED', 'CONFIG_APPLY_FAILED'):
            self.assertIn(code, __import__('router.network.errors', fromlist=['CODES']).CODES)
        sample = stale[2]['error']
        self.assertEqual(set(sample), {'code', 'message', 'retryable', 'request_id'})
        self.assertTrue(sample['request_id'].startswith('req-'))


if __name__ == '__main__':
    unittest.main()
