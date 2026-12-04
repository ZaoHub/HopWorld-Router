import base64
import json
import os
from contextlib import closing
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

from net_support import Api, pool
from router.egress_guard import wireguard_rules
from router.network.errors import NetError
from router.network.wireguard.config import parse, render
from router.network.wireguard.migrations import rollback


NET = '/api/v1/net'
ADMIN = NET + '/admin/wireguard'
DEVICE = NET + '/devices/me/wireguard'


def key(byte):
    return base64.b64encode(bytes([byte]) * 32).decode()


def sample():
    return f'''[Interface]
PrivateKey = {key(1)}
Address = 10.200.0.2/24, fd00:feed::2/64
DNS = 10.200.0.1
MTU = 1380

[Peer]
PublicKey = {key(2)}
PresharedKey = {key(3)}
Endpoint = [2001:db8::2]:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
'''


class WireGuardConfigTests(unittest.TestCase):
    def test_preview_separates_key_material_and_renders_only_wg_fields(self):
        spec, secrets = parse(sample())
        self.assertNotIn(key(1), json.dumps(spec))
        self.assertNotIn(key(3), json.dumps(spec))
        result = render(spec, secrets)
        self.assertIn(key(1), result)
        self.assertIn(key(3), result)
        self.assertNotIn('DNS', result)
        self.assertNotIn('Address', result)
        self.assertNotIn('MTU', result)

    def test_rejects_executable_or_ambiguous_import_options(self):
        for content in (
            sample().replace('MTU = 1380', 'PostUp = touch /tmp/never'),
            sample().replace('MTU = 1380', 'Table = auto'),
            sample().replace('MTU = 1380', 'MTU = 1380\nMTU = 1420'),
            sample().replace('::/0', '10.0.0.0/8'),
            sample().replace('[2001:db8::2]:51820', '127.0.0.1:0'),
            sample().replace('[2001:db8::2]:51820', 'user@other.test:51820'),
            sample().replace(key(3), 'a file path'),
        ):
            with self.subTest(config_case=content.count('\n')), self.assertRaises(NetError) as error:
                parse(content)
            self.assertEqual(error.exception.code, 'WG_CONFIG_INVALID')

    def test_guard_scopes_to_managed_link_and_bounds_lease(self):
        rules = wireguard_rules('hwi-0123456789', 'hwg_0123456789', 'hopworld-k7:' + 'a' * 32,
                                [('10.20.0.2', '10.20.0.1', 60), ('fd00::2', 'fd00::1', 90)])
        self.assertIn('fd00::2 timeout 90s', rules)
        self.assertIn('ip daddr 10.20.0.1 icmp type echo-request accept', rules)
        self.assertIn('iifname "hwi-0123456789" counter drop', rules)
        self.assertIn('oifname "hwi-0123456789" counter drop', rules)

    def test_gateway_dns_udp_is_restricted_to_the_tunnel_resolver(self):
        rules = wireguard_rules('hwi-0123456789', 'hwg_0123456789', 'hopworld-k7:' + 'a' * 32,
                                [('10.20.0.2', '10.20.0.1', 60)],
                                [('10.20.0.2', '10.20.0.1', 60, 'hwo-0123456789',
                                  0x40000001, '10.2.0.2', '10.2.0.1', False, 1240)])
        self.assertIn('ip daddr 10.20.0.1 meta l4proto { tcp, udp } th dport 53 dnat ip to 10.2.0.1', rules)
        self.assertIn('ct status dnat ip daddr 10.2.0.1 meta l4proto { tcp, udp } th dport 53 accept', rules)
        self.assertIn('meta l4proto { tcp, icmp } accept', rules)


class WireGuardContractTests(unittest.TestCase):
    def setUp(self):
        self.api = Api()
        self.addCleanup(self.api.close)

    def get(self, path, **kwargs):
        status, _, value = self.api.request(path, **kwargs)
        self.assertEqual(status, 200, value)
        return value

    def check_error(self, code, path, **kwargs):
        status, _, value = self.api.request(path, **kwargs)
        self.assertGreaterEqual(status, 400)
        self.assertEqual(value['error']['code'], code, value)

    def enroll(self, name):
        pairing = self.get(NET + '/pairings', data={})
        return self.get(NET + '/devices/enroll', data={
            'pairing_code': pairing['code'], 'platform': 'linux', 'name': name, 'public_key': 'identity-' + name,
            'features': ['l3_tunnel', 'wireguard'],
        })

    def test_disabled_draft_permissions_and_revision(self):
        self.check_error('UNAUTHORIZED', NET + '/wireguard/capabilities', auth=False)
        caps = self.get(NET + '/wireguard/capabilities')
        self.assertIn('kernel_wireguard', caps['backends'])
        self.assertFalse(caps['gateway_forwarding'])
        parent = pool(self.api.store)
        data = {'network_id': parent['network_id'], 'endpoint': 'vpn.example.com:51820'}
        self.check_error('UNAUTHORIZED', ADMIN + '/interfaces', data=data, origin=False)
        draft = self.get(ADMIN + '/interfaces', data=data)
        self.assertEqual(draft['desired_state'], 'disabled')
        self.assertEqual(self.get(ADMIN + '/interfaces')['interfaces'][0]['actual_state'], 'disabled')
        path = ADMIN + '/interfaces/' + draft['id']
        changed = self.get(path, data={'confirm': True, 'revision': 1, 'mtu': 1400}, method='PATCH')
        self.assertEqual(changed['revision'], 2)
        self.check_error('POLICY_STALE', path, data={'confirm': True, 'revision': 1, 'mtu': 1380}, method='PATCH')
        if caps['management_only']:
            self.check_error('WIREGUARD_UNSUPPORTED', path + '/apply', data={'confirm': True})
            self.assertEqual(self.get(ADMIN + '/interfaces')['interfaces'][0]['actual_state'], 'disabled')

    def test_userspace_install_allows_only_the_fixed_systemd_service(self):
        path = ADMIN + '/userspace-install'
        self.check_error('UNAUTHORIZED', path, data={'confirm': True}, origin=False)
        self.check_error('UNAUTHORIZED', path, data={'confirm': True, 'package': 'other'})
        loaded = 'LoadState=loaded\nActiveState=inactive\nResult=success\n'
        runtime = self.api.store.network.wireguard.runtime
        with patch.object(runtime, 'capabilities', return_value={'platform': 'Linux'}), \
                patch('router.network.wireguard.api.subprocess.run') as run:
            run.return_value.stdout = loaded
            self.assertEqual(self.get(path)['state'], 'idle')
            self.assertEqual(self.get(path, data={'confirm': True})['state'], 'installing')
            self.assertEqual(run.call_args.args[0], [
                '/usr/bin/sudo', '-n', '/usr/bin/systemctl', 'start', '--no-block',
                'hopworld-k7-userspace-install.service',
            ])

    def test_lease_binding_idempotency_and_revocation(self):
        parent = pool(self.api.store)
        self.get(ADMIN + '/interfaces', data={'network_id': parent['network_id'], 'endpoint': 'wg.example:51820'})
        alice, bob = self.enroll('alice'), self.enroll('bob')
        lease = self.get(NET + '/devices/me/leases', data={}, token=alice['token'])
        alice_policy = self.get(NET + '/policies/active', token=alice['token'])
        bob_policy = self.get(NET + '/policies/active', token=bob['token'])
        entry = {'wg_public_key': key(2), 'lease_id': lease['id'], 'idempotency_key': 'peer-00001',
                 'policy_revision': alice_policy['revision']}
        self.check_error('WG_PEER_CONFLICT', DEVICE + '/peer',
                         data={**entry, 'policy_revision': bob_policy['revision']}, token=bob['token'])
        peer = self.get(DEVICE + '/peer', data=entry, token=alice['token'])
        self.assertEqual(self.get(DEVICE + '/peer', data=entry, token=alice['token']), peer)
        bob_lease = self.get(NET + '/devices/me/leases', data={}, token=bob['token'])
        bob_policy = self.get(NET + '/policies/active', token=bob['token'])
        self.check_error('WG_PEER_CONFLICT', DEVICE + '/peer', data={
            **entry, 'lease_id': bob_lease['id'], 'policy_revision': bob_policy['revision'],
        }, token=bob['token'])
        self.assertEqual(self.get(DEVICE + '/status', token=bob['token'])['peers'], [])
        self.assertEqual(self.get(DEVICE + '/status', token=alice['token'])['peers'][0]['allowed_ips'],
                         [lease['address'] + '/32'])
        self.check_error('WG_INTERFACE_NOT_READY', DEVICE + '/config', token=alice['token'])
        self.get(NET + '/devices/' + alice['device_id'], method='DELETE')
        self.assertEqual(self.get(ADMIN + '/peers')['peers'], [])

    def test_migration_snapshot_and_rollback_preserve_hw_net(self):
        store = self.api.store
        saved = Path(store.data_dir) / 'router.db-before-hw-wg-1.db'
        self.assertEqual(os.stat(saved).st_mode & 0o777, 0o600)
        with closing(sqlite3.connect(saved)) as db:
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn('net_ip_leases', tables)
        self.assertNotIn('wg_interfaces', tables)
        rollback(store)
        with store.connect() as db:
            self.assertIsNotNone(db.execute("SELECT name FROM sqlite_master WHERE name='net_devices'").fetchone())
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='wg_interfaces'").fetchone())

    def test_redacted_upstream_preview_and_confirmation(self):
        path = ADMIN + '/upstreams/import'
        preview = self.get(path, data={'config': sample()})
        self.assertFalse(preview['imported'])
        self.assertNotIn(key(1), json.dumps(preview))
        self.assertNotIn(key(3), json.dumps(preview))
        self.check_error('WG_CONFIG_INVALID', path, data={
            'config': sample(), 'backend': 'wireguard_go', 'confirm': True, 'fingerprint': preview['fingerprint'],
        })
        self.assertEqual(self.get(ADMIN + '/interfaces')['interfaces'], [])

    def test_registered_wireguard_exit_keeps_its_display_name(self):
        runtime = self.api.store.network.wireguard.runtime
        import_path = ADMIN + '/upstreams/import'
        payload = {'config': sample()}
        preview = self.get(import_path, data=payload)
        with patch.object(runtime, 'public_key', return_value=key(4)), \
                patch.object(runtime, 'encrypt', return_value='encrypted'):
            interface = self.get(import_path, data={
                **payload, 'confirm': True, 'fingerprint': preview['fingerprint'],
            })['interface']
        path = NET + '/admin/egress-nodes'
        self.assertIn(interface['id'], [item['id'] for item in self.get(path)['upstreams']])
        self.get(path, data={'kind': 'wireguard_peer', 'upstream_ref': interface['id'], 'country_code': 'JP'})
        view = self.get(path)
        self.assertNotIn(interface['id'], [item['id'] for item in view['upstreams']])
        self.assertEqual(view['nodes'][0]['title'], interface['name'])
