"""Real WireGuard integration test. Run as root inside a disposable Linux VM.

Usage: PYTHONPATH=. python3 tests/e2e_wireguard.py kernel_wireguard wireguard_go
"""

import ipaddress
import json
import os
import socket
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from router.network import egress_registry, enrollment, identity, ipam, policy_engine
from router.network.errors import NetError
from router.server import Store


ROUTER_NS = 'hwr-wireguard'
CLIENT_NS = 'hwr-wg-client'
TARGET_NS = 'hwr-wg-target'
ROUTER_IP = '192.0.2.1'
CLIENT_IP = '192.0.2.2'
TARGET_IP = '198.51.100.2'


def call(*args, data=None, check=True):
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=15, check=False)
    if check and result.returncode:
        raise RuntimeError(f'{args[:4]} failed: {result.stderr.decode().strip()}')
    return result


def client(*args, **kwargs):
    return call('ip', 'netns', 'exec', CLIENT_NS, *args, **kwargs)


def worker(backend, directory):
    store = Store(Path(directory) / 'router.db')
    network = store.network
    wg = network.wireguard
    assert not wg.runtime.capabilities()['management_only'], wg.runtime.capabilities()
    parent = ipam.create_pool(network, 'e2e', {'name': 'E2E', 'cidr': '10.253.42.0/24',
                              'isolation_scope': 'wireguard-e2e', 'accept_unverified_conflict': True})
    ipam.create_pool(network, 'e2e', {'name': 'E2E', 'family': 'ipv6',
                     'isolation_scope': 'wireguard-e2e', 'accept_unverified_conflict': True})
    with store.connect() as db:
        gateways = db.execute('SELECT gateway4,gateway6 FROM net_virtual_networks WHERE id=?',
                              (parent['network_id'],)).fetchone()
    pair = enrollment.create_pairing(network, 'e2e')
    enrolled = enrollment.enroll(network, {'name': 'vm-client', 'platform': 'linux',
                                 'public_key': 'independent-api-identity', 'pairing_code': pair['code'],
                                 'features': ['wireguard', 'l3_tunnel']}, CLIENT_IP)
    device = identity.authenticate(network, enrolled['token'])
    leases = [ipam.allocate(network, device, family=family, network_id=parent['network_id'])
              for family in ('ipv4', 'ipv6')]
    policy = policy_engine.publish(network, device['id'])
    private = call('wg', 'genkey').stdout
    public = call('wg', 'pubkey', data=private).stdout.decode().strip()
    draft = wg.create({'network_id': parent['network_id'], 'backend': backend,
                       'endpoint': ROUTER_IP + ':51820'})
    for index, lease in enumerate(leases):
        wg.register(device, {'wg_public_key': public, 'lease_id': lease['id'],
                             'idempotency_key': f'e2e-peer-{index}', 'policy_revision': policy['revision']})
    routes = [call('ip', family, 'route', 'show', 'default').stdout for family in ('-4', '-6')]
    active = wg.lifecycle(draft['id'], 'apply', {'confirm': True})
    assert active['state'] == 'running' and active['backend'] == backend, active
    client_cfg = wg.client_config(device)['configs'][0]
    assert len(client_cfg['interface']['address']) == 2
    client('ip', 'link', 'add', 'wgclient', 'type', 'wireguard')
    key_path = Path(directory) / 'client.key'
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as target:
        target.write(private)
    try:
        client('wg', 'set', 'wgclient', 'private-key', str(key_path), 'peer', client_cfg['peer']['public_key'],
               'endpoint', client_cfg['peer']['endpoint'], 'allowed-ips',
               ','.join(client_cfg['peer']['allowed_ips'] + [ROUTER_IP + '/32', TARGET_IP + '/32']))
    finally:
        key_path.unlink()
    for address in client_cfg['interface']['address']:
        client('ip', 'address', 'add', address, 'dev', 'wgclient')
    client('ip', 'link', 'set', 'wgclient', 'up')
    for gateway in gateways:
        ip = ipaddress.ip_address(gateway)
        client('ip', 'route', 'add', f'{ip}/{ip.max_prefixlen}', 'dev', 'wgclient')
        client('ping', f'-{ip.version}', '-c', '2', '-W', '2', gateway)
    assert client('ping', '-c', '1', '-W', '1', '-I', 'wgclient', ROUTER_IP, check=False).returncode
    call('ping', '-c', '1', '-W', '1', TARGET_IP)
    client('ip', 'route', 'add', TARGET_IP + '/32', 'dev', 'wgclient')
    assert client('ping', '-c', '1', '-W', '1', TARGET_IP, check=False).returncode
    chain = call('nft', '-j', 'list', 'chain', 'inet', 'hwg_' + draft['name'][-10:], 'forward').stdout
    assert any(expression.get('counter', {}).get('packets', 0) > 0
               for item in json.loads(chain)['nftables'] for expression in item.get('rule', {}).get('expr', []))
    samples = wg.peers(device['id'])['peers']
    assert all(peer['observed'] and peer['observed']['last_handshake_at'] and peer['observed']['rx_bytes']
               and peer['observed']['tx_bytes'] for peer in samples), samples
    print(f'{backend} inbound IPv4/IPv6 handshake, transfer and forward blocking observed', flush=True)

    edit = wg.edit(draft['id'], {'confirm': True, 'revision': draft['revision'], 'mtu': 1420})
    assert edit['revision'] == draft['revision'] + 1
    assert wg.lifecycle(draft['id'], 'apply', {'confirm': True})['backend'] == backend
    client('ping', '-4', '-c', '2', '-W', '2', gateways[0])
    print(f'{backend} configuration revision reapplied', flush=True)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as occupied:
        occupied.bind((ROUTER_IP, 0))
        used_port = occupied.getsockname()[1]
        failed = wg.edit(draft['id'], {'confirm': True, 'revision': edit['revision'],
                                      'listen_port': used_port, 'endpoint': f'{ROUTER_IP}:{used_port}'})
        try:
            wg.lifecycle(draft['id'], 'apply', {'confirm': True})
        except NetError as exc:
            assert exc.code in ('WG_PORT_CONFLICT', 'CONFIG_APPLY_FAILED'), exc.code
        else:
            raise AssertionError('applied revision on an occupied UDP port')
        current = wg.interfaces()['interfaces'][0]
        assert current['actual_state'] == 'running' and current['applied_revision'] == edit['revision'], current
        assert current['runtime']['port'] == 51820
    wg.edit(draft['id'], {'confirm': True, 'revision': failed['revision'],
                         'listen_port': 51820, 'endpoint': f'{ROUTER_IP}:51820'})
    print(f'{backend} occupied UDP port rejected and previous configuration restored', flush=True)
    wg.runtime.stop(draft)
    store = Store(Path(directory) / 'router.db')
    network = store.network
    wg = network.wireguard
    recovered = wg.interfaces()['interfaces'][0]
    assert recovered['actual_state'] == 'running' and recovered['applied_revision'] == edit['revision'], recovered
    client('ip', 'link', 'set', 'wgclient', 'down')
    client('ip', 'link', 'set', 'wgclient', 'up')
    for gateway in gateways:
        ip = ipaddress.ip_address(gateway)
        client('ip', 'route', 'replace', f'{ip}/{ip.max_prefixlen}', 'dev', 'wgclient')
    client('ping', '-4', '-c', '2', '-W', '2', gateways[0])
    print(f'{backend} running interface recovered from stored revision on Router restart', flush=True)

    enrollment.revoke(network, device['id'], 'e2e')
    assert not wg.peers(device['id'])['peers']
    assert client('ping', '-4', '-c', '1', '-W', '1', gateways[0], check=False).returncode
    assert client('ping', '-6', '-c', '1', '-W', '1', gateways[1], check=False).returncode
    assert wg.lifecycle(draft['id'], 'stop', {'confirm': True})['state'] == 'stopped'
    assert call('ip', 'link', 'show', draft['name'], check=False).returncode
    assert routes == [call('ip', family, 'route', 'show', 'default').stdout for family in ('-4', '-6')]
    print(f'{backend} revoked IPv4/IPv6 access, removed interface, preserved default routes', flush=True)

    upstream_text = f"""[Interface]
PrivateKey = {call('wg', 'genkey').stdout.decode().strip()}
Address = 10.199.0.2/24
DNS = 10.199.0.1
[Peer]
PublicKey = {public}
Endpoint = {CLIENT_IP}:51821
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 1
"""
    args = {'config': upstream_text, 'backend': backend}
    preview = wg.import_upstream(args)
    imported = wg.import_upstream({**args, 'fingerprint': preview['fingerprint'], 'confirm': True})['interface']
    node = egress_registry.add_node(network, 'e2e', {
        'kind': 'wireguard_peer', 'upstream_ref': imported['id'], 'country_code': 'JP',
        'capabilities': {'tcp': True, 'ipv4': True},
    })[0]
    assert node['status'] == 'unknown' and not node['configured_capabilities']['tcp']
    try:
        egress_registry.probe(network, 'e2e', node['id'])
    except NetError as exc:
        assert exc.code == 'UPSTREAM_UNSUPPORTED'
    else:
        raise AssertionError('WireGuard was eligible for verification without a routed egress')
    with store.connect() as db:
        ciphertext = db.execute('SELECT encrypted_keys FROM wg_interfaces WHERE id=?', (imported['id'],)).fetchone()[0]
    assert ciphertext.startswith(b'age-encryption.org/v1')
    assert 'PrivateKey' not in json.dumps(wg.interfaces())
    client('wg', 'set', 'wgclient', 'listen-port', '51821',
           'peer', imported['public_key'], 'allowed-ips', '10.199.0.2/32')
    assert wg.lifecycle(imported['id'], 'apply', {'confirm': True})['backend'] == backend
    for _ in range(12):
        own = next(item for item in wg.peers()['peers'] if item['interface_id'] == imported['id'])
        if own['observed'] and own['observed']['last_handshake_at']:
            break
        time.sleep(0.5)
    else:
        raise AssertionError('upstream did not handshake')
    assert routes == [call('ip', family, 'route', 'show', 'default').stdout for family in ('-4', '-6')]
    assert b'10.199.0.2' not in call('ip', 'address', 'show', 'dev', imported['name']).stdout
    assert wg.lifecycle(imported['id'], 'stop', {'confirm': True})['state'] == 'stopped'
    wg.delete(imported['id'], {'confirm': True})
    assert not egress_registry.admin_view(network)['nodes']
    print(f'{backend} upstream handshake, unchanged defaults and encrypted import verified', flush=True)


def run(backends):
    if sys.platform != 'linux' or os.geteuid() != 0 or not backends:
        raise SystemExit('Run inside a fresh Linux VM with root and select the WireGuard backend(s).')
    for backend in backends:
        with tempfile.TemporaryDirectory(prefix='hwr-k7-') as directory:
            created = []
            try:
                for namespace in (ROUTER_NS, CLIENT_NS, TARGET_NS):
                    call('ip', 'netns', 'add', namespace)
                    created.append(namespace)
                    call('ip', '-n', namespace, 'link', 'set', 'lo', 'up')
                call('ip', 'link', 'add', 'hwr-wg-rt', 'netns', ROUTER_NS, 'type', 'veth',
                     'peer', 'name', 'hwr-wg-cl', 'netns', CLIENT_NS)
                for namespace, name, address in ((ROUTER_NS, 'hwr-wg-rt', ROUTER_IP),
                                                 (CLIENT_NS, 'hwr-wg-cl', CLIENT_IP)):
                    call('ip', '-n', namespace, 'address', 'add', address + '/30', 'dev', name)
                    call('ip', '-n', namespace, 'link', 'set', name, 'up')
                call('ip', 'link', 'add', 'hwr-wg-rt2', 'netns', ROUTER_NS, 'type', 'veth',
                     'peer', 'name', 'hwr-wg-dst', 'netns', TARGET_NS)
                for namespace, name, address in ((ROUTER_NS, 'hwr-wg-rt2', '198.51.100.1'),
                                                 (TARGET_NS, 'hwr-wg-dst', TARGET_IP)):
                    call('ip', '-n', namespace, 'address', 'add', address + '/30', 'dev', name)
                    call('ip', '-n', namespace, 'link', 'set', name, 'up')
                call('ip', '-n', TARGET_NS, 'route', 'add', 'default', 'via', '198.51.100.1')
                call('ip', 'netns', 'exec', ROUTER_NS, 'sysctl', '-qw', 'net.ipv4.ip_forward=1')
                call('ip', '-n', ROUTER_NS, 'route', 'add', 'default', 'via', CLIENT_IP)
                identity_path = str(Path(directory) / 'age.identity')
                call('age-keygen', '-o', identity_path)
                recipient = call('age-keygen', '-y', identity_path).stdout.decode().strip()
                subprocess.run(['ip', 'netns', 'exec', ROUTER_NS, sys.executable, __file__,
                                '--worker', backend, directory], check=True, timeout=90, env={
                                    **os.environ, 'HOPWORLD_WG_RUNTIME': 'isolated',
                                    'HOPWORLD_WG_AGE_IDENTITY': identity_path,
                                    'HOPWORLD_WG_AGE_RECIPIENT': recipient,
                                })
            finally:
                for namespace in reversed(created):
                    call('ip', 'netns', 'delete', namespace, check=False)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--worker']:
        worker(*sys.argv[2:])
    else:
        run(sys.argv[1:])
