"""Verify scoped routing, NAT, DNS and fail-closed behavior in disposable Linux namespaces."""

from contextlib import ExitStack
from datetime import timedelta
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from router.network import egress_registry, enrollment, identity, ipam, policy_engine
from router.network.errors import NetError, iso
from router.server import Store
from tests.e2e_wireguard import ROUTER_NS, CLIENT_NS, call, client

TARGET = '93.184.216.34'
UNDERLAY = '192.0.2.1'
EGRESSES = ('hwr-l3-exit1', 'hwr-l3-exit2')

ECHO = """
import json, socket, ssl, sys, threading
target, gateway, folder, index = sys.argv[1:]
def echo(bind):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind(bind)
        while True:
            data, source = listener.recvfrom(512)
            listener.sendto(data, source)
threads = [threading.Thread(target=echo, args=(address,), daemon=True)
           for address in [(gateway, 53), (target, 5301)]]
for thread in threads:
    thread.start()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(folder + '/cert.pem', folder + '/key.pem')
with socket.create_server((target, 443)) as listener:
    print('ready', flush=True)
    while True:
        raw, peer = listener.accept()
        try:
            with ctx.wrap_socket(raw, server_side=True) as conn:
                conn.recv(4096)
                body = json.dumps({'ip': '8.8.4.' + index, 'country_code': 'JP', 'geo_source': 'isolated fixture'}).encode()
                header = f'HTTP/1.1 200 OK\\r\\nContent-Length: {len(body)}\\r\\nX-Tunnel-Source: {peer[0]}\\r\\nConnection: close\\r\\n\\r\\n'
                conn.sendall(header.encode() + body)
        except OSError:
            raw.close()
"""

REQUEST = """
import socket, ssl, sys
ctx=ssl.create_default_context()
with ctx.wrap_socket(socket.create_connection((sys.argv[1], 443), timeout=2), server_hostname='echo.test') as sock:
    sock.sendall(b'GET / HTTP/1.1\\r\\nHost: echo.test\\r\\nConnection: close\\r\\n\\r\\n')
    print(sock.recv(4096).decode())
"""

DNS = """
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(2)
    s.connect((sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 53))
    s.send(b'router-dns-test')
    assert s.recv(128) == b'router-dns-test'
"""


def key(directory, name):
    private = call('wg', 'genkey').stdout
    path = Path(directory) / (name + '.key')
    path.touch(mode=0o600)
    path.write_bytes(private)
    return path, call('wg', 'pubkey', data=private).stdout.decode().strip()


def worker(directory):
    directory = Path(directory)
    backend = os.environ.get('HOPWORLD_TEST_L3_BACKEND', 'kernel_wireguard')
    store = Store(directory / 'router.db')
    network = store.network
    service = network.wireguard
    assert service.runtime.capabilities()['gateway_forwarding']
    parent = ipam.create_pool(network, 'e2e', {'name': 'test', 'cidr': '10.253.42.0/24',
                              'isolation_scope': 'l3-e2e', 'accept_unverified_conflict': True})
    ipam.create_pool(network, 'e2e', {'name': 'test', 'family': 'ipv6',
                     'isolation_scope': 'l3-e2e', 'accept_unverified_conflict': True})
    code = enrollment.create_pairing(network, 'e2e')['code']
    enrolled = enrollment.enroll(network, {'pairing_code': code, 'name': 'linux', 'platform': 'linux',
        'public_key': 'test-device-identity', 'features': ['l3_tunnel', 'wireguard', 'dns_guard', 'kill_switch']}, '192.0.2.2')
    device = identity.authenticate(network, enrolled['token'])
    lease = ipam.allocate(network, device, network_id=parent['network_id'])
    lease6 = ipam.allocate(network, device, family='ipv6', network_id=parent['network_id'])
    incoming = service.create({'network_id': parent['network_id'], 'backend': backend,
                              'endpoint': UNDERLAY + ':51820'})
    ck, public = key(directory, 'client')
    revision = policy_engine.publish(network, device['id'])['revision']
    for index, candidate in enumerate((lease, lease6)):
        service.register(device, {'wg_public_key': public, 'idempotency_key': f'l3-test-peer-{index}',
                                 'lease_id': candidate['id'], 'policy_revision': revision})
    service.lifecycle(incoming['id'], 'apply', {'confirm': True})
    peer = service.client_config(device)['peer']
    client('ip', 'link', 'add', 'wgclient', 'type', 'wireguard')
    client('wg', 'set', 'wgclient', 'private-key', str(ck), 'peer', peer['public_key'],
           'endpoint', peer['endpoint'], 'allowed-ips', '0.0.0.0/0,::/0')
    client('ip', 'address', 'add', lease['address'] + '/32', 'dev', 'wgclient')
    client('ip', 'link', 'set', 'wgclient', 'mtu', '1420', 'up')
    gateway = next(value.split('/')[0] for value in peer['allowed_ips'] if ':' not in value)
    gateway6 = next(value.split('/')[0] for value in peer['allowed_ips'] if ':' in value)
    for address in (TARGET, gateway, '198.18.10.1'):
        client('ip', 'route', 'add', address + '/32', 'dev', 'wgclient')
    client('ip', '-6', 'route', 'add', '2001:db8::1/128', 'dev', 'wgclient')
    client('ip', '-6', 'address', 'add', lease6['address'] + '/128', 'dev', 'wgclient', 'nodad')
    client('ip', '-6', 'route', 'add', gateway6 + '/128', 'dev', 'wgclient')
    client('ping', '-6', '-c', '1', '-W', '2', gateway6)

    def request():
        return client(sys.executable, '-c', REQUEST, TARGET, check=False)

    assert request().returncode
    outs, pools, nodes_by_exit = [], [], []
    with ExitStack() as stack:
        for index, ns in enumerate(EGRESSES, start=1):
            subnet = f'10.199.{index}'
            local_key, local_public = key(directory, f'out{index}')
            peer_key, peer_public = key(directory, f'exit{index}')
            out = f'''[Interface]
PrivateKey = {local_key.read_text().strip()}
Address = {subnet}.2/32
DNS = {subnet}.1
[Peer]
PublicKey = {peer_public}
Endpoint = 198.18.{index}.2:52000
AllowedIPs = 0.0.0.0/0
'''
            draft = service.import_upstream({'config': out, 'backend': backend})
            upstream = service.import_upstream({'config': out, 'backend': backend,
                                               'confirm': True, 'fingerprint': draft['fingerprint']})['interface']
            outs.append(upstream)
            for command in (
                ('ip', 'link', 'add', 'wgexit', 'type', 'wireguard'),
                ('wg', 'set', 'wgexit', 'private-key', str(peer_key), 'listen-port', '52000',
                 'peer', local_public, 'allowed-ips', f'{subnet}.2/32'),
                ('ip', 'address', 'add', f'{subnet}.1/24', 'dev', 'wgexit'),
                ('ip', 'link', 'set', 'wgexit', 'up'),
                ('ip', 'address', 'add', TARGET + '/32', 'dev', 'lo'),
            ):
                call('ip', 'netns', 'exec', ns, *command)
            echo = subprocess.Popen(['ip', 'netns', 'exec', ns, sys.executable, '-c', ECHO,
                                     TARGET, f'{subnet}.1', str(directory), str(index)], stdout=subprocess.PIPE)
            stack.callback(echo.wait, 5)
            stack.callback(echo.terminate)
            assert echo.stdout.readline() == b'ready\n'
            service.lifecycle(upstream['id'], 'apply', {'confirm': True})
            nodes = egress_registry.add_node(network, 'e2e', {'kind': 'wireguard_peer',
                         'upstream_ref': upstream['id'], 'country_code': 'JP'})
            node = next(n for n in nodes if n['upstream_ref'] == upstream['id'])
            nodes_by_exit.append(node['id'])
            observed = egress_registry.probe(network, 'e2e', node['id'])
            assert observed['status'] == 'verified' and observed['udp_ok'], observed
            egress_registry.save_pool(network, 'e2e', {'name': ns, 'country_code': 'JP', 'node_ids': [node['id']]})
            pools.append(next(p['id'] for p in egress_registry.pools_for_device(network)['egress_pools'] if p['name'] == ns))

        for index, pool in enumerate(pools, start=1):
            policy_engine.select(network, device, {'route_mode': 'router_gateway', 'country_code': 'JP',
                                 'egress_pool_id': pool, 'require_udp': True}, 'e2e')
            config = service.client_config(device)
            assert config['scope'] == 'policy_gateway' and config['peer']['allowed_ips'] == ['0.0.0.0/0', '::/0']
            print(f'Checking TLS, DNS and IPv6 guard for exit {index}', flush=True)
            response = request()
            assert response.returncode == 0 and f'X-Tunnel-Source: 10.199.{index}.2'.encode() in response.stdout, response
            client(sys.executable, '-c', DNS, gateway)
            client(sys.executable, '-c', DNS, TARGET, '5301')
            assert client('ping', '-6', '-c', '1', '-W', '1', '2001:db8::1', check=False).returncode
            assert client(sys.executable, '-c', DNS, TARGET, check=False).returncode
            assert client(sys.executable, '-c', DNS, '198.18.10.1', check=False).returncode
        print('IPv4 NAT switched between two authenticated WireGuard exits; DNS used only the selected gateway', flush=True)
        service.lifecycle(outs[1]['id'], 'stop', {'confirm': True})
        assert request().returncode
        fallback = call(sys.executable, '-c', REQUEST, TARGET)
        assert b'X-Tunnel-Source: 198.18.1.1' in fallback.stdout
        print('A working direct path remained available to Router; client traffic stayed blocked after the exit stopped', flush=True)
        loaded = Store(directory / 'router.db')
        policy_engine.rollback(loaded.network, device['id'], 'e2e')
        assert b'X-Tunnel-Source: 10.199.1.2' in request().stdout
        snapshot = loaded.network.directory / 'active.json'
        previous = snapshot.read_bytes()
        try:
            policy_engine.select(loaded.network, device, {'egress_pool_id': pools[1]}, 'e2e')
        except NetError as ex:
            assert ex.code == 'WG_INTERFACE_NOT_READY', ex.code
        else:
            raise AssertionError('Policy selected a stopped exit')
        assert snapshot.read_bytes() == previous
        assert b'X-Tunnel-Source: 10.199.1.2' in request().stdout
        print('Recovery, policy rollback and rejection of a stopped exit verified', flush=True)

        net = loaded.network
        wg = net.wireguard
        wg.lifecycle(outs[1]['id'], 'apply', {'confirm': True})
        egress_registry.probe(net, 'e2e', nodes_by_exit[1])
        combined = egress_registry.save_pool(net, 'e2e', {'name': 'combined', 'country_code': 'JP',
            'failure_mode': 'same_region', 'node_ids': nodes_by_exit})
        combined_id = next(pool['id'] for pool in combined['pools'] if pool['name'] == 'combined')
        combined_policy = policy_engine.select(net, device, {'egress_pool_id': combined_id, 'fallback': 'same_region'}, 'e2e')
        first = nodes_by_exit.index(combined_policy['selection']['node_id'])
        failed = 1 - first
        result = policy_engine.switch_gateway(net, device['id'], combined_policy['revision'], nodes_by_exit[failed])
        assert result['applied']
        assert f'X-Tunnel-Source: 10.199.{failed + 1}.2'.encode() in request().stdout
        try:
            policy_engine.switch_gateway(net, device['id'], combined_policy['revision'], nodes_by_exit[first])
        except NetError as ex:
            assert ex.code == 'POLICY_STALE', ex.code
        else:
            raise AssertionError('Stale manual switch changed policy')
        assert net.quality.config()['dataplane_available']
        assert net.quality.events({}, device_id=device['id'])['events'][0]['action'] == 'acceleration.switch.applied'
        assert any(path['egress_id'] == nodes_by_exit[first] and path['switch_eligible']
                   for path in net.quality.device_paths(device)['paths'])
        alternate = first
        net.quality.save_config({'revision': 0, 'enabled': True, 'auto_switch_enabled': True})
        call('ip', '-n', EGRESSES[failed], 'link', 'set', 'wgexit', 'down')
        instant = net.now()
        net.now = lambda: instant + timedelta(seconds=65)
        wg._probe_due[nodes_by_exit[alternate]] = time.monotonic() + 60
        wg.refresh_egress()
        assert f'X-Tunnel-Source: 10.199.{alternate + 1}.2'.encode() in request().stdout
        assert net.quality.events({}, device_id=device['id'])['events'][0]['details_redacted']['reason'] == 'wireguard_failure'
        print('Manual and automatic failover switched new connections to verified same-country exits', flush=True)
        active_node = nodes_by_exit[alternate]
        cutoff = net.now() - egress_registry.EVIDENCE_TTL + timedelta(seconds=4)
        with wg.transaction() as db:
            db.execute('UPDATE net_egress_probes SET ts=? WHERE rowid=(SELECT MAX(rowid) FROM net_egress_probes WHERE node_id=?)',
                       (iso(cutoff), active_node))
            wg.reconcile(db)
        assert request().returncode == 0
        time.sleep(4.2)
        assert request().returncode
        assert wg.client_config(device)['peer']['allowed_ips'] == ['0.0.0.0/0', '::/0']
        assert egress_registry.probe(net, 'e2e', active_node)['status'] == 'verified'
        assert request().returncode == 0
        print('Kernel lease timeout blocked stale evidence; fresh routed probes restored it', flush=True)
        enrollment.revoke(net, device['id'], 'e2e')
        assert request().returncode
        print('Device revocation removed forwarding', flush=True)


def cleanup(name):
    result = call('ip', 'netns', 'pids', name, check=False)
    for pid in result.stdout.split():
        try:
            os.kill(int(pid), signal.SIGTERM)
        except ProcessLookupError:
            pass
    call('ip', 'netns', 'delete', name, check=False)


def run():
    with TemporaryDirectory(prefix='hwr-l3-') as root, ExitStack() as stack:
        for name in (ROUTER_NS, CLIENT_NS, *EGRESSES):
            call('ip', 'netns', 'add', name)
            stack.callback(cleanup, name)
            call('ip', '-n', name, 'link', 'set', 'lo', 'up')
        for index, name in enumerate((CLIENT_NS, *EGRESSES)):
            left, right = f'hwrt{index}', f'hwpeer{index}'
            prefix = '192.0.2' if index == 0 else f'198.18.{index}'
            call('ip', 'link', 'add', left, 'netns', ROUTER_NS, 'type', 'veth', 'peer', 'name', right, 'netns', name)
            for namespace, link, addr in ((ROUTER_NS, left, prefix + '.1'), (name, right, prefix + '.2')):
                call('ip', '-n', namespace, 'addr', 'add', addr + '/30', 'dev', link)
                call('ip', '-n', namespace, 'link', 'set', link, 'up')
        call('ip', '-n', ROUTER_NS, 'route', 'add', 'default', 'via', '198.18.1.2')
        call('ip', '-n', ROUTER_NS, '-6', 'addr', 'add', '2001:db8::2/64', 'dev', 'hwrt1', 'nodad')
        call('ip', '-n', EGRESSES[0], '-6', 'addr', 'add', '2001:db8::1/64', 'dev', 'hwpeer1', 'nodad')
        call('ip', '-n', EGRESSES[0], '-6', 'route', 'add', 'default', 'via', '2001:db8::2')
        call('ip', 'netns', 'exec', ROUTER_NS, 'sysctl', '-qw', 'net.ipv6.conf.all.forwarding=1')
        call('ip', 'netns', 'exec', ROUTER_NS, 'ping', '-6', '-c', '1', '-W', '2', '2001:db8::1')
        call('ip', 'netns', 'exec', ROUTER_NS, 'sysctl', '-qw', 'net.ipv4.ip_forward=1')
        call('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=echo.test',
             '-addext', 'subjectAltName=DNS:echo.test', '-out', root + '/cert.pem', '-keyout', root + '/key.pem')
        identity_path = root + '/age.identity'
        call('age-keygen', '-o', identity_path)
        recipient = call('age-keygen', '-y', identity_path).stdout.decode().strip()
        subprocess.run(['ip', 'netns', 'exec', ROUTER_NS, sys.executable, __file__, '--worker', root], check=True, timeout=100, env={
            **os.environ, 'HOPWORLD_WG_RUNTIME': 'isolated', 'HOPWORLD_WG_L3': '1',
            'HOPWORLD_WG_AGE_IDENTITY': identity_path, 'HOPWORLD_WG_AGE_RECIPIENT': recipient,
            'HOPWORLD_QUALITY_HTTPS_URL': 'https://echo.test/', 'HOPWORLD_QUALITY_HTTPS_IP': TARGET,
            'HOPWORLD_QUALITY_UDP_IP': TARGET, 'HOPWORLD_QUALITY_UDP_PORT': '5301',
            'SSL_CERT_FILE': root + '/cert.pem',
        })


if __name__ == '__main__':
    worker(sys.argv[2]) if len(sys.argv) > 2 else run()
