"""Verify scoped routing, NAT, DNS and fail-closed behavior in disposable Linux namespaces."""

import base64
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
from http.server import ThreadingHTTPServer
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from router.network import egress_registry, enrollment, identity, ipam, policy_engine
from router.network.errors import NetError, iso
from router.server import Store, make_handler
from tests.e2e_wireguard import ROUTER_NS, CLIENT_NS, call, client

TARGET = '93.184.216.34'
UNDERLAY = '192.0.2.1'
EGRESSES = ('hwr-l3-exit1', 'hwr-l3-exit2', 'hwr-l3-exit3')

ECHO = """
import json, socket, ssl, sys, threading
target, gateway, folder, index, country = sys.argv[1:]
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
                body = json.dumps({'ip': '8.8.4.' + index, 'country_code': country, 'geo_source': 'isolated fixture',
                                   'ip_type': 'residential' if country == 'JP' else 'hosting'}).encode()
                header = f'HTTP/1.1 200 OK\\r\\nContent-Length: {len(body)}\\r\\nX-Tunnel-Source: {peer[0]}\\r\\nConnection: close\\r\\n\\r\\n'
                conn.sendall(header.encode() + body)
        except OSError:
            raw.close()
"""

REQUEST = """
import socket, ssl, sys
ctx=ssl.create_default_context()
source = (sys.argv[2], 0) if len(sys.argv) > 2 else None
with ctx.wrap_socket(socket.create_connection((sys.argv[1], 443), timeout=2, source_address=source),
                     server_hostname='echo.test') as sock:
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
    parent = ipam.create_pool(network, 'e2e', {'name': 'JP', 'cidr': '10.253.42.0/24',
                              'isolation_scope': 'l3-e2e', 'accept_unverified_conflict': True})
    ipam.create_pool(network, 'e2e', {'name': 'JP', 'family': 'ipv6',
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
        return client(sys.executable, '-c', REQUEST, TARGET, lease['address'], check=False)

    assert request().returncode
    outs, pools, nodes_by_exit = [], [], []
    with ExitStack() as stack:
        def create_exit(index, ns, country):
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
                                     TARGET, f'{subnet}.1', str(directory), str(index), country], stdout=subprocess.PIPE)
            stack.callback(echo.wait, 5)
            stack.callback(echo.terminate)
            assert echo.stdout.readline() == b'ready\n'
            service.lifecycle(upstream['id'], 'apply', {'confirm': True})
            nodes = egress_registry.add_node(network, 'e2e', {'kind': 'wireguard_peer',
                         'upstream_ref': upstream['id'], 'country_code': country})
            node = next(n for n in nodes if n['upstream_ref'] == upstream['id'])
            observed = egress_registry.probe(network, 'e2e', node['id'])
            assert observed['status'] == 'verified' and observed['udp_ok'], observed
            assert observed['country_code'] == country, observed
            result = egress_registry.save_pool(network, 'e2e', {'name': ns, 'country_code': country, 'node_ids': [node['id']]})
            pool_id = next(pool['id'] for pool in result['pools'] if pool['name'] == ns)
            return upstream, node['id'], pool_id

        for index, ns in enumerate(EGRESSES[:2], start=1):
            upstream, node_id, pool_id = create_exit(index, ns, 'JP')
            outs.append(upstream)
            nodes_by_exit.append(node_id)
            pools.append(pool_id)

        for index, pool in enumerate(pools, start=1):
            policy_engine.select(network, device, {'route_mode': 'router_gateway', 'country_code': 'JP',
                                 'egress_pool_id': pool, 'require_udp': True}, 'e2e')
            config = service.client_config(device)
            assert config['scope'] == 'policy_gateway' and config['peer']['allowed_ips'] == ['0.0.0.0/0', '::/0']
            assert lease['address'] + '/32' in config['interface']['address']
            print(f'Checking TLS, DNS and IPv6 guard for exit {index}', flush=True)
            response = request()
            assert response.returncode == 0 and f'X-Tunnel-Source: 10.199.{index}.2'.encode() in response.stdout, response
            client(sys.executable, '-c', DNS, gateway)
            client(sys.executable, '-c', DNS, TARGET, '5301')
            assert client('ping', '-6', '-c', '1', '-W', '1', '2001:db8::1', check=False).returncode
            assert client(sys.executable, '-c', DNS, TARGET, check=False).returncode
            assert client(sys.executable, '-c', DNS, '198.18.10.1', check=False).returncode
        print('IPv4 NAT switched between two authenticated WireGuard exits; DNS used only the selected gateway', flush=True)
        assert Path('/proc/sys/net/ipv4/conf/all/rp_filter').read_text().strip() == '1'
        print(f'JP test node used assigned virtual IP {lease["address"]}', flush=True)

        _, us_node, us_exit = create_exit(3, EGRESSES[2], 'US')
        us_network = ipam.create_pool(network, 'e2e', {'name': 'US', 'cidr': '10.253.43.0/24',
                                     'isolation_scope': 'l3-e2e', 'accept_unverified_conflict': True})
        us_pairing = enrollment.create_pairing(network, 'e2e')['code']
        us_identity = enrollment.enroll(network, {'pairing_code': us_pairing, 'name': 'us-node',
            'platform': 'linux', 'public_key': 'us-test-device-identity',
            'features': ['l3_tunnel', 'wireguard', 'dns_guard', 'kill_switch']}, '192.0.2.2')
        us_device = identity.authenticate(network, us_identity['token'])
        us_lease = ipam.bind_static(network, 'e2e', us_device['id'], '10.253.43.20')
        us_gateway = service.create({'network_id': us_network['network_id'], 'backend': backend,
                                     'listen_port': 51821, 'endpoint': UNDERLAY + ':51821'})
        us_key, us_public_key = key(directory, 'us-client')
        service.register(us_device, {'wg_public_key': us_public_key, 'idempotency_key': 'us-test-peer',
                                     'lease_id': us_lease['id'],
                                     'policy_revision': policy_engine.publish(network, us_device['id'])['revision']})
        service.lifecycle(us_gateway['id'], 'apply', {'confirm': True})
        with ThreadingHTTPServer(('127.0.0.1', 0), make_handler(store, 'virtual-node-test-password')) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = f'http://127.0.0.1:{server.server_port}'
                credentials = base64.b64encode(b'admin:virtual-node-test-password').decode()
                payload = {'device_id': us_device['id'], 'lease_id': us_lease['id'], 'country_code': 'US',
                           'egress_pool_id': us_exit, 'expected_revision': policy_engine.publish(network, us_device['id'])['revision']}
                for ip_type, expected in (('residential', 409), ('hosting', 200), ('hosting', 409)):
                    req = Request(base + '/api/v1/net/admin/virtual-nodes',
                                  data=json.dumps({**payload, 'ip_type': ip_type}).encode(),
                                  headers={'Content-Type': 'application/json', 'Authorization': 'Basic ' + credentials,
                                           'Origin': base})
                    try:
                        with urlopen(req, timeout=8) as reply:
                            assert reply.status == expected, reply.status
                            policy = json.load(reply)
                            assert policy['fallback'] == 'block' and policy['assignment']['ipv4'] == '10.253.43.20/32'
                            assert policy['selection']['ip_type'] == 'hosting'
                    except HTTPError as error:
                        with error:
                            assert error.code == expected, (error.code, error.read())
            finally:
                server.shutdown()
                thread.join()
        us_config = service.client_config(us_device)
        assert us_config['interface']['address'] == [us_lease['address'] + '/32']
        assert us_config['scope'] == 'policy_gateway'
        client('ip', 'link', 'add', 'wgclientus', 'type', 'wireguard')
        client('wg', 'set', 'wgclientus', 'private-key', str(us_key), 'peer', us_config['peer']['public_key'],
               'endpoint', us_config['peer']['endpoint'], 'allowed-ips', ','.join(us_config['peer']['allowed_ips']))
        client('ip', 'address', 'add', us_config['interface']['address'][0], 'dev', 'wgclientus')
        client('ip', 'link', 'set', 'wgclientus', 'up')
        client('ip', 'route', 'replace', TARGET + '/32', 'dev', 'wgclientus')
        us_response = client(sys.executable, '-c', REQUEST, TARGET, us_lease['address'])
        assert b'X-Tunnel-Source: 10.199.3.2' in us_response.stdout, us_response
        assert b'"country_code": "US"' in us_response.stdout, us_response
        assert request().returncode, 'JP lease reached the US gateway through a peer to which it was not assigned'
        client('ip', 'route', 'replace', TARGET + '/32', 'dev', 'wgclient')
        jp_response = request()
        assert b'X-Tunnel-Source: 10.199.2.2' in jp_response.stdout and b'"country_code": "JP"' in jp_response.stdout, jp_response
        print(f'US test node used reserved virtual IP {us_lease["address"]}; peer rejected the JP source', flush=True)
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
        probe_later = time.monotonic() + 60
        wg._probe_due.update({nodes_by_exit[alternate]: probe_later, us_node: probe_later})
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
        for scope in ('all', 'default'):
            call('ip', 'netns', 'exec', ROUTER_NS, 'sysctl', '-qw', f'net.ipv4.conf.{scope}.rp_filter=1')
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
