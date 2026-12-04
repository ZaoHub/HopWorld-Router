"""K7 link lifecycle confined to an explicitly designated Linux netns."""

from datetime import datetime, timezone
import errno
import ipaddress
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import stat
import subprocess
import time

from router.egress_guard import wireguard_rules
from router.network.errors import NetError, iso
from router.network.wireguard.config import render
from router.network.wireguard import routing


class Runtime:
    def __init__(self):
        self.processes = {}

    @staticmethod
    def _tools():
        return {name: shutil.which(name) for name in ('wg', 'ip', 'nft', 'wireguard-go', 'age')}

    @staticmethod
    def _isolated():
        if platform.system() != 'Linux' or os.environ.get('HOPWORLD_WG_RUNTIME') != 'isolated':
            return False
        try:
            current = Path('/proc/self/ns/net')
            marker = Path('/run/netns/hwr-wireguard')
            caps = next(line.split()[1] for line in Path('/proc/self/status').read_text().splitlines()
                        if line.startswith('CapEff:'))
            if marker.is_symlink() or not current.samefile(marker) or not int(caps, 16) & (1 << 12):
                return False
            try:
                return not current.samefile('/proc/1/ns/net')
            except PermissionError:
                identity = Path('/run/hopworld-k7-net/host-netns-inode')
                info = identity.stat(follow_symlinks=False)
                return (stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
                        and current.stat().st_ino != int(identity.read_text().strip()))
        except (OSError, ValueError, StopIteration):
            return False

    @staticmethod
    def _identity():
        value = os.environ.get('HOPWORLD_WG_AGE_IDENTITY')
        if not value or not Path(value).is_absolute():
            return None
        try:
            info = Path(value).stat(follow_symlinks=False)
            if stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077:
                return value
        except OSError:
            pass
        return None

    def capabilities(self):
        tools = self._tools()
        linux = platform.system() == 'Linux'
        isolated = self._isolated()
        tools_ready = all(tools[name] for name in ('wg', 'ip', 'nft'))
        tun = linux and os.access('/dev/net/tun', os.R_OK | os.W_OK)
        vault = bool(tools['age'] and self._identity() and os.environ.get('HOPWORLD_WG_AGE_RECIPIENT'))
        l3 = bool(tools_ready and vault and self.forwarding_enabled())
        return {
            'platform': platform.system(), 'isolated_namespace': isolated, 'secrets_ready': vault,
            'management_only': not (isolated and tools_ready and vault),
            'backends': {'kernel_wireguard': {'eligible': bool(isolated and tools_ready), 'support': 'probe_on_start'},
                         'wireguard_go': {'eligible': bool(isolated and tools_ready and tools['wireguard-go'] and tun),
                                          'executable': bool(tools['wireguard-go']), 'tun': tun}},
            'tools': {name: bool(path) for name, path in tools.items()},
            'gateway_forwarding': l3, 'egress_routing': l3,
            'reason': ('隔离命名空间已启用 IPv4 策略转发，当前阻断公网 IPv6' if l3
                       else '仅允许隔离网络中的隧道验证' if isolated and tools_ready and vault
                       else '需要 Linux 专用网络命名空间、网络管理权限、WireGuard 工具和 age 密钥'),
        }

    def forwarding_enabled(self):
        if os.environ.get('HOPWORLD_WG_L3') != '1' or not self._isolated():
            return False
        try:
            return Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() == '1'
        except OSError:
            return False

    def probe(self, spec, target, udp_target):
        return routing.probe(self, spec, target, udp_target)

    def call(self, tool, *args, input=None, strict=True, pass_fds=()):
        binary = self._tools()[tool]
        if not binary:
            raise NetError('WIREGUARD_UNSUPPORTED', 'A WireGuard dependency is unavailable', 409)
        try:
            result = subprocess.run([binary, *args], input=input, capture_output=True, timeout=6,
                                    pass_fds=pass_fds,
                                    env={**os.environ, 'WG_ENDPOINT_RESOLUTION_RETRIES': '0', 'LC_ALL': 'C'})
        except (OSError, subprocess.TimeoutExpired):
            raise NetError('CONFIG_APPLY_FAILED', 'WireGuard operation could not complete', 409) from None
        if strict and result.returncode:
            if b'Address already in use' in result.stderr or b'EADDRINUSE' in result.stderr:
                raise NetError('WG_PORT_CONFLICT', 'WireGuard UDP port is busy', 409)
            raise NetError('CONFIG_APPLY_FAILED', f'WireGuard operation failed ({tool})', 409)
        return result

    def encrypt(self, secrets):
        data = json.dumps(secrets).encode()
        recipient = os.environ.get('HOPWORLD_WG_AGE_RECIPIENT', '')
        if not recipient.startswith('age1') or not self._identity():
            raise NetError('WIREGUARD_UNSUPPORTED', 'Configure the WireGuard age recipient and identity', 409)
        blob = self.call('age', '-e', '-r', recipient, input=data).stdout
        if self.decrypt(blob) != secrets:
            raise NetError('WG_CONFIG_INVALID', 'WireGuard age recipient and identity do not match', 409)
        return blob

    def decrypt(self, blob):
        identity = self._identity()
        if not identity:
            raise NetError('WIREGUARD_UNSUPPORTED', 'WireGuard age identity is unavailable', 409)
        return json.loads(self.call('age', '-d', '-i', identity, input=blob).stdout)

    def version(self):
        lines = self.call('wg', '--version').stdout.decode(errors='replace').splitlines()
        return lines[0] if lines else None

    def public_key(self, private):
        return self.call('wg', 'pubkey', input=private.encode()).stdout.decode().strip()

    def generate(self):
        private = self.call('wg', 'genkey').stdout
        public = self.public_key(private.decode().strip())
        return public, self.encrypt({'private_key': private.decode().strip(), 'preshared_keys': {}})

    def _link(self, name):
        result = self.call('ip', '-j', '-d', 'link', 'show', 'dev', name, strict=False)
        if result.returncode:
            if b'Device' in result.stderr and b'does not exist' in result.stderr:
                return None
            raise NetError('CONFIG_APPLY_FAILED', 'Cannot inspect the WireGuard interface', 409)
        return json.loads(result.stdout)[0]

    @staticmethod
    def _alias(spec):
        return 'hopworld-k7:' + spec['id']

    def _owned(self, spec):
        link = self._link(spec['name'])
        if link and (link.get('ifalias') != self._alias(spec)
                     or link.get('linkinfo', {}).get('info_kind') not in ('wireguard', 'tun')):
            raise NetError('WG_ROUTE_CONFLICT', 'WireGuard interface name already belongs to another owner', 409)
        return link

    @staticmethod
    def _table(spec):
        return 'hwg_' + spec['name'][-10:]

    def _guard(self, spec):
        if not self._table_owner(spec):
            raise NetError('CONFIG_APPLY_FAILED', 'WireGuard isolation rules are missing', 409)

    def _table_owner(self, spec):
        result = self.call('nft', '-j', 'list', 'table', 'inet', self._table(spec), strict=False)
        if result.returncode:
            if b'No such file or directory' in result.stderr:
                return False
            raise NetError('CONFIG_APPLY_FAILED', 'WireGuard firewall table cannot be inspected', 409)
        objects = json.loads(result.stdout)['nftables']
        tables = [item['table'] for item in objects if 'table' in item]
        # nft 1.0.2 can omit table comments from JSON output.
        marker = 'owner_' + spec['id']
        marked = any(item.get('chain', {}).get('name') == marker for item in objects)
        if len(tables) != 1 or (tables[0].get('comment') != self._alias(spec) and not marked):
            raise NetError('WG_ROUTE_CONFLICT', 'WireGuard firewall table belongs to another owner', 409)
        return True

    def rule_bytes(self, spec):
        self._table_owner(spec)
        leases = [(peer['address'], peer['gateway'], peer['ttl']) for peer in spec['leases']]
        routes = spec.get('routes', ()) if routing.enabled(self) else ()
        outbound_mark = (routing.mark(spec) if routing.enabled(self) and spec['role'] == 'outbound_peer'
                         and routing.outbound(spec) else None)
        return wireguard_rules(spec['name'], self._table(spec), self._alias(spec), leases, routes, outbound_mark).encode()
    def reconcile_rules(self, specs):
        if specs:
            self.apply_rules(b'\n'.join(self.rule_bytes(spec) for spec in specs))

    def apply_rules(self, rules):
        self.call('nft', '--check', '-f', '-', input=rules)
        self.call('nft', '-f', '-', input=rules)

    def _rules(self, spec):
        self.apply_rules(self.rule_bytes(spec))

    def _config(self, spec, encrypted, *, sync):
        config = render(spec, self.decrypt(encrypted)).encode()
        fd = os.memfd_create('hopworld-wg-config', os.MFD_CLOEXEC)
        try:
            with os.fdopen(fd, 'wb', closefd=False) as file:
                file.write(config)
                file.flush()
            self.call('wg', 'syncconf' if sync else 'setconf', spec['name'], f'/proc/self/fd/{fd}', pass_fds=(fd,))
        finally:
            os.close(fd)

    def _start_go(self, name):
        path = self._tools()['wireguard-go']
        if not path or not os.access('/dev/net/tun', os.R_OK | os.W_OK):
            raise NetError('WIREGUARD_UNSUPPORTED', 'wireguard-go or TUN is unavailable', 409)
        if (Path('/run/wireguard') / f'{name}.sock').exists():
            raise NetError('WG_ROUTE_CONFLICT', 'WireGuard control socket already exists', 409)
        try:
            process = subprocess.Popen([path, '-f', name], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, env={**os.environ, 'LOG_LEVEL': 'error'})
        except OSError:
            raise NetError('WIREGUARD_UNSUPPORTED', 'wireguard-go could not start', 409) from None
        self.processes[name] = process
        for _ in range(40):
            if process.poll() is not None:
                break
            if self._link(name) and self.call('wg', 'show', name, 'listen-port', strict=False).returncode == 0:
                return
            time.sleep(0.05)
        raise NetError('WIREGUARD_UNSUPPORTED', 'wireguard-go did not open a TUN interface and control socket', 409)

    @staticmethod
    def _check_port(port):
        if not port:
            return
        for family, address in ((socket.AF_INET, '0.0.0.0'), (socket.AF_INET6, '::')):
            try:
                with socket.socket(family, socket.SOCK_DGRAM) as probe:
                    if family == socket.AF_INET6:
                        probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    probe.bind((address, port))
            except OSError as exc:
                if family == socket.AF_INET6 and exc.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
                    continue
                code = 'WG_PORT_CONFLICT' if exc.errno == errno.EADDRINUSE else 'CONFIG_APPLY_FAILED'
                raise NetError(code, 'WireGuard UDP port cannot be bound', 409) from None

    def start(self, spec, encrypted):
        if self.capabilities()['management_only']:
            raise NetError('WIREGUARD_UNSUPPORTED', 'WireGuard isolated runtime is unavailable', 409)
        name, backend = spec['name'], spec['backend']
        if self._owned(spec):
            raise NetError('WG_ROUTE_CONFLICT', 'Stop the existing WireGuard interface before replacing it', 409)
        if backend != 'wireguard_go' and (Path('/run/wireguard') / f'{name}.sock').exists():
            raise NetError('WG_ROUTE_CONFLICT', 'WireGuard control socket already exists', 409)
        # Check candidate networks before adding connected routes. Ignore only default routes.
        occupied = []
        for family in ('-4', '-6'):
            entries = json.loads(self.call('ip', '-j', family, 'route', 'show', 'table', 'all').stdout)
            occupied.extend(ipaddress.ip_network(row['dst'], strict=False) for row in entries
                            if row.get('dst') not in (None, 'default') and row.get('type') not in ('multicast', 'broadcast'))
        for address in spec['addresses']:
            network = ipaddress.ip_interface(address).network
            if any(network.overlaps(route) for route in occupied):
                raise NetError('WG_ROUTE_CONFLICT', 'WireGuard network overlaps a route in the dedicated namespace', 409)
        self._table_owner(spec)
        self._check_port(spec['listen_port'])
        created = False
        try:
            if backend != 'wireguard_go':
                result = self.call('ip', 'link', 'add', 'dev', name, 'type', 'wireguard', strict=False)
                created = result.returncode == 0
                if not created and (backend != 'auto' or not any(
                        reason in result.stderr.lower() for reason in (b'not supported', b'unknown device type'))):
                    raise NetError('WIREGUARD_UNSUPPORTED', 'Kernel WireGuard link could not be created', 409)
            userspace = not created
            if userspace:
                self._start_go(name)
                created = True
            self.call('ip', 'link', 'set', 'dev', name, 'alias', self._alias(spec))
            self._rules(spec)
            self.call('ip', 'link', 'set', 'dev', name, 'addrgenmode', 'none', 'mtu', str(spec['mtu']))
            for address in spec['addresses']:
                self.call('ip', 'address', 'add', address, 'dev', name)
            if userspace:
                self.call('ip', 'link', 'set', 'dev', name, 'up')
                for _ in range(40):
                    if int(self.call('wg', 'show', name, 'listen-port').stdout):
                        break
                    time.sleep(0.05)
                else:
                    raise NetError('CONFIG_APPLY_FAILED', 'wireguard-go did not bind its UDP socket', 409)
                self._config(spec, encrypted, sync=False)
            else:
                self._config(spec, encrypted, sync=False)
                self.call('ip', 'link', 'set', 'dev', name, 'up')
            if routing.enabled(self) and spec['role'] == 'outbound_peer':
                routing.prepare(self, spec)
            state = self.status(spec)
            if state['state'] != 'running' or (spec['listen_port'] and state['port'] != spec['listen_port']):
                raise NetError('CONFIG_APPLY_FAILED', 'WireGuard link did not reach the requested state', 409)
            return state
        except Exception:
            self._stop_go(name)
            if created and self._link(name):
                self.call('ip', 'link', 'delete', 'dev', name, strict=False)
            # Keep the guard if the link could not be removed.
            if not self._link(name) and self._table_owner(spec):
                self.call('nft', 'delete', 'table', 'inet', self._table(spec), strict=False)
            raise

    def _stop_go(self, name):
        process = self.processes.pop(name, None)
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

    def stop(self, spec):
        if not self._isolated():
            raise NetError('WIREGUARD_UNSUPPORTED', 'WireGuard isolated runtime is unavailable', 409)
        name = spec['name']
        link = self._owned(spec)
        belongs = self._table_owner(spec)
        if link and link.get('linkinfo', {}).get('info_kind') == 'tun':
            self.call('ip', 'link', 'set', 'dev', name, 'down')
            if name in self.processes:
                self._stop_go(name)
            else:
                (Path('/run/wireguard') / f'{name}.sock').unlink(missing_ok=True)
            for _ in range(40):
                if not self._link(name):
                    break
                time.sleep(0.05)
            else:
                raise NetError('CONFIG_APPLY_FAILED', 'WireGuard TUN is down but its process did not release it', 409)
        elif link:
            self.call('ip', 'link', 'delete', 'dev', name)
        if belongs:
            self.call('nft', 'delete', 'table', 'inet', self._table(spec))
        if link and belongs and routing.enabled(self) and spec['role'] == 'outbound_peer':
            routing.forget(self, spec)

    def reconfigure(self, spec, encrypted):
        self.sync(spec, encrypted)
        self.call('ip', 'link', 'set', 'dev', spec['name'], 'mtu', str(spec['mtu']))
        state = self.status(spec)
        if state['state'] != 'running':
            raise NetError('CONFIG_APPLY_FAILED', 'Updated WireGuard link is not running', 409)
        return state

    def sync(self, spec, encrypted):
        if not self._isolated():
            raise NetError('WIREGUARD_UNSUPPORTED', 'WireGuard isolated runtime is unavailable', 409)
        if not self._owned(spec):
            raise NetError('WG_INTERFACE_NOT_READY', 'WireGuard interface is stopped', 409)
        # Install the restricted lease set before removing obsolete WireGuard peers.
        self._rules(spec)
        self._config(spec, encrypted, sync=True)
        if routing.enabled(self) and spec['role'] == 'outbound_peer' and (config := routing.outbound(spec)):
            current = json.loads(self.call('ip', '-j', '-4', 'address', 'show', 'dev', spec['name']).stdout)
            if not any(item.get('local') == config[0] for link in current for item in link.get('addr_info', [])):
                raise NetError('CONFIG_APPLY_FAILED', 'Reapply the WireGuard outbound interface for L3', 409)
            routing.prepare(self, spec)

    def status(self, spec):
        if not self._isolated() or not self._tools()['ip']:
            return {'state': 'unknown', 'backend': None, 'port': None, 'peers': {}}
        link = self._owned(spec)
        if not link:
            return {'state': 'stopped', 'backend': None, 'port': None, 'peers': {}}
        backend = 'kernel_wireguard' if link.get('linkinfo', {}).get('info_kind') == 'wireguard' else 'wireguard_go'
        observed = {'state': 'degraded', 'backend': backend, 'port': None, 'peers': {}}
        if 'UP' not in link.get('flags', []) or not self._tools()['wg'] or not self._tools()['nft']:
            return observed
        try:
            self._guard(spec)
            name = spec['name']
            public = self.call('wg', 'show', name, 'public-key').stdout.decode().strip()
            if not spec['public_key'] or public != spec['public_key']:
                return observed
            port = int(self.call('wg', 'show', name, 'listen-port').stdout)
            handshakes = dict(line.split() for line in self.call('wg', 'show', name, 'latest-handshakes').stdout.decode().splitlines())
            for line in self.call('wg', 'show', name, 'transfer').stdout.decode().splitlines():
                peer, rx, tx = line.split()
                timestamp = int(handshakes.get(peer, '0'))
                observed['peers'][peer] = {
                    'rx_bytes': int(rx), 'tx_bytes': int(tx), 'evidence': 'observed',
                    'last_handshake_at': iso(datetime.fromtimestamp(timestamp, timezone.utc)) if timestamp else None,
                    'handshake_age_seconds': max(0, int(time.time()) - timestamp) if timestamp else None,
                }
            observed.update(state='running', port=port)
        except (NetError, ValueError, OverflowError):
            pass
        return observed
