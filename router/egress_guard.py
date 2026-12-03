"""Linux nftables preflight and fail-closed rules for a dedicated test namespace."""

import argparse
from contextlib import contextmanager
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from router.security_dns import endpoint_ip, valid_port


TABLE = 'hopworld_egress'
IP = '/usr/sbin/ip'
NFT = '/usr/sbin/nft'


def interface_name(value):
    if not isinstance(value, str) or not re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}', value) or value == 'lo':
        raise ValueError('请选择专用命名空间中的网络接口')
    return value


def render_rules(interface=None, upstream=None, port=None, listeners=()):
    rules = []
    if upstream is not None:
        interface = interface_name(interface)
        address = ipaddress.ip_address(endpoint_ip(upstream))
        protocol = 'ip' if address.version == 4 else 'ip6'
        port = valid_port(port)
        if port in (53, 853):
            raise ValueError('隔离测试的 SOCKS5 端口不能使用 53 或 853')
        rules.append(f'oifname "{interface}" {protocol} daddr {address} tcp dport {port} counter accept')
        ports = sorted({valid_port(item) for item in listeners})
        if any(port < 1024 for port in ports):
            raise ValueError('QUIC 监听端口必须大于等于 1024')
        if ports:
            members = ', '.join(map(str, ports))
            rules.append(f'oifname "{interface}" ct direction reply ct state established udp sport {{ {members} }} counter accept')
        if address.version == 6 or ports:
            # Neighbor discovery is needed for traffic that is already allowed by the guard.
            rules.append(f'oifname "{interface}" ip6 hoplimit 255 icmpv6 type '
                         '{ nd-neighbor-solicit, nd-neighbor-advert } counter accept')
    rules.append('counter drop')
    return render_isolated_table(rules)


def render_isolated_table(output=(), forward=(), *, nat=None, ingress=None):
    body = '\n'.join(f'        {rule}' for rule in output)
    forwarding = '\n'.join(f'        {rule}' for rule in forward)
    inbound = '\n'.join(f'        {rule}' for rule in ingress or ())
    translation = f'''
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        {nat}
    }}''' if nat else ''
    incoming = f'''
    chain input {{
        type filter hook input priority filter; policy drop;
{inbound}
    }}''' if ingress is not None else ''
    return f"""add table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
    chain output {{
        type filter hook output priority filter; policy drop;
{body}
    }}
    chain forward {{
        type filter hook forward priority filter; policy drop;
{forwarding}
    }}
{incoming}{translation}
}}
"""


def _exec(namespace, command, *, rules=None):
    try:
        return subprocess.run([IP, 'netns', 'exec', namespace, *command], input=rules, text=True,
                              capture_output=True, check=True, timeout=8).stdout
    except subprocess.CalledProcessError as exc:
        raise ValueError(exc.stderr.strip() or '命名空间网络预检失败') from exc


def _scope(namespace):
    if not re.fullmatch(r'hwr-sec-[a-z0-9][a-z0-9-]{0,23}', namespace):
        raise ValueError('请使用专用的 hwr-sec-* 网络命名空间')
    if sys.platform != 'linux' or not all(Path(p).is_file() for p in (IP, NFT)):
        raise ValueError('仅支持安装了 iproute2 和 nftables 的 Linux')
    if os.geteuid() != 0:
        raise ValueError('在 Linux 测试主机上以 root 执行命名空间预检或应用')
    namespace_path = Path('/run/netns') / namespace
    if namespace_path.is_symlink():
        raise ValueError('命名空间路径不能是符号链接')
    for host in ('/proc/self/ns/net', '/proc/1/ns/net'):
        if namespace_path.samefile(host):
            raise ValueError('禁止修改 Router 或系统的网络命名空间')


def _check_route(namespace, interface, upstream):
    address = ipaddress.ip_address(upstream)
    routes = json.loads(_exec(namespace, [IP, '-j', f'-{address.version}', 'route', 'get', str(address)]))
    if len(routes) != 1 or routes[0].get('dev') != interface or routes[0].get('type', 'unicast') != 'unicast':
        raise ValueError('SOCKS5 端点在该网络命名空间没有经指定接口的单播路由')


@contextmanager
def namespace_lock(namespace):
    _scope(namespace)
    import fcntl

    fd = os.open(f'/run/lock/{namespace}.hopworld-egress', os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    with os.fdopen(fd, 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def change_rules(action, namespace, interface=None, upstream=None, port=None, listeners=()):
    if action in ('plan', 'check', 'apply') and (not interface or not upstream or port is None or not listeners):
        raise ValueError('请明确提供出口接口、固定 SOCKS5 IP/端口及 QUIC 监听端口')
    rules = render_rules(interface, upstream, port, listeners)
    if action == 'plan':
        return rules
    if action == 'status':
        _scope(namespace)
        return _exec(namespace, [NFT, 'list', 'table', 'inet', TABLE])
    with namespace_lock(namespace):
        blocked = render_rules()
        if action in ('apply', 'block'):
            _exec(namespace, [NFT, '-f', '-'], rules=blocked)
        if action in ('check', 'apply'):
            _check_route(namespace, interface, upstream)
            _exec(namespace, [NFT, '--check', '-f', '-'], rules=rules)
        if action == 'apply':
            try:
                _exec(namespace, [NFT, '-f', '-'], rules=rules)
                return _exec(namespace, [NFT, 'list', 'table', 'inet', TABLE])
            except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt):
                _exec(namespace, [NFT, '-f', '-'], rules=blocked)
                raise
        if action == 'check':
            return rules
        return _exec(namespace, [NFT, 'list', 'table', 'inet', TABLE])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('plan', 'check', 'apply', 'block', 'status'))
    parser.add_argument('--namespace', required=True)
    parser.add_argument('--interface')
    parser.add_argument('--upstream')
    parser.add_argument('--upstream-port', type=int)
    parser.add_argument('--listen-port', type=int, action='append', default=[])
    options = parser.parse_args()
    try:
        print(change_rules(options.action, options.namespace, options.interface, options.upstream,
                           options.upstream_port, options.listen_port), end='')
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'{exc}\n')


if __name__ == '__main__':
    main()


def wireguard_rules(interface, table, owner, leases, routes=(), outbound_mark=None):
    """Guard only this K7 interface in its dedicated network namespace."""
    interface_name(interface)
    if not re.fullmatch(r'hwg_[0-9a-f]{10}', table) or not re.fullmatch(r'hopworld-k7:[0-9a-f]{32}', owner):
        raise ValueError('Invalid WireGuard firewall owner')
    sets, allow = [], []
    for address, gateway, seconds in leases:
        src, dst = ipaddress.ip_address(address), ipaddress.ip_address(gateway)
        if src.version != dst.version or type(seconds) is not int or seconds <= 0:
            raise ValueError('Invalid WireGuard lease')
        family, addr_type, icmp = ('ip', 'ipv4_addr', 'icmp') if src.version == 4 else (
            'ip6', 'ipv6_addr', 'icmpv6')
        name = f'lease{len(sets)}'
        sets.append(f'set {name} {{ type {addr_type}; flags timeout; elements = {{ {src} timeout {seconds}s }}; }}')
        allow.append(f'iifname "{interface}" {family} saddr @{name} {family} daddr {dst} {icmp} type echo-request accept')
    classify, dns, forward, nat = [], [], [], []
    output = ""
    if outbound_mark is not None:
        if type(outbound_mark) is not int or not 0x40000000 <= outbound_mark < 0x50000000:
            raise ValueError('Invalid WireGuard exit mark')
        output = f'oifname "{interface}" meta mark {outbound_mark} ct direction original ct mark set {outbound_mark}'
        allow.append(f'iifname "{interface}" ct direction reply ct state established,related ct mark {outbound_mark} accept')
        forward.extend((
            f'oifname "{interface}" ct direction original ct mark {outbound_mark} accept',
            f'iifname "{interface}" ct direction reply ct state established,related ct mark {outbound_mark} accept',
        ))
    excluded = ('{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, '
                '192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, '
                '198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3 }')
    for address, gateway, seconds, name, tag, source, resolver, udp_ok, mss in routes:
        for ip in address, gateway, source, resolver:
            ipaddress.IPv4Address(ip)
        interface_name(name)
        if (type(tag) is not int or not 0x40000000 <= tag < 0x50000000 or type(seconds) is not int
                or seconds <= 0 or type(mss) is not int or not 1240 <= mss <= 1380):
            raise ValueError('Invalid WireGuard route')
        lease = f'route{len(classify)}'
        sets.append(f'set {lease} {{ type ipv4_addr; flags timeout; elements = {{ {address} timeout {seconds}s }}; }}')
        ingress = f'iifname "{interface}" ip saddr @{lease}'
        pair = f'{ingress} oifname "{name}" ct direction original ct mark {tag}'
        classify.append(f'{ingress} ct mark 0 ct mark set {tag}')
        classify.append(f'{ingress} ct mark {tag} meta mark set {tag}')
        dns_protocols = '{ tcp, udp }' if udp_ok else 'tcp'
        dns.append(f'{ingress} ct mark {tag} ip daddr {gateway} meta l4proto {dns_protocols} th dport 53 dnat ip to {resolver}')
        reply = f'iifname "{name}" oifname "{interface}" ip daddr @{lease} ct direction reply ct mark {tag}'
        clamp = f'tcp flags & syn == syn tcp option maxseg size > {mss} tcp option maxseg size set {mss}'
        forward.extend((
            f'{pair} {clamp}',
            f'{reply} {clamp}',
            f'{pair} ct status dnat ip daddr {resolver} meta l4proto {dns_protocols} th dport 53 accept',
            f'{pair} meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} drop',
            f'{pair} ip daddr != {excluded} meta l4proto {"{ tcp, udp, icmp }" if udp_ok else "{ tcp, icmp }"} accept',
            f'{reply} ct state established,related accept',
        ))
        nat.append(f'{pair} snat ip to {source}')
    objects = '\n'.join(sets)
    forwarding = '\n'.join(forward)
    prerouting = '\n'.join(classify)
    destination_nat = '\n'.join(dns)
    source_nat = '\n'.join(nat)
    inputs = '\n'.join(allow)
    return f'''add table inet {table}
delete table inet {table}
table inet {table} {{
    comment "{owner}"
    {objects}
    chain owner_{owner.split(':')[1]} {{ }}
    chain input {{
        type filter hook input priority filter; policy accept;
        {inputs}
        iifname "{interface}" counter drop
    }}
    chain probe {{
        type filter hook output priority mangle; policy accept;
        {output}
    }}
    chain classify {{
        type filter hook prerouting priority mangle; policy accept;
        {prerouting}
    }}
    chain dns {{
        type nat hook prerouting priority dstnat; policy accept;
        {destination_nat}
    }}
    chain nat {{
        type nat hook postrouting priority srcnat; policy accept;
        {source_nat}
    }}
    chain forward {{
        type filter hook forward priority filter; policy accept;
        {forwarding}
        iifname "{interface}" counter drop
        oifname "{interface}" counter drop
    }}
}}
'''
