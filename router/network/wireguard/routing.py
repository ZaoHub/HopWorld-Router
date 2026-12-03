"""Policy routing for IPv4 WireGuard egress inside the dedicated K7 namespace."""

import ipaddress
import json
import os
import secrets
import socket
import ssl
import time
from http.client import HTTPConnection, HTTPException
from pathlib import Path

from router.network.errors import NetError


def enabled(runtime):
    if os.environ.get('HOPWORLD_WG_L3') != '1' or not runtime._isolated():
        return False
    try:
        return Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() == '1'
    except OSError:
        return False


def mark(spec):
    return 0x40000000 | int(spec['id'][:7], 16)


def outbound(spec):
    if not any('0.0.0.0/0' in peer['allowed_ips'] for peer in spec['peers']):
        return None
    sources = [ipaddress.ip_interface(value).ip for value in spec['addresses']
               if ipaddress.ip_interface(value).version == 4]
    resolvers = [ipaddress.ip_address(value) for value in spec['dns']
                 if ipaddress.ip_address(value).version == 4]
    if len(sources) != 1 or not resolvers:
        return None
    source, resolver = sources[0], resolvers[0]
    if any(ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local
           for ip in (source, resolver)) or source == resolver:
        return None
    return str(source), str(resolver)


def prepare(runtime, spec):
    config = outbound(spec)
    if not config:
        return
    source, _ = config
    name = spec['name']
    tag = mark(spec)
    table = str(tag)
    # Dedicated netns. Keep the management/default table for the WireGuard UDP transport.
    entries = json.loads(runtime.call('ip', '-4', '-j', 'rule', 'show').stdout)
    existing = [rule for rule in entries if str(rule.get('table')) == table]
    if any(rule.get('priority') != 10000 or rule.get('fwmark') != hex(tag) for rule in existing):
        raise NetError('WG_ROUTE_CONFLICT', 'WireGuard policy table is already in use', 409)
    result = runtime.call('ip', '-4', '-j', 'route', 'show', 'table', table, strict=False)
    if result.returncode and b'FIB table does not exist' not in result.stderr:
        raise NetError('WG_ROUTE_CONFLICT', 'Cannot inspect the WireGuard policy table', 409)
    routes = [] if result.returncode else json.loads(result.stdout)
    if any(row.get('dst') != 'default'
           or (row.get('type') != 'unreachable' and row.get('dev') != name) for row in routes):
        raise NetError('WG_ROUTE_CONFLICT', 'WireGuard policy table is already in use', 409)
    # The main table can reach the return source through the underlay.
    # Loose reverse-path filtering lets replies arrive on this policy-routed interface.
    conf = Path('/proc/sys/net/ipv4/conf')
    interface_filter = conf / name / 'rp_filter'
    try:
        if max(int((conf / 'all' / 'rp_filter').read_text()), int(interface_filter.read_text())) == 1:
            interface_filter.write_text('2\n')
    except (OSError, ValueError):
        raise NetError('CONFIG_APPLY_FAILED', 'Cannot configure reverse-path filtering on the WireGuard exit', 409) from None
    runtime.call('ip', '-4', 'route', 'replace', 'unreachable', 'default', 'metric', '32767', 'table', table)
    runtime.call('ip', '-4', 'route', 'replace', 'default', 'dev', name, 'src', source,
                 'metric', '10', 'table', table)
    if not existing:
        runtime.call('ip', '-4', 'rule', 'add', 'priority', '10000', 'fwmark', hex(tag), 'table', table)


def forget(runtime, spec):
    tag = mark(spec)
    runtime.call('ip', '-4', 'rule', 'del', 'priority', '10000', 'fwmark', hex(tag),
                 'table', str(tag), strict=False)
    # Device routes are removed by link deletion. Remove only our terminal route.
    runtime.call('ip', '-4', 'route', 'del', 'unreachable', 'default', 'metric',
                 '32767', 'table', str(tag), strict=False)


def probe(runtime, spec, target, udp_target):
    from router.network.quality_probe import parse_echo, public_ip

    config = outbound(spec)
    if not config or not target or ipaddress.ip_address(target[1]).version != 4:
        raise NetError('UPSTREAM_UNSUPPORTED', 'Configure an IPv4 WireGuard and a trusted HTTPS echo target', 409)
    source, _ = config
    for ip in (target[1], udp_target[0] if udp_target else target[1]):
        public_ip(ipaddress.ip_address(ip))

    def bind(sock):
        sock.settimeout(4)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, spec['name'].encode() + b'\0')
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark(spec))
        sock.bind((source, 0))

    host, ip, path = target
    started = time.monotonic()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        bind(raw)
        raw.connect((ip, 443))
        with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
            client = HTTPConnection(host, timeout=4)
            client.sock = tls
            try:
                client.request('GET', path, headers={'Host': host, 'Connection': 'close'})
                with client.getresponse() as response:
                    result = parse_echo(response.read(257), ip) if response.status == 200 else {}
            except HTTPException as exc:
                raise ValueError('Invalid WireGuard echo response') from exc
            finally:
                client.close()
    result.update(tcp_ok=bool(result.get('observed_ip')), ip_family='ipv4', udp_ok=False,
                  country_code=result.pop('verified_country_code', None),
                  rtt_ms=round((time.monotonic() - started) * 1000), reason='wireguard_https_echo')
    if udp_target and ipaddress.ip_address(udp_target[0]).version == 4 and result['tcp_ok']:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                bind(udp)
                udp.connect(udp_target[:2])
                challenge = b'HW-UPQ-1:' + secrets.token_bytes(16)
                udp.send(challenge)
                result['udp_ok'] = udp.recv(256) == challenge
        except OSError:
            pass
    return result
