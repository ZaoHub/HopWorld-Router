"""Check an egress target without treating TCP success as UDP or geography."""

import ipaddress
import socket
import time
from urllib.parse import urlsplit

from router.network.errors import NetError


def assert_public(ip):
    if (not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)) or not ip.is_global
            or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified):
        raise NetError('UPSTREAM_UNSUPPORTED', 'Probe target is not a public address', 400, False)


def resolve_public(host, port):
    if not isinstance(host, str) or not host or host.lower() == 'localhost':
        raise NetError('UPSTREAM_UNSUPPORTED', 'Probe target is not a public address', 400, False)
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        assert_public(literal)
        return [literal]
    try:
        answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise NetError('UPSTREAM_UNSUPPORTED', 'Probe target could not be resolved safely', 400, False) from None
    found = []
    for family, _kind, _proto, _canon, sockaddr in answers:
        if family == socket.AF_INET6 and sockaddr[3]:
            raise NetError('UPSTREAM_UNSUPPORTED', 'Probe target is not a public address', 400, False)
        address = ipaddress.ip_address(str(sockaddr[0]).split('%', 1)[0])
        assert_public(address)
        found.append(address)
    if not found:
        raise NetError('UPSTREAM_UNSUPPORTED', 'Probe target could not be resolved safely', 400, False)
    return found


def local_addresses():
    found = {ipaddress.ip_address('127.0.0.1'), ipaddress.ip_address('::1')}
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            found.add(ipaddress.ip_address(str(info[4][0]).split('%', 1)[0]))
    except OSError:
        pass
    return found


def checked_endpoint(store, upstream_ref):
    try:
        link, _core = store.node_probe_spec(upstream_ref)
        parts = urlsplit(link)
        host, port = parts.hostname, parts.port
    except (TypeError, ValueError):
        raise NetError('UPSTREAM_UNSUPPORTED', 'Upstream target is not available', 400, False) from None
    if not host or not port:
        raise NetError('UPSTREAM_UNSUPPORTED', 'Upstream endpoint is incomplete', 400, False)
    public_hosts = {value.lower().rstrip('.') for value in store.quality_local_hosts()}
    addresses = resolve_public(host, port)
    local = local_addresses()
    if (host.lower().rstrip('.') in public_hosts
            or any(address in local or str(address) in public_hosts for address in addresses)):
        raise NetError('UPSTREAM_UNSUPPORTED', 'Upstream target loops back to this router', 400, False)
    return addresses[0], port


def builtin(store, node):
    if node['kind'] == 'local_direct' or not node['upstream_ref']:
        return _empty('exit_ip_not_observed')
    ip, port = checked_endpoint(store, node['upstream_ref'])
    started = time.monotonic()
    tcp_ok = _tcp(ip, port)
    return {
        'observed_ip': None,
        'ip_family': None,
        'geo_source': '',
        'country_code': None,
        'tcp_ok': tcp_ok,
        'udp_ok': False,
        'rtt_ms': int((time.monotonic() - started) * 1000) if tcp_ok else None,
        'loss': None,
        'reason': 'tcp_reachability_only' if tcp_ok else 'tcp_failed',
    }


IP_TYPES = ('residential', 'hosting')


def classify(node, result, local_ips):
    tcp_ok = bool(result.get('tcp_ok'))
    udp_ok = bool(result.get('udp_ok'))
    observed = result.get('observed_ip') or None
    geo = result.get('geo_source') or ''
    country = result.get('country_code') or None
    family = result.get('ip_family')
    reason = result.get('reason') or 'unverified'
    status = 'unknown'
    if observed:
        try:
            ip = ipaddress.ip_address(observed)
            assert_public(ip)
        except (ValueError, NetError):
            return _row(observed, family, geo, country, tcp_ok, udp_ok, result, 'rejected', 'loop_or_non_public_exit')
        if ip in local_ips:
            return _row(observed, family, geo, country, tcp_ok, udp_ok, result, 'rejected', 'loop_or_non_public_exit')
        if family is not None and family != f'ipv{ip.version}':
            return _row(observed, family, geo, country, False, False, result, 'rejected', 'ip_family_mismatch')
        family = f'ipv{ip.version}'
        if geo and country and country != node['country_code']:
            return _row(observed, family, geo, country, tcp_ok, udp_ok, result, 'rejected', 'country_mismatch')
        if geo and country == node['country_code'] and (tcp_ok or udp_ok):
            status = 'verified'
            reason = result.get('reason') or 'measured'
    return _row(observed, family, geo, country, tcp_ok, udp_ok, result, status, reason)


def _row(observed, family, geo, country, tcp_ok, udp_ok, result, status, reason):
    return {
        'observed_ip': observed,
        'ip_family': family,
        'geo_source': geo,
        'country_code': country,
        'tcp_ok': tcp_ok,
        'udp_ok': udp_ok,
        'rtt_ms': result.get('rtt_ms'),
        'loss': result.get('loss'),
        'status': status,
        'ip_type': result.get('ip_type') if status == 'verified' and result.get('ip_type') in IP_TYPES else None,
        'reason': reason,
    }


def _empty(reason):
    return _row(None, None, '', None, False, False, {}, 'unknown', reason)


def _tcp(ip, port):
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    peer = socket.socket(family, socket.SOCK_STREAM)
    try:
        peer.settimeout(3)
        peer.connect((str(ip), port))
        return True
    except OSError:
        return False
    finally:
        peer.close()
