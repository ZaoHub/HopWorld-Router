"""Reject policies that would publish a public address or an open DNS path."""

import ipaddress

from router.network.errors import NetError, parse_iso


def check(document):
    if document.get('schema_version') != 'HW-NET-1':
        raise NetError('CAPABILITY_UNSUPPORTED', 'Unknown schema version', 409, False)
    mode = document.get('route_mode')
    if mode not in ('router_gateway', 'client_direct'):
        raise NetError('BAD_REQUEST', 'route_mode is invalid', 400, False)
    if document.get('fallback') not in ('block', 'same_region', 'allow_other_region'):
        raise NetError('BAD_REQUEST', 'fallback is invalid', 400, False)
    security = document.get('security') or {}
    if security.get('allow_direct_fallback') is not False:
        raise NetError('CONFIG_APPLY_FAILED', 'Direct fallback cannot be enabled', 409, False)
    assignment = document.get('assignment') or {}
    kind = assignment.get('kind')
    if kind not in ('l3_tunnel', 'logical_identity'):
        raise NetError('BAD_REQUEST', 'assignment.kind is invalid', 400, False)
    if kind == 'logical_identity':
        if any(assignment.get(key) is not None for key in ('ipv4', 'ipv6', 'gateway_ipv4', 'network_id')):
            raise NetError('CONFIG_APPLY_FAILED', 'Logical identity cannot carry a tunnel address', 409, False)
    else:
        _prefix(assignment.get('ipv4'))
        _prefix(assignment.get('ipv6'))
        _host(assignment.get('gateway_ipv4'))
    dns = document.get('dns') or {}
    if mode == 'client_direct':
        if dns.get('mode') != 'passthrough' or dns.get('resolvers') or dns.get('block_outside_tunnel') is not False:
            raise NetError('DNS_GUARD_FAILED', 'Direct mode cannot capture tunnel DNS', 409, False)
        if security.get('kill_switch') is not False:
            raise NetError('CONFIG_APPLY_FAILED', 'Direct mode cannot enable the gateway kill switch', 409, False)
    else:
        if dns.get('mode') != 'tunnel_only' or dns.get('block_outside_tunnel') is not True:
            raise NetError('DNS_GUARD_FAILED', 'Gateway DNS must stay inside the tunnel', 409, False)
        resolvers = dns.get('resolvers')
        if not isinstance(resolvers, list) or not resolvers:
            raise NetError('DNS_GUARD_FAILED', 'Gateway DNS resolver is missing', 409, False)
        for resolver in resolvers:
            if not _is_tunnel_ip(resolver):
                raise NetError('DNS_GUARD_FAILED', 'Gateway DNS resolver is not a tunnel address', 409, False)
        if security.get('kill_switch') is not True:
            raise NetError('DNS_GUARD_FAILED', 'Gateway policy requires a kill switch', 409, False)
    issued = parse_iso(document['issued_at'])
    expires = parse_iso(document['expires_at'])
    if expires <= issued:
        raise NetError('CONFIG_APPLY_FAILED', 'Policy expiry is not after issue time', 409, False)


def _prefix(value):
    if value is None:
        return
    if not isinstance(value, str) or '/' not in value:
        raise NetError('CONFIG_APPLY_FAILED', 'Tunnel address is invalid', 409, False)
    try:
        interface = ipaddress.ip_interface(value)
    except ValueError:
        raise NetError('CONFIG_APPLY_FAILED', 'Tunnel address is invalid', 409, False) from None
    if not _private(interface.ip):
        raise NetError('IP_CONFLICT', 'Tunnel address must be a virtual private address', 409, False)


def _host(value):
    if value is None:
        return
    if not _is_tunnel_ip(value):
        raise NetError('IP_CONFLICT', 'Tunnel gateway must be a virtual private address', 409, False)


def _is_tunnel_ip(value):
    if not isinstance(value, str):
        return False
    try:
        return _private(ipaddress.ip_address(value.split('/', 1)[0]))
    except ValueError:
        return False


def _private(ip):
    return ip.is_private and not ip.is_loopback and not ip.is_link_local and not ip.is_multicast and not ip.is_reserved
