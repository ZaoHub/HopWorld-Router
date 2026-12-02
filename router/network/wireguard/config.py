"""Parse and normalize the supported wg and wg-quick fields without running hooks."""

import base64
import binascii
import ipaddress
import re

from router.network.errors import NetError


BACKENDS = ('auto', 'kernel_wireguard', 'wireguard_go')
ROLES = ('inbound_gateway', 'outbound_peer')


def invalid(field):
    return NetError('WG_CONFIG_INVALID', f'Invalid or unsupported WireGuard field: {field}')


def key(value, field):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9+/]{43}=', value):
        raise invalid(field)
    try:
        raw = base64.b64decode(value, validate=True)
    except binascii.Error:
        raise invalid(field) from None
    if len(raw) != 32 or not any(raw) or base64.b64encode(raw).decode() != value:
        raise invalid(field)
    return value


def integer(value, field, low, high):
    if type(value) is not int or not low <= value <= high:
        raise invalid(field)
    return value


def endpoint(value):
    if not isinstance(value, str) or len(value) > 260:
        raise invalid('Endpoint')
    match = re.fullmatch(r'(?:\[([0-9a-fA-F:.]+)\]|([A-Za-z0-9.-]+)):([0-9]{1,5})', value)
    if not match:
        raise invalid('Endpoint')
    v6, host, port = match.groups()
    integer(int(port), 'Endpoint', 1, 65535)
    if v6:
        try:
            host = f'[{ipaddress.IPv6Address(v6)}]'
        except ValueError:
            raise invalid('Endpoint') from None
    elif not all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
                 for label in host.rstrip('.').split('.')):
        raise invalid('Endpoint')
    return f'{host.lower()}:{int(port)}'


def _lines(value, convert, field):
    result = []
    for item in value.split(','):
        try:
            result.append(str(convert(item.strip())))
        except ValueError:
            raise invalid(field) from None
    if not 1 <= len(result) <= 128 or len(set(result)) != len(result):
        raise invalid(field)
    return result


def _number(fields, field, default, low, high):
    value = fields.get(field, str(default))
    if not re.fullmatch(r'[0-9]{1,5}', value):
        raise invalid(field)
    return integer(int(value), field, low, high)


def parse(text):
    if not isinstance(text, str) or not 1 <= len(text) <= 15000 or not text.isascii():
        raise invalid('configuration')
    interface, peers, section = {}, [], None
    accepted = {
        'interface': {'privatekey', 'address', 'listenport', 'mtu', 'dns'},
        'peer': {'publickey', 'presharedkey', 'endpoint', 'allowedips', 'persistentkeepalive'},
    }
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        if line.casefold() == '[interface]' and section is None:
            section, fields = 'interface', interface
            continue
        if line.casefold() == '[peer]' and section is not None and len(peers) < 32:
            section, fields = 'peer', {}
            peers.append(fields)
            continue
        name, separator, value = line.partition('=')
        name = name.strip().casefold()
        if not separator or name not in accepted.get(section, ()) or name in fields:
            raise invalid(f'line {number}')
        fields[name] = value.strip()
    if not peers:
        raise invalid('Peer')
    spec = {
        'addresses': _lines(interface.get('address', ''), ipaddress.ip_interface, 'Address'),
        'dns': _lines(interface['dns'], ipaddress.ip_address, 'DNS') if 'dns' in interface else [],
        'listen_port': _number(interface, 'listenport', 0, 0, 65535),
        'mtu': _number(interface, 'mtu', 1380, 1280, 9000),
        'peers': [],
    }
    secrets = {'private_key': key(interface.get('privatekey'), 'PrivateKey'), 'preshared_keys': {}}
    networks = []
    for fields in peers:
        public = key(fields.get('publickey'), 'PublicKey')
        if any(peer['public_key'] == public for peer in spec['peers']):
            raise invalid('duplicate PublicKey')
        allowed = _lines(fields.get('allowedips', ''), ipaddress.ip_network, 'AllowedIPs')
        for value in allowed:
            network = ipaddress.ip_network(value)
            if any(network.overlaps(prior) for prior in networks):
                raise invalid('overlapping AllowedIPs')
            networks.append(network)
        if 'presharedkey' in fields:
            secrets['preshared_keys'][public] = key(fields['presharedkey'], 'PresharedKey')
        keepalive = fields.get('persistentkeepalive', '0').casefold()
        spec['peers'].append({
            'public_key': public, 'endpoint': endpoint(fields.get('endpoint')), 'allowed_ips': allowed,
            'keepalive': 0 if keepalive == 'off' else _number(fields, 'persistentkeepalive', 0, 0, 65535),
        })
    return spec, secrets


def render(spec, secrets):
    lines = ['[Interface]', 'PrivateKey = ' + key(secrets['private_key'], 'PrivateKey'),
             'ListenPort = ' + str(spec['listen_port'])]
    for peer in spec['peers']:
        public = key(peer['public_key'], 'PublicKey')
        lines += ['', '[Peer]', 'PublicKey = ' + public,
                  'AllowedIPs = ' + ', '.join(peer['allowed_ips'])]
        if peer.get('endpoint'):
            lines += ['Endpoint = ' + endpoint(peer['endpoint'])]
        if public in secrets['preshared_keys']:
            lines += ['PresharedKey = ' + key(secrets['preshared_keys'][public], 'PresharedKey')]
        if peer.get('keepalive'):
            lines += ['PersistentKeepalive = ' + str(peer['keepalive'])]
    return '\n'.join(lines) + '\n'
