"""Bounded, pinned probes through the existing single-outbound test clients."""

from contextlib import closing
import hashlib
from http.client import HTTPConnection, HTTPException
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import time
from urllib.parse import urlsplit

from router.core_install import core_client_binary
from router.network import quality_udp
from router.network.egress_probe import IP_TYPES, assert_public, local_addresses, resolve_public
from router.network.errors import NetError
from router.probe import HYSTERIA_SCHEMES, UnsupportedNode, outbound, probe, singbox_outbound

TIMEOUT = 5


def public_ip(address):
    assert_public(address)
    if isinstance(address, ipaddress.IPv6Address) and (
            address.scope_id or address.ipv4_mapped or address.sixtofour or address.teredo
            or address in ipaddress.IPv6Network('64:ff9b::/96')
            or address in ipaddress.IPv6Network('64:ff9b:1::/48')):
        raise NetError('UPSTREAM_UNSUPPORTED', 'Probe address is not a native public IP', 400, False)


def target_from_env():
    # Only the service operator can provision this target. No HTTP request can change it.
    url = os.environ.get('HOPWORLD_QUALITY_HTTPS_URL', '')
    address = os.environ.get('HOPWORLD_QUALITY_HTTPS_IP', '')
    try:
        url = urlsplit(url)
        ip = ipaddress.ip_address(address)
        public_ip(ip)
        if (url.scheme != 'https' or not url.hostname or url.port not in (None, 443)
                or url.username is not None or url.query or url.fragment
                or not re.fullmatch(r'[a-zA-Z0-9.-]+', url.hostname)
                or not re.fullmatch(r'/[a-zA-Z0-9/_.~-]*', url.path or '/')):
            return None
        return url.hostname, str(ip), url.path or '/'
    except (NetError, ValueError):
        return None


def target_ref(target):
    return hashlib.sha256(json.dumps(target).encode()).hexdigest()[:24] if target else None


def choose_client(store, link):
    scheme = urlsplit(link).scheme
    if scheme in HYSTERIA_SCHEMES:
        native = store.hysteria.locate()
        if native and shutil.which(native):
            return 'hysteria2', native
        return 'sing-box', store.singbox.locate()
    if scheme == 'tuic':
        native = core_client_binary(store.data_dir, 'tuic-server', store.independent['tuic-server'].locate())
        return ('tuic-server', native) if native else ('sing-box', store.singbox.locate())
    if scheme == 'ss':
        for core in ('shadowsocks-rust', 'mihomo'):
            binary = core_client_binary(store.data_dir, core, store.independent[core].locate())
            if binary and shutil.which(binary):
                return core, binary
    return 'xray-core', store.xray.locate()


def endpoint(link, core):
    if urlsplit(link).scheme in HYSTERIA_SCHEMES | {'tuic'}:
        spec = singbox_outbound(link, allow_hysteria_pin=core == 'hysteria2')
        return spec['server'], spec['server_port']
    spec = outbound(link)['settings']
    peer = (spec.get('vnext') or spec['servers'])[0]
    return peer['address'], peer['port']


def pin_config(config, core, host, address, port):
    if core == 'xray-core':
        proxy = config['outbounds'][0]
        spec = proxy['settings']
        (spec.get('vnext') or spec['servers'])[0]['address'] = address
        stream = proxy.get('streamSettings', {})
        for key in ('tlsSettings', 'realitySettings'):
            if key in stream:
                stream[key].setdefault('serverName', host)
    elif core == 'sing-box':
        config['outbounds'][0]['server'] = address
    elif core == 'hysteria2':
        config['server'] = f'[{address}]:{port}' if ':' in address else f'{address}:{port}'
    elif core == 'tuic-server':
        config['relay']['ip'] = address
    elif core == 'mihomo':
        config['proxies'][0]['server'] = address
    else:
        config['server'] = address


def request_echo(port, timeout, target, proxy_established):
    host, ip, path = target
    tunnel_host = f'[{ip}]' if ':' in ip else ip
    with closing(HTTPConnection('127.0.0.1', port, timeout=timeout)) as connection:
        connection.set_tunnel(tunnel_host, 443)
        started = time.monotonic()
        connection.connect()
        connection.sock = ssl.create_default_context().wrap_socket(connection.sock, server_hostname=host)
        proxy_established(round((time.monotonic() - started) * 1000, 1))
        started = time.monotonic()
        connection.request('GET', path, headers={'Host': host, 'Connection': 'close'})
        with connection.getresponse() as response:
            if response.status != 200:
                return {'error_code': 'rate_limited' if response.status == 429 else 'target_unreachable'}
            body = response.read(257)
        return {'rtt_ms': round((time.monotonic() - started) * 1000, 1), **parse_echo(body, ip)}


def parse_echo(body, ip, hostname=None):
    if len(body) > 256:
        return {'error_code': 'invalid_echo'}
    try:
        text = body.strip().decode('ascii')
        geo = {}
        if text.startswith('{'):
            value = json.loads(text)
            if hostname == 'api.country.is' and isinstance(value, dict) and value.keys() == {'ip', 'country'}:
                value = {'ip': value['ip'], 'country_code': value['country'], 'geo_source': 'country.is'}
            required = {'ip', 'country_code', 'geo_source'}
            if not isinstance(value, dict) or not required <= value.keys() or value.keys() - required - {'ip_type'}:
                return {'error_code': 'invalid_echo'}
            country, source, ip_type = value['country_code'], value['geo_source'], value.get('ip_type')
            if (ip_type is not None and ip_type not in IP_TYPES or not isinstance(value['ip'], str)
                    or not isinstance(country, str) or not re.fullmatch(r'[A-Z]{2}', country)
                    or not isinstance(source, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._ -]{0,47}', source)):
                return {'error_code': 'invalid_echo'}
            text = value['ip']
            geo = {'verified_country_code': country, 'geo_source': source}
            if ip_type is not None:
                geo['ip_type'] = ip_type
        observed = ipaddress.ip_address(text)
        public_ip(observed)
        if observed.version != ipaddress.ip_address(ip).version or observed in local_addresses():
            return {'error_code': 'invalid_echo'}
    except (ValueError, NetError):
        return {'error_code': 'invalid_echo'}
    return {'observed_ip': str(observed), **geo}


def collect(store, link, target, udp_target=None):
    protocol = urlsplit(link).scheme
    core, binary = choose_client(store, link)
    installed = shutil.which(binary) if binary else None
    fingerprint = None
    if installed:
        try:
            info = os.stat(installed)
            fingerprint = hashlib.sha256(f'{info.st_ino}:{info.st_mtime_ns}:{info.st_size}'.encode()).hexdigest()[:24]
        except OSError:
            installed = None
    endpoint_ip = None
    stages = []

    def add(segment, entered, *, rtt_ms=None, error_code=None, observed_ip=None, **evidence):
        family_ip = {'proxy_to_trusted_target': target[1] if target else None,
                     'proxy_to_trusted_udp': udp_target[0] if udp_target else None}.get(segment, endpoint_ip)
        stages.append(dict(segment=segment, protocol=protocol, core_instance_id=core,
                           core_fingerprint=fingerprint,
                           entry_ip=endpoint_ip, ip_family=('ipv6' if ':' in family_ip else 'ipv4') if family_ip else None,
                           measurement_layer={'proxy_to_trusted_target': 'application',
                                              'proxy_to_trusted_udp': 'transport'}.get(segment, 'connection'),
                           started_at=entered, finished_at=store.network.now(), timeout_ms=TIMEOUT * 1000,
                           success=error_code is None, error_code=error_code, rtt_ms=rtt_ms,
                           observed_ip=observed_ip, **evidence))

    entered = store.network.now()
    try:
        host, port = endpoint(link, core)
        answers = resolve_public(host, port)
        for ip in answers:
            public_ip(ip)
        local = local_addresses()
        public_hosts = {value.lower().rstrip('.') for value in store.quality_local_hosts() if value}
        if host.lower().rstrip('.') in public_hosts or any(ip in local or str(ip) in public_hosts for ip in answers):
            add('router_to_upstream', entered, error_code='proxy_loop')
            return stages
        endpoint_ip = str(answers[0])
    except (UnsupportedNode, ValueError):
        add('router_to_upstream', entered, error_code='unsupported')
        return stages
    except NetError as error:
        add('router_to_upstream', entered, error_code=(
            'dns_failed' if 'resolved' in error.message else 'unsafe_endpoint'))
        return stages

    if protocol in HYSTERIA_SCHEMES | {'tuic'}:
        add('router_to_upstream', entered, error_code='udp_unverified')
    else:
        started = time.monotonic()
        try:
            with socket.create_connection((endpoint_ip, port), timeout=TIMEOUT):
                add('router_to_upstream', entered, rtt_ms=round((time.monotonic() - started) * 1000, 1))
        except OSError as error:
            add('router_to_upstream', entered, error_code=(
                'handshake_timeout' if isinstance(error, TimeoutError) else 'network_unreachable'))

    entered = store.network.now()
    if target is None:
        add('proxy_handshake', entered, error_code='target_not_configured')
        return stages

    def established(ms):
        nonlocal entered
        add('proxy_handshake', entered, rtt_ms=ms)
        entered = store.network.now()

    def request(proxy_port, timeout):
        try:
            return request_echo(proxy_port, timeout, target, established)
        except TimeoutError:
            return {'error_code': 'probe_timeout' if len(stages) == 2 else 'handshake_timeout'}
        except ssl.SSLError:
            return {'error_code': 'tls_failed'}
        except (OSError, HTTPException):
            return {'error_code': 'target_unreachable' if len(stages) == 2 else 'proxy_connection_failed'}

    result = probe(link, timeout=TIMEOUT, core=core, client_binary=installed or '',
                   configure=lambda config: pin_config(config, core, host, endpoint_ip, port), request=request)
    if len(stages) == 2:
        add('proxy_to_trusted_target', entered, **result)
    else:
        reason = {'unsupported': 'unsupported', 'unavailable': 'core_unavailable',
                  'failed': 'core_start_failed'}.get(result.get('status'), 'proxy_connection_failed')
        add('proxy_handshake', entered, error_code=result.get('error_code', reason))
    if udp_target:
        entered = store.network.now()
        if core not in ('xray-core', 'sing-box') or protocol in ('http', 'https'):
            add('proxy_to_trusted_udp', entered, error_code='udp_unsupported')
        elif ipaddress.ip_address(udp_target[0]) in local or udp_target[0] in public_hosts:
            add('proxy_to_trusted_udp', entered, error_code='proxy_loop')
        else:
            def configure_udp(config):
                pin_config(config, core, host, endpoint_ip, port)
                quality_udp.enabled_inbound(config, core)

            udp = probe(link, timeout=TIMEOUT, core=core, client_binary=installed or '',
                        configure=configure_udp, request=lambda port, _: quality_udp.request_echo(port, udp_target))
            if 'error_code' not in udp:
                udp = {'error_code': 'core_unavailable' if udp.get('status') == 'unavailable' else 'udp_relay_failed'}
            add('proxy_to_trusted_udp', entered, **udp)
    return stages
