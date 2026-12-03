"""Local VLESS/REALITY reset proof. Caller serializes runtime changes around each probe."""

from contextlib import contextmanager, ExitStack
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import subprocess
import tempfile
import time
import uuid

from router.local_node import LOCAL_EGRESS_SOCKS_PORT

_HOST = '127.0.0.1'
_TIMEOUT = 5


class _Failure(ValueError):
    """Only fixed, credential-free messages may cross the verifier boundary."""


def _require(condition, message):
    if not condition:
        raise _Failure(message)


@contextmanager
def _redacted():
    try:
        yield
    except _Failure:
        raise
    except (OSError, ValueError, TypeError, AttributeError, KeyError, IndexError,
            OverflowError, subprocess.SubprocessError):
        raise _Failure('Local forwarding proof could not be completed') from None


def _local_dest(dest):
    match = re.fullmatch(r'(?:\[([0-9a-fA-F:]+)\]|([0-9.]+)):([0-9]{1,5})', dest)
    return (match and ipaddress.ip_address(match[1] or match[2]).is_loopback
            and 0 < int(match[3]) < 65536)


def check_local_probe(service, settings):
    """Check proposed settings without opening files, resolving names or dialing."""
    with _redacted():
        _require(os.name == 'posix' and service.binary and Path(service.binary).is_absolute(),
                 'An absolute local Xray executable is required')
        _require(_local_dest(settings.get('dest', '')), 'REALITY requires a literal loopback target')
        _require(settings.get('egress', 'direct') == 'direct' and
                 settings.get('egress_mode', 'default') in ('default', 'direct') and
                 not settings.get('proxy_pool'), 'A direct local probe route is required')
        _require(type(settings['port']) is int and 0 < settings['port'] < 65536 and
                 re.fullmatch(r'[A-Za-z0-9_-]{43}', settings['public_key']) and
                 re.fullmatch(r'(?:[a-fA-F0-9]{2}){1,8}', settings['short_id']) and
                 re.fullmatch(r'[A-Za-z0-9.-]{1,253}', settings['server_name']),
                 'Unsupported REALITY client settings')
        uuid.UUID(settings['uuid'])


def _config(core):
    path = Path(core.path)
    _require(path.is_absolute(), 'Runtime config must have an absolute path')
    payload = path.read_bytes()
    _require(core.matches_bytes(payload), 'Cannot identify the running Xray configuration')
    return json.loads(payload)


def _direct(config, inbound):
    # Only the generated direct outbound and unrelated metrics rule are understood.
    outs = config['outbounds']
    _require(len(outs) == 1 and outs[0].get('protocol') == 'freedom' and
             set(outs[0].get('settings', {})) <= {'finalRules'} and
             set(outs[0]) <= {'protocol', 'tag', 'settings'},
             'Unsupported runtime egress')
    routing = config.get('routing', {})
    _require(set(routing) <= {'domainStrategy','rules'} and
             routing.get('domainStrategy', 'AsIs') == 'AsIs' and all(
                 rule == {'type':'field', 'inboundTag':['internal-metrics-in'],
                          'outboundTag':'internal-metrics'} for rule in routing.get('rules', []))
             and inbound.get('tag') != 'internal-metrics-in', 'Unsupported runtime routing')


def _plain(config):
    _require(set(config) <= {'log', 'inbounds', 'outbounds', 'routing', 'stats', 'policy', 'metrics'},
             'Unsupported runtime config')


def _endpoint(service, settings):
    check_local_probe(service, settings)
    _require(service.config_path == service._front.path, 'An isolated managed listener is required')
    front = _config(service._front)
    _plain(front)
    log = front.get('log')
    # Xray includes the full rejected UUID in its default access log.
    _require(log is None or log.get('loglevel') == 'none' or
             (log.get('access') in ('none', '/dev/null') and
              log.get('loglevel', 'warning') in ('warning', 'error')),
             'Disable Xray access logging before verifying UUID rejection')
    inbound, = front['inbounds']
    stream = inbound['streamSettings']
    reality = stream['realitySettings']
    _require(inbound['protocol'] == 'vless' and inbound['port'] == settings['port'] and
             set(inbound) <= {'listen','port','protocol','tag','streamSettings','settings'} and
             set(stream) == {'network','security','realitySettings'} and
             stream['network'] in ('raw','tcp') and stream['security'] == 'reality' and
             set(reality) <= {'target','dest','serverNames','shortIds','privateKey'} and
             [reality[k] for k in ('dest','target') if k in reality] == [settings['dest']] and
             settings['server_name'] in reality['serverNames'] and
             settings['short_id'].lower() in reality['shortIds'] and
             set(inbound['settings']) == {'clients','decryption'} and
             inbound['settings']['decryption'] == 'none' and
             inbound['settings']['clients'] == [{'id': settings['uuid'], 'flow': 'xtls-rprx-vision'}],
             'Unsupported VLESS/REALITY listener')
    ip = ipaddress.ip_address(inbound['listen'])
    _require(ip.is_loopback or ip.is_unspecified, 'Listener must be reachable on loopback')
    hop = {'protocol':'socks', 'settings':{'servers':[{'address':_HOST,'port':LOCAL_EGRESS_SOCKS_PORT}]}}
    if front['outbounds'] == [hop]:
        _require('routing' not in front and Path(service.config_path).name == 'xray-front.json',
                 'Unsupported front-to-egress route')
        egress = _config(service._egress)
        _plain(egress)
        socks, = [item for item in egress['inbounds'] if item.get('port') == LOCAL_EGRESS_SOCKS_PORT]
        _require(socks['protocol'] == 'socks' and socks['listen'] == _HOST and
                 set(socks) <= {'protocol','listen','tag','settings','port'} and
                 socks['settings'] == {'auth':'noauth','udp':True}, 'Unsupported local SOCKS hop')
        _direct(egress, socks)
    else:
        _direct(front, inbound)
    return ('::1' if ip.version == 6 else _HOST) if ip.is_unspecified else str(ip)


def _read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        _require(part, 'Forwarding closed before completing the challenge')
        data.extend(part)
    return bytes(data)


def _stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)


@contextmanager
def _client(binary, endpoint, settings, identity, echo_port):
    # A private Unix socket avoids a port-allocation race and an open local proxy.
    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix='hwr-proof-', dir='/tmp'))
        path = str(Path(directory) / 'in.sock')
        outbound = {'protocol': 'vless', 'settings': {'vnext': [{
            'address': endpoint, 'port': settings['port'], 'users': [{
                'id': identity, 'encryption': 'none', 'flow': 'xtls-rprx-vision'}]}]},
            'streamSettings': {'network': 'tcp', 'security': 'reality', 'realitySettings': {
                'publicKey': settings['public_key'], 'shortId': settings['short_id'],
                'serverName': settings['server_name'], 'fingerprint': 'chrome'}}}
        config = {'log': {'loglevel': 'info', 'access': 'none'}, 'outbounds': [outbound],
                  'inbounds': [{'listen': path, 'protocol': 'dokodemo-door',
                                'settings': {'address': _HOST, 'port': echo_port, 'network': 'tcp'}}]}
        process = subprocess.Popen([binary, 'run', '-c', 'stdin:'], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={})
        stack.callback(process.stdout.close)
        stack.callback(_stop, process)
        with process.stdin as pipe:
            pipe.write(json.dumps(config).encode())
        sock = stack.enter_context(socket.socket(socket.AF_UNIX))
        sock.settimeout(_TIMEOUT)
        deadline = time.monotonic() + _TIMEOUT
        while process.poll() is None and time.monotonic() < deadline:
            try:
                sock.connect(path)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(.02)
        else:
            raise _Failure('Local Xray client did not start')
        yield sock, process


def _exchange(sock, peer):
    challenge, reply = secrets.token_bytes(32), secrets.token_bytes(32)
    sock.sendall(challenge)
    _require(_read_exact(peer, 32) == challenge, 'Challenge did not reach the loopback target')
    peer.sendall(challenge + reply)
    _require(_read_exact(sock, 64) == challenge + reply, 'Loopback response did not match')


@contextmanager
def _accepted(binary, endpoint, settings, echo):
    with _client(binary, endpoint, settings, settings['uuid'], echo.getsockname()[1]) as (sock, proc):
        # Xray can defer the outbound connection until it has payload to send.
        sock.sendall(b'\x01')
        peer, _ = echo.accept()
        with peer:
            peer.settimeout(_TIMEOUT)
            _require(_read_exact(peer, 1) == b'\x01', 'Unexpected echo connection')
            _exchange(sock, peer)
            yield sock, peer, proc


def _rejected(binary, endpoint, settings, rejected_uuid, echo):
    port = echo.getsockname()[1]
    with _client(binary, endpoint, settings, rejected_uuid, port) as (sock, proc):
        sock.sendall(secrets.token_bytes(32))
        ready, _, _ = select.select([echo, sock], [], [], _TIMEOUT)
        _require(echo not in ready, 'Rejected credential reached the echo target')
        _require(sock in ready and sock.recv(1) == b'', 'Credential rejection was inconclusive')
        # This marker is emitted by the VLESS outbound only after REALITY's authenticated
        # Dial has returned. A TCP refusal, failed TLS, or client startup error lacks it.
        marker = f'proxy/vless/outbound: tunneling request to tcp:{_HOST}:{port} via '.encode()
        _require(proc.poll() is None and select.select([proc.stdout], [], [], 1)[0] and
                 marker in os.read(proc.stdout.fileno(), 65536), 'Authenticated rejection was not observed')
        _require(not select.select([echo], [], [], 0)[0], 'Rejected credential reached the echo target')


@contextmanager
def _probe(service, settings):
    endpoint = _endpoint(service, settings)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as echo:
        echo.bind((_HOST, 0))
        echo.listen(2)
        echo.settimeout(_TIMEOUT)
        yield endpoint, echo


def verify_forwarding(service, settings, *, rejected_uuid=None):
    """Preflight exercises success and negative-proof support; postcommit tests the old ID."""
    with _redacted(), _probe(service, settings) as (endpoint, echo):
        denied = str(uuid.uuid4() if rejected_uuid is None else uuid.UUID(rejected_uuid))
        _require(uuid.UUID(settings['uuid']) != uuid.UUID(denied), 'Rejected UUID equals accepted UUID')
        with _accepted(service.binary, endpoint, settings, echo):
            _rejected(service.binary, endpoint, settings, denied, echo)
        # Fresh positive control through the same listener and target after the denial.
        with _accepted(service.binary, endpoint, settings, echo):
            pass


@contextmanager
def established_session(service, settings):
    """Hold a proven old stream across reset. Call the yielded check after stopping the old core."""
    with _redacted(), _probe(service, settings) as (endpoint, echo):
        with _accepted(service.binary, endpoint, settings, echo) as (sock, peer, proc):
            def check_closed():
                with _redacted():
                    for stream in (peer, sock):
                        try:
                            closed = stream.recv(1) == b''
                        except ConnectionResetError:
                            closed = True
                        _require(closed, 'Established session survived reset')
                    _require(proc.poll() is None, 'Session probe client died')
            yield check_closed
