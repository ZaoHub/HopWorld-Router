"""Measure a fixed UDP echo through a single-outbound SOCKS relay."""

from contextlib import closing
import ipaddress
import os
import secrets
import socket
import struct
import time


def _read(peer, size):
    data = bytearray()
    while len(data) < size:
        chunk = peer.recv(size - len(data))
        if not chunk:
            raise OSError('SOCKS control connection closed')
        data.extend(chunk)
    return bytes(data)


def request_echo(proxy_port, target):
    address, port = target
    target_ip = ipaddress.ip_address(address)
    destination = bytes([1 if target_ip.version == 4 else 4]) + target_ip.packed + struct.pack('!H', port)
    with closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as datagrams, \
            socket.create_connection(('127.0.0.1', proxy_port), timeout=2) as control:
        datagrams.bind(('127.0.0.1', 0))
        control.sendall(b'\x05\x01\x00')
        if _read(control, 2) != b'\x05\x00':
            raise OSError('SOCKS UDP relay rejected the handshake')
        control.sendall(b'\x05\x03\x00\x01\x7f\x00\x00\x01' + struct.pack('!H', datagrams.getsockname()[1]))
        if _read(control, 4) != b'\x05\x00\x00\x01':
            raise OSError('SOCKS UDP relay is unavailable')
        relay_ip = socket.inet_ntoa(_read(control, 4))
        relay_port = struct.unpack('!H', _read(control, 2))[0]
        if relay_ip not in ('0.0.0.0', '127.0.0.1') or not relay_port:
            raise OSError('SOCKS UDP relay is not local')
        datagrams.connect(('127.0.0.1', relay_port))
        samples = []
        prefix = b'\x00\x00\x00' + destination
        for _ in range(3):
            challenge = b'HW-UPQ-1:' + secrets.token_bytes(16)
            started = time.monotonic()
            datagrams.send(prefix + challenge)
            deadline = started + 1
            while (remaining := deadline - time.monotonic()) > 0:
                datagrams.settimeout(remaining)
                try:
                    response = datagrams.recv(256)
                except TimeoutError:
                    break
                if response == prefix + challenge:
                    samples.append(round((time.monotonic() - started) * 1000, 1))
                    break
    return {
        'udp_ok': bool(samples), 'packets_sent': 3, 'packets_received': len(samples),
        'rtt_ms': round(sum(samples) / len(samples), 1) if samples else None,
        'packet_loss_ratio': (3 - len(samples)) / 3 if samples else None,
        'error_code': None if samples else 'probe_timeout',
    }


def enabled_inbound(config, core):
    inbound = config['inbounds'][0]
    if core == 'xray-core':
        inbound.update(protocol='socks', settings={'auth': 'noauth', 'udp': True, 'ip': '127.0.0.1'})
    else:
        inbound['type'] = 'socks'


def target_env(assert_address):
    raw_address = os.environ.get('HOPWORLD_QUALITY_UDP_IP', '')
    raw_port = os.environ.get('HOPWORLD_QUALITY_UDP_PORT', '')
    if not raw_address or not raw_port:
        return None
    address = ipaddress.ip_address(raw_address)
    assert_address(address)
    port = int(raw_port)
    if not 1 <= port <= 65535:
        raise ValueError('Invalid UDP echo port')
    return str(address), port
