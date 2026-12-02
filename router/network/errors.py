"""Machine-readable HW-NET-1 errors and UTC timestamps."""

import re
from datetime import datetime, timezone


CODES = frozenset({
    'UNAUTHORIZED', 'DEVICE_REVOKED', 'PAIRING_EXPIRED', 'CAPABILITY_UNSUPPORTED',
    'IP_POOL_EXHAUSTED', 'IP_CONFLICT', 'POLICY_STALE', 'EGRESS_UNAVAILABLE',
    'UPSTREAM_UNSUPPORTED', 'DNS_GUARD_FAILED', 'CONFIG_APPLY_FAILED',
    'WIREGUARD_UNSUPPORTED', 'WG_PORT_CONFLICT', 'WG_PEER_CONFLICT', 'WG_HANDSHAKE_TIMEOUT',
    'WG_ROUTE_CONFLICT', 'WG_INTERFACE_NOT_READY', 'WG_CONFIG_INVALID',
    'BAD_REQUEST', 'NOT_FOUND', 'QUALITY_DISABLED', 'PROBE_RATE_LIMITED',
})
RETRYABLE = frozenset({'EGRESS_UNAVAILABLE', 'IP_POOL_EXHAUSTED', 'CONFIG_APPLY_FAILED', 'PROBE_RATE_LIMITED'})
AUTH_MESSAGE = 'Authentication failed'
PAIRING_MESSAGE = 'Pairing code is expired or invalid'


class NetError(Exception):
    def __init__(self, code, message, status=400, retryable=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.retryable = code in RETRYABLE if retryable is None else bool(retryable)


def utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(value):
    return value.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def parse_iso(value):
    if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', value):
        raise ValueError('bad timestamp')
    return datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
