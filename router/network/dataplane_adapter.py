"""Decide whether a compiled policy may touch the host data plane.

shortcut: control-plane file only, install routes when the WireGuard gateway owns the data plane.
"""

from router.network.errors import NetError


def apply(document, *, enable=False):
    del document
    if not enable:
        return {'applied': False, 'reason': 'dataplane_disabled'}
    from router.gateway_preflight import host_preflight
    report = host_preflight()
    if report.get('status') != 'READY_FOR_TOPOLOGY':
        raise NetError('CONFIG_APPLY_FAILED', 'L3 gateway preflight did not pass', 409, True)
    raise NetError('CONFIG_APPLY_FAILED', 'L3 gateway backend is not installed', 409, False)
