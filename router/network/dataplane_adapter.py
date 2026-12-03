"""Apply HW-NET-1 policies only through the dedicated WireGuard namespace."""

from router.network.errors import NetError


def apply(document, *, enable=False, network=None, db=None):
    if network is not None:
        applied = network.wireguard.reconcile(db, document['device_id'],
                                              require_route=document['route_mode'] == 'router_gateway')
        return {'applied': applied}
    if not enable:
        return {'applied': False, 'reason': 'dataplane_disabled'}
    from router.gateway_preflight import host_preflight
    report = host_preflight()
    if report.get('status') != 'READY_FOR_TOPOLOGY':
        raise NetError('CONFIG_APPLY_FAILED', 'L3 gateway preflight did not pass', 409, True)
    raise NetError('CONFIG_APPLY_FAILED', 'L3 requires an active dedicated WireGuard runtime', 409, False)
