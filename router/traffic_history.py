"""Shared units and sampling intervals for traffic counters."""

SAMPLE_SECONDS = 2
STALE_SECONDS = 3 * SAMPLE_SECONDS
FIVE_MINUTES = 300
LIVE_INTERVAL = 10
LIVE_POINTS = 180

def _bytes(up=None, down=None, estimated=False):
    return {
        'up_bytes': up,
        'down_bytes': down,
        'total_bytes': up + down if up is not None else None,
        'estimated': bool(estimated),
    }
