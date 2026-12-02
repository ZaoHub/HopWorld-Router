"""Calculate window statistics only after splitting samples by measurement context."""

from math import ceil
from statistics import mean

WINDOW = 900
MIN_SAMPLES = 20
EMA_ALPHA = 0.3


def aggregate(rows, thresholds):
    if not rows:
        return {
            'sample_count': 0, 'confidence': 'insufficient_data', 'score': None,
            'rtt_ms': None, 'rtt_p50_ms': None, 'rtt_p95_ms': None, 'jitter_ms': None,
            'probe_timeout_ratio': None, 'connect_success_ratio': None, 'packet_loss_ratio': None,
        }
    rtts = [row['rtt_ms'] for row in rows if row['success'] and row['rtt_ms'] is not None]
    ordered = sorted(rtts)
    p50 = ordered[ceil(.50 * len(ordered)) - 1] if ordered else None
    p95 = ordered[ceil(.95 * len(ordered)) - 1] if ordered else None
    jitter = round(mean(abs(b - a) for a, b in zip(rtts, rtts[1:])), 2) if len(rtts) >= 2 else None
    count = len(rows)
    verified_packets = [row for row in rows if row.get('packet_loss_ratio') is not None]
    sent = sum(row['packets_sent'] for row in verified_packets)
    received = sum(row['packets_received'] for row in verified_packets)
    failures = sum(row['error_code'] in ('handshake_timeout', 'probe_timeout') for row in rows) / count
    success = sum(bool(row['success']) for row in rows) / count
    score = None
    confidence = 'insufficient_data'
    # TCP/HTTPS measurements provide timeout evidence. They have no transport loss or load telemetry.
    if count >= MIN_SAMPLES and jitter is not None and rows[-1]['segment'] == 'proxy_to_trusted_target':
        weighted = (.30 * max(0, 1 - p95 / thresholds['rtt_limit_ms'])
                    + .30 * (1 - failures)
                    + .15 * max(0, 1 - jitter / thresholds['jitter_limit_ms'])
                    + .15 * success)
        score = round(100 * weighted, 1)
        confidence = 'low'
    return {
        'sample_count': count, 'rtt_ms': rows[-1]['rtt_ms'], 'rtt_p50_ms': p50, 'rtt_p95_ms': p95,
        'jitter_ms': jitter, 'jitter_method': 'rtt_abs_delta_mean' if jitter is not None else 'unknown',
        'packet_loss_ratio': (sent - received) / sent if sent else None,
        'packets_sent': sent or None, 'packets_received': received if sent else None,
        'probe_timeout_ratio': failures, 'connect_success_ratio': success,
        'http_success_ratio': success if rows[-1]['segment'] == 'proxy_to_trusted_target' else None,
        'score': score, 'confidence': confidence, 'loss_metric_type': 'probe_timeout_ratio' if score is not None else None,
    }


def state(last, history, metrics, thresholds):
    code = last['error_code']
    if code in ('unsupported', 'udp_unsupported', 'udp_unverified', 'core_unavailable'):
        return 'unsupported'
    if code == 'authentication_failed':
        return 'auth_failed'
    if code in ('unsafe_endpoint', 'proxy_loop') or (
            len(history) >= 3 and all(not row['success'] for row in history[-3:])):
        return 'unavailable'
    if not last['success']:
        return 'degraded' if any(row['success'] for row in history) else 'probing'
    if any(not row['success'] for row in history[-3:-1]):
        return 'recovering'
    if metrics['score'] is None or not last['observed_ip']:
        return 'probing'
    if (metrics['rtt_p95_ms'] >= thresholds['rtt_limit_ms']
            or metrics['jitter_ms'] >= thresholds['jitter_limit_ms']
            or metrics['probe_timeout_ratio'] > thresholds['timeout_limit']
            or metrics['connect_success_ratio'] < thresholds['success_min']):
        return 'degraded'
    return 'healthy'


def sustained_gain(current, candidate, minimum):
    current_ema = candidate_ema = None
    for old, new in zip(current, candidate):
        if current_ema is None:
            current_ema, candidate_ema = old, new
        else:
            current_ema += EMA_ALPHA * (old - current_ema)
            candidate_ema += EMA_ALPHA * (new - candidate_ema)
        if new - old < minimum or candidate_ema - current_ema < minimum:
            return False
    return len(current) == len(candidate) == 3
