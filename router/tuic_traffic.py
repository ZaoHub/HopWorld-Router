"""Read Linux UDP byte counters for the client side of a TUIC publisher."""

import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from urllib.parse import urlsplit


HELPER = Path('/usr/lib/hopworld-router/deploy/hopworld-tuic-traffic')
RUNTIME_HELPER = Path('/var/lib/hopworld-router-runtime/current/deploy/hopworld-tuic-traffic')


def _run(config_path, action, *args):
    if sys.platform != 'linux':
        return None
    helper = RUNTIME_HELPER if RUNTIME_HELPER.is_file() else HELPER
    if os.geteuid() == 0:
        if not helper.is_file():
            helper = Path(__file__).resolve().parents[1] / 'deploy' / HELPER.name
        command = ['/bin/sh', str(helper)]
    elif helper.is_file():
        command = ['/usr/bin/sudo', '-n', str(helper)]
    else:
        return None
    try:
        path = config_path.parent.resolve() / config_path.name
        key = hashlib.sha256(os.fsencode(path)).hexdigest()[:24]
        request = ' '.join((action, key, *args)) + '\n'
        result = subprocess.run(command, input=request, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                text=True, timeout=1, check=True)
        return result.stdout
    except (OSError, subprocess.SubprocessError):
        return None


def sample(config_path):
    try:
        config = json.loads(config_path.read_text())
        endpoint = urlsplit('//' + config['server'])
        port = endpoint.port
        if endpoint.hostname == '::':
            dual_stack = config.get('dual_stack')
            if dual_stack is None:
                dual_stack = Path('/proc/sys/net/ipv6/bindv6only').read_text().strip() == '0'
            scope = 'dual' if dual_stack else 'ipv6'
        else:
            scope = {'127.0.0.1': 'loopback', '0.0.0.0': 'ipv4'}[endpoint.hostname]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not port:
        return None
    raw = _run(config_path, 'sample', str(port), scope, secrets.token_hex(12))
    if raw is None:
        return None
    try:
        counters = {entry['counter']['name']: entry['counter']['bytes']
                    for entry in json.loads(raw)['nftables'] if 'counter' in entry}
        up_name, = (name for name in counters if name.startswith('up_'))
        epoch = up_name.removeprefix('up_')
        return epoch, counters[up_name], counters['down_' + epoch]
    except (ValueError, KeyError, TypeError):
        return None


def remove(config_path):
    _run(config_path, 'remove')
