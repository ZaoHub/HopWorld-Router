"""Share fresh LAN gateway observations with the unprivileged management service."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import stat
import tempfile
import time


STATUS_PATH = Path('/run/hopworld-security/gateway.json')
INTERVAL = 2
MAX_AGE = 10
BASE = {'mode': 'strict', 'scope': 'lan_gateway', 'verified': False}


def _trusted(metadata, predicate):
    return metadata.st_uid == 0 and metadata.st_mode & 0o022 == 0 and predicate(metadata.st_mode)


@contextmanager
def reporter(path=STATUS_PATH):
    import fcntl

    path.parent.mkdir(mode=0o755, exist_ok=True)
    if not _trusted(path.parent.lstat(), stat.S_ISDIR):
        raise ValueError('网关状态目录必须由 root 管理')
    with os.fdopen(os.open(path.with_suffix('.lock'), os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600), 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

        def publish(active):
            with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as output:
                pending = Path(output.name)
                try:
                    json.dump({'active': active, 'at': time.time(), 'monotonic': time.monotonic()}, output)
                    output.flush()
                    os.fchmod(output.fileno(), 0o644)
                    pending.replace(path)
                finally:
                    pending.unlink(missing_ok=True)

        publish(False)
        try:
            yield publish
        finally:
            publish(False)


def read_status(path=STATUS_PATH):
    try:
        if not _trusted(path.parent.lstat(), stat.S_ISDIR):
            raise ValueError
        with os.fdopen(os.open(path, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK), 'rb') as stream:
            if not _trusted(os.fstat(stream.fileno()), stat.S_ISREG):
                raise ValueError
            report = json.loads(stream.read(1024))
        if (type(report['active']) is not bool or not 0 <= time.monotonic() - report['monotonic'] <= MAX_AGE
                or type(report['at']) not in (int, float) or not 0 <= report['at'] < float('inf')):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        return {**BASE, 'status': 'INCONCLUSIVE', 'kill_switch': 'INCONCLUSIVE', 'observed_at': None}
    active = report['active']
    return {**BASE, 'status': 'ACTIVE_UNVERIFIED' if active else 'INCONCLUSIVE',
            'kill_switch': 'RULES_OBSERVED' if active else 'INCONCLUSIVE', 'observed_at': report['at']}
