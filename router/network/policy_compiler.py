"""Validate a policy, then replace the active file only after the new bytes are complete."""

import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from router.network.errors import NetError
from router.network.leak_guard import check


def recover(directory):
    directory = Path(directory)
    active = directory / 'active.json'
    previous = directory / 'previous.json'
    candidate = directory / 'candidate.json'
    if not directory.exists():
        return
    candidate.unlink(missing_ok=True)
    if not active.exists() and previous.exists():
        os.replace(previous, active)


def validate(document):
    try:
        check(document)
    except NetError:
        raise
    except (TypeError, ValueError, KeyError):
        raise NetError('CONFIG_APPLY_FAILED', 'Policy failed validation', 409, False) from None
    return document


def commit(directory, document):
    validate(document)
    directory = Path(directory)
    raw = json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2).encode()
    active = directory / 'active.json'
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if active.is_file():
            current = active.read_bytes()
            if current == raw:
                return active
            _replace(directory / 'previous.json', current)
        _replace(active, raw)
    except OSError:
        raise NetError('CONFIG_APPLY_FAILED', 'Policy snapshot could not be written', 409, True) from None
    return active


def _replace(path, data):
    with NamedTemporaryFile(dir=path.parent, prefix='.policy-', delete=False) as candidate:
        try:
            candidate.write(data)
            candidate.flush()
            os.fsync(candidate.fileno())
            os.replace(candidate.name, path)
        finally:
            Path(candidate.name).unlink(missing_ok=True)
