"""Validate a policy, then replace the active file only after the new bytes are complete."""

import json
import os
from pathlib import Path

from router.network.errors import NetError
from router.network.leak_guard import check


def recover(directory):
    directory = Path(directory)
    active = directory / 'active.json'
    previous = directory / 'previous.json'
    candidate = directory / 'candidate.json'
    if not directory.exists():
        return
    if not active.exists() and candidate.exists():
        os.replace(candidate, active)
    elif candidate.exists():
        candidate.unlink()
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
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    raw = json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2).encode()
    active = directory / 'active.json'
    candidate = directory / 'candidate.json'
    previous = directory / 'previous.json'
    if active.is_file() and active.read_bytes() == raw:
        return active
    candidate.write_bytes(raw)
    os.chmod(candidate, 0o600)
    if active.is_file():
        previous.write_bytes(active.read_bytes())
        os.chmod(previous, 0o600)
    os.replace(candidate, active)
    os.chmod(active, 0o600)
    return active
