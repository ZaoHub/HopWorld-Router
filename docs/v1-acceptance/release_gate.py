#!/usr/bin/env python3
"""Report whether the V1.0 acceptance matrix has a PASS and evidence for every P0."""

import argparse
import csv
import json
from pathlib import Path


def main():
    root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--matrix', type=Path, default=root / 'acceptance-matrix.csv')
    parser.add_argument('--evidence-root', type=Path, default=root / 'evidence')
    args = parser.parse_args()

    with args.matrix.open(encoding='utf-8-sig', newline='') as handle:
        reader = csv.DictReader(handle)
        required = {'id', 'priority', 'status', 'evidence'}
        if not required.issubset(reader.fieldnames or ()):
            parser.error('acceptance matrix has missing columns')
        rows = list(reader)
    evidence_root = args.evidence_root.resolve()
    tests = []
    for index in range(1, 21):
        identifier = f'P0-{index:02d}'
        matches = [row for row in rows if row['id'] == identifier]
        if len(matches) != 1:
            tests.append({'id': identifier, 'status': 'INVALID', 'evidence': None})
            continue
        row = matches[0]
        evidence = row['evidence'] or None
        path = (evidence_root / evidence).resolve() if evidence else None
        valid = bool(path and not Path(evidence).is_absolute() and path.is_relative_to(evidence_root)
                     and path.is_file() and path.stat().st_size > 0)
        status = row['status']
        if row['priority'] != 'P0' or status not in ('PASS', 'FAIL', 'PENDING') or (status == 'PASS' and not valid):
            status = 'INVALID'
        tests.append({'id': identifier, 'status': status, 'evidence': evidence})
    ready = all(test['status'] == 'PASS' for test in tests)
    print(json.dumps({'release': 'v1.0.0', 'environment': 'home-cgnat-vps-dns-upstream',
                      'gate': 'PASS' if ready else 'BLOCKED', 'tests': tests},
                     ensure_ascii=False, indent=2))
    return 0 if ready else 1


if __name__ == '__main__':
    raise SystemExit(main())
