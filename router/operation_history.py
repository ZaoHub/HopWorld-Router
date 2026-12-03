"""Records for management requests and persisted configuration revisions."""

import hashlib
import json
import time


def migrate(db):
    db.executescript('''
        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY, actor TEXT NOT NULL, operation TEXT NOT NULL,
            target TEXT NOT NULL, status INTEGER NOT NULL, created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS config_revisions (
            id INTEGER PRIMARY KEY, object_id TEXT NOT NULL, checksum TEXT,
            status TEXT NOT NULL, rollback_ref INTEGER REFERENCES config_revisions(id),
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS config_revisions_object ON config_revisions(object_id, id);
    ''')


def save_config(db, key, value, *, per_instance=False):
    if not db.in_transaction:
        db.execute('BEGIN IMMEDIATE')
    current = db.execute('SELECT value FROM settings WHERE key=?', (key,)).fetchone()
    previous = json.loads(current[0]) if current else None
    if per_instance:
        before, after = previous or {}, value or {}
        for identifier in sorted(before.keys() | after.keys()):
            record_revision(db, f'{key}/{identifier}', before.get(identifier), after.get(identifier))
    else:
        record_revision(db, key, previous, value)
    if value is None:
        db.execute('DELETE FROM settings WHERE key=?', (key,))
    else:
        db.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)', (key, json.dumps(value, ensure_ascii=False)))


def record_revision(db, object_id, previous, value):
    if previous == value:
        return
    parent = db.execute('SELECT id FROM config_revisions WHERE object_id=? ORDER BY id DESC LIMIT 1',
                        (object_id,)).fetchone()
    if parent is None and previous is not None:
        record_revision(db, object_id, None, previous)
        parent = db.execute('SELECT id FROM config_revisions WHERE object_id=? ORDER BY id DESC LIMIT 1',
                            (object_id,)).fetchone()
    checksum = (hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
                if value is not None else None)
    db.execute('INSERT INTO config_revisions(object_id,checksum,status,rollback_ref,created_at) VALUES (?,?,?,?,?)',
               (object_id, checksum, 'saved' if value is not None else 'removed',
                parent[0] if parent else None, int(time.time())))
