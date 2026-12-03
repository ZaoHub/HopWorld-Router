"""SQLite tables for HW-NET-1. Existing tables are never renamed or dropped."""

from contextlib import contextmanager
import contextvars
import json
import re
import sqlite3
import uuid

from router.network.errors import iso


_REQUEST_ID = contextvars.ContextVar('hw_net_request_id', default='')


SCHEMA = '''
CREATE TABLE IF NOT EXISTS schema_migrations (
    feature TEXT PRIMARY KEY, revision INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS net_virtual_networks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    ipv4_cidr TEXT,
    ipv6_ula_prefix TEXT,
    gateway4 TEXT,
    gateway6 TEXT,
    isolation_scope TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS net_ip_pools (
    id TEXT PRIMARY KEY,
    network_id TEXT NOT NULL,
    family TEXT NOT NULL,
    cidr TEXT NOT NULL,
    excluded_ranges TEXT NOT NULL,
    lease_ttl_seconds INTEGER NOT NULL,
    grace_seconds INTEGER NOT NULL,
    quarantine_seconds INTEGER NOT NULL,
    allocation_mode TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS net_ip_leases (
    id TEXT PRIMARY KEY,
    network_id TEXT NOT NULL,
    pool_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    address TEXT NOT NULL,
    state TEXT NOT NULL,
    is_static INTEGER NOT NULL,
    expires_at TEXT,
    idempotency_key TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS net_devices (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    platform TEXT NOT NULL,
    os_version TEXT NOT NULL,
    app_version TEXT NOT NULL,
    public_key TEXT NOT NULL,
    features_json TEXT NOT NULL,
    credential_version INTEGER NOT NULL,
    status TEXT NOT NULL,
    assignment_kind TEXT NOT NULL,
    token_hash TEXT,
    token_expires_at TEXT,
    last_seen_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS net_pairing_sessions (
    id TEXT PRIMARY KEY,
    code_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    attempts_left INTEGER NOT NULL,
    approved_by TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS net_egress_nodes (
    id TEXT PRIMARY KEY,
    upstream_ref TEXT NOT NULL,
    kind TEXT NOT NULL,
    country_code TEXT NOT NULL,
    region TEXT NOT NULL,
    city TEXT NOT NULL,
    capabilities TEXT NOT NULL,
    status TEXT NOT NULL,
    credential_ref TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS net_egress_probes (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    observed_ip TEXT,
    ip_family TEXT,
    geo_source TEXT NOT NULL,
    country_code TEXT,
    tcp_ok INTEGER NOT NULL,
    udp_ok INTEGER NOT NULL,
    rtt_ms INTEGER,
    loss REAL,
    reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS net_egress_pools (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    country_code TEXT NOT NULL,
    node_ids TEXT NOT NULL,
    failure_mode TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS net_route_policies (
    id TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    rules_json TEXT NOT NULL,
    status TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS net_audit_events (
    id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    ts TEXT NOT NULL,
    details_redacted TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS net_lease_address_held
    ON net_ip_leases(network_id, address)
    WHERE state IN ('reserved', 'active', 'grace', 'quarantined');
CREATE UNIQUE INDEX IF NOT EXISTS net_lease_device_pool
    ON net_ip_leases(pool_id, device_id)
    WHERE state IN ('reserved', 'active', 'grace');
CREATE UNIQUE INDEX IF NOT EXISTS net_lease_idem
    ON net_ip_leases(network_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL AND state IN ('reserved', 'active', 'grace', 'quarantined');
CREATE UNIQUE INDEX IF NOT EXISTS net_policy_revision
    ON net_route_policies(scope, subject_id, revision);
'''

HELD = ('reserved', 'active', 'grace', 'quarantined')
_SECRET = re.compile(r'token|secret|password|private|pairing|credential|code', re.I)


def migrate(store):
    with store.connect() as db:
        db.executescript(SCHEMA)
        columns = {row['name'] for row in db.execute('PRAGMA table_info(net_devices)')}
        if 'dns_report' not in columns:
            db.execute("ALTER TABLE net_devices ADD COLUMN dns_report TEXT NOT NULL DEFAULT '未知'")
        columns = {row['name'] for row in db.execute('PRAGMA table_info(net_egress_probes)')}
        if 'ip_type' not in columns:
            db.execute('ALTER TABLE net_egress_probes ADD COLUMN ip_type TEXT')
        db.execute("INSERT OR IGNORE INTO schema_migrations(feature, revision) VALUES ('hw-net-1', 1)")


def rollback(db):
    """Drop only HW-NET-1 tables. Callers snapshot the database first."""
    db.executescript('''
        DROP TABLE IF EXISTS net_audit_events;
        DROP TABLE IF EXISTS net_route_policies;
        DROP TABLE IF EXISTS net_egress_pools;
        DROP TABLE IF EXISTS net_egress_probes;
        DROP TABLE IF EXISTS net_egress_nodes;
        DROP TABLE IF EXISTS net_pairing_sessions;
        DROP TABLE IF EXISTS net_devices;
        DROP TABLE IF EXISTS net_ip_leases;
        DROP TABLE IF EXISTS net_ip_pools;
        DROP TABLE IF EXISTS net_virtual_networks;
        DELETE FROM schema_migrations WHERE feature = 'hw-net-1';
    ''')


@contextmanager
def immediate(store):
    db = sqlite3.connect(store.path, timeout=30, isolation_level=None)
    db.row_factory = sqlite3.Row
    try:
        db.execute('PRAGMA busy_timeout = 30000')
        db.execute('PRAGMA foreign_keys = ON')
        db.execute('BEGIN IMMEDIATE')
        try:
            yield db
            db.execute('COMMIT')
        except Exception:
            db.execute('ROLLBACK')
            raise
    finally:
        db.close()


def redact(value):
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            secret = _SECRET.search(str(key)) or (isinstance(item, str) and item.startswith('hwn1.'))
            cleaned[key] = '[redacted]' if secret else redact(item)
        return cleaned
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, str) and value.startswith('hwn1.'):
        return '[redacted]'
    return value


def audit(db, now, actor, action, target, details):
    payload = redact(details or {})
    if not isinstance(payload, dict):
        payload = {'detail': payload}
    current = _REQUEST_ID.get()
    if current:
        payload['request_id'] = current
    db.execute(
        'INSERT INTO net_audit_events(id, actor, action, target, ts, details_redacted) VALUES (?,?,?,?,?,?)',
        (str(uuid.uuid4()), str(actor)[:120], str(action)[:80], str(target)[:200], iso(now),
         json.dumps(payload, ensure_ascii=False)[:2000]),
    )
    db.execute('''DELETE FROM net_audit_events WHERE rowid < COALESCE(
        (SELECT rowid FROM net_audit_events ORDER BY rowid DESC LIMIT 1 OFFSET 999), 0)''')


def bump_device_policy(db, device_id, now):
    row = db.execute(
        "SELECT * FROM net_route_policies WHERE scope='device' AND subject_id=? AND status='active' "
        'ORDER BY revision DESC LIMIT 1', (device_id,),
    ).fetchone()
    if row is None:
        return None
    rules = json.loads(row['rules_json'])
    rules['issued_at'] = iso(now)
    rules['expires_at'] = iso_after(now, 24 * 3600)
    db.execute("UPDATE net_route_policies SET status='superseded' WHERE id=?", (row['id'],))
    revision = row['revision'] + 1
    db.execute(
        'INSERT INTO net_route_policies(id, scope, subject_id, revision, rules_json, status, updated_at) '
        "VALUES (?,?,?,?,?,'active',?)",
        (str(uuid.uuid4()), 'device', device_id, revision, json.dumps(rules, ensure_ascii=False), iso(now)),
    )
    return revision


def iso_after(now, seconds):
    from datetime import timedelta
    return iso(now + timedelta(seconds=seconds))


def pepper(db):
    import secrets
    row = db.execute("SELECT value FROM settings WHERE key='net_pairing_pepper'").fetchone()
    if row is not None:
        return bytes.fromhex(row['value'])
    value = secrets.token_bytes(32)
    db.execute('INSERT INTO settings(key, value) VALUES (?, ?)', ('net_pairing_pepper', value.hex()))
    return value
