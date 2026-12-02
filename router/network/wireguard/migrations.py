"""Additive HW-WG-1 schema. Secrets are age ciphertext, kept outside public views."""

from pathlib import Path
import os
import tempfile

from router.database_backup import snapshot
from router.network.migrations import immediate


SCHEMA = (
    '''CREATE TABLE wg_interfaces (
        id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, role TEXT NOT NULL, backend TEXT NOT NULL,
        network_id TEXT REFERENCES net_virtual_networks(id), listen_port INTEGER NOT NULL,
        endpoint TEXT, addresses_json TEXT NOT NULL, dns_json TEXT NOT NULL, mtu INTEGER NOT NULL,
        public_key TEXT, encrypted_keys BLOB, desired_state TEXT NOT NULL DEFAULT 'disabled',
        applied_revision INTEGER, revision INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    )''',
    '''CREATE UNIQUE INDEX wg_interface_port ON wg_interfaces(listen_port) WHERE listen_port > 0''',
    '''CREATE UNIQUE INDEX wg_interface_network ON wg_interfaces(network_id) WHERE network_id IS NOT NULL''',
    '''CREATE TABLE wg_peers (
        id TEXT PRIMARY KEY, interface_id TEXT NOT NULL REFERENCES wg_interfaces(id),
        device_id TEXT REFERENCES net_devices(id), lease_id TEXT REFERENCES net_ip_leases(id),
        upstream_id TEXT REFERENCES net_egress_nodes(id), public_key TEXT NOT NULL, endpoint TEXT,
        allowed_ips_json TEXT NOT NULL, keepalive_sec INTEGER NOT NULL, idempotency_key TEXT,
        created_at TEXT NOT NULL, UNIQUE(lease_id),
        UNIQUE(device_id, idempotency_key)
    )''',
    '''CREATE UNIQUE INDEX wg_upstream_key ON wg_peers(interface_id, public_key) WHERE device_id IS NULL''',
    '''CREATE TABLE wg_import_sources (
        interface_id TEXT PRIMARY KEY REFERENCES wg_interfaces(id), config_fingerprint TEXT NOT NULL,
        imported_at TEXT NOT NULL
    )''',
    '''CREATE TABLE wg_runtime_snapshots (
        interface_id TEXT NOT NULL REFERENCES wg_interfaces(id),
        peer_id TEXT PRIMARY KEY REFERENCES wg_peers(id), observed_at TEXT NOT NULL,
        last_handshake_at TEXT, rx_bytes INTEGER NOT NULL, tx_bytes INTEGER NOT NULL
    )''',
    '''CREATE TABLE wg_config_revisions (
        interface_id TEXT NOT NULL REFERENCES wg_interfaces(id), revision INTEGER NOT NULL,
        spec_json TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(interface_id, revision)
    )''',
)


def migrate(store):
    with immediate(store) as db:
        migration = db.execute("SELECT revision FROM schema_migrations WHERE feature='hw-wg-1'").fetchone()
        if migration:
            if migration['revision'] != 1:
                raise ValueError('WireGuard database revision is incompatible with this Router version')
            return
        # The dedicated snapshot covers upgrades from databases already on HW-NET-1.
        with store.connect() as source:
            path = store.data_dir / f'{Path(store.path).name}-before-hw-wg-1.db'
            if not path.exists():
                fd, staged = tempfile.mkstemp(prefix='.wg-snapshot-', dir=store.data_dir)
                os.close(fd)
                try:
                    snapshot(source, staged)
                    os.replace(staged, path)
                finally:
                    Path(staged).unlink(missing_ok=True)
        for statement in SCHEMA:
            db.execute(statement)
        db.execute("INSERT INTO schema_migrations VALUES ('hw-wg-1', 1)")


def rollback(store):
    """Run while stopped, after removing managed interfaces and taking a fresh snapshot."""
    with immediate(store) as db:
        for table in ('wg_runtime_snapshots', 'wg_config_revisions', 'wg_import_sources',
                      'wg_peers', 'wg_interfaces'):
            db.execute(f'DROP TABLE IF EXISTS {table}')
        db.execute("DELETE FROM schema_migrations WHERE feature='hw-wg-1'")
