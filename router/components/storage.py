"""Additive HW-COMP-1 migration and private pre-migration snapshot."""

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time

from router.database_backup import snapshot

REVISION = 1
SCHEMA = (
    '''CREATE TABLE IF NOT EXISTS schema_migrations (
        feature TEXT PRIMARY KEY, revision INTEGER NOT NULL)''',
    '''CREATE TABLE component_catalog (
        component_id TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE, category TEXT NOT NULL,
        manifest_version TEXT NOT NULL, manifest_json TEXT NOT NULL, official_source TEXT NOT NULL,
        updated_at REAL NOT NULL)''',
    '''CREATE TABLE component_adapters (
        component_id TEXT NOT NULL REFERENCES component_catalog, adapter_version TEXT NOT NULL,
        backend TEXT NOT NULL, platform TEXT NOT NULL, arch TEXT NOT NULL, capabilities_json TEXT NOT NULL,
        adapter_status TEXT NOT NULL, test_evidence_ref TEXT, tested_version TEXT, verified_at REAL,
        PRIMARY KEY (component_id, adapter_version, backend, platform, arch))''',
    '''CREATE TABLE component_installations (
        installation_id TEXT PRIMARY KEY, component_id TEXT NOT NULL REFERENCES component_catalog,
        host_id TEXT NOT NULL, backend TEXT NOT NULL, installed_version TEXT, install_source TEXT,
        artifact_digest TEXT, state TEXT NOT NULL, installed_at REAL, updated_at REAL NOT NULL,
        UNIQUE (host_id, component_id, backend))''',
    '''CREATE TABLE component_instances (
        instance_id TEXT PRIMARY KEY, installation_id TEXT NOT NULL REFERENCES component_installations,
        display_name TEXT NOT NULL, config_revision TEXT, desired_state TEXT NOT NULL,
        observed_state TEXT NOT NULL, last_probe_at REAL, last_error_code TEXT)''',
    '''CREATE TABLE component_jobs (
        job_id TEXT PRIMARY KEY, component_id TEXT NOT NULL REFERENCES component_catalog, instance_id TEXT,
        request_id TEXT NOT NULL, request_fingerprint TEXT NOT NULL, action TEXT NOT NULL, status TEXT NOT NULL,
        created_at REAL NOT NULL, started_at REAL, ended_at REAL, actor TEXT NOT NULL,
        result_redacted TEXT NOT NULL, rollback_ref TEXT, UNIQUE (actor, request_id))''',
    '''CREATE UNIQUE INDEX component_one_active_job ON component_jobs(component_id)
        WHERE status IN ('queued', 'running')''',
    '''CREATE TABLE component_capability_evidence (
        id TEXT PRIMARY KEY, component_id TEXT NOT NULL REFERENCES component_catalog, installed_version TEXT NOT NULL,
        platform TEXT NOT NULL, arch TEXT NOT NULL, capability_key TEXT NOT NULL, direction TEXT NOT NULL,
        status TEXT NOT NULL, probe_at REAL NOT NULL, evidence_ref TEXT NOT NULL)''',
    '''CREATE INDEX component_evidence_version ON component_capability_evidence
        (component_id, installed_version, platform, arch, probe_at)''',
    '''CREATE TABLE component_audit_events (
        event_id TEXT PRIMARY KEY, actor TEXT NOT NULL, component_id TEXT NOT NULL REFERENCES component_catalog,
        instance_id TEXT, action TEXT NOT NULL, at REAL NOT NULL, details_redacted TEXT NOT NULL)''',
    '''CREATE INDEX component_audit_component ON component_audit_events(component_id, at)''',
)


def backup_before_migration(store):
    with store.connect() as db:
        names = {row['name'] for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if not {'settings', 'sources', 'manual_nodes', 'disabled_nodes'} <= names or 'component_catalog' in names:
            return
        path = store.data_dir / f'{Path(store.path).name}-before-hw-comp-1.db'
        if path.exists():
            return
        fd, staged = tempfile.mkstemp(prefix='.component-snapshot-', dir=store.data_dir)
        os.close(fd)
        try:
            snapshot(db, staged)
            with closing(sqlite3.connect(staged)) as check:
                if check.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                    raise ValueError('组件迁移前的 SQLite 快照未通过完整性校验')
            try:
                os.link(staged, path)
            except FileExistsError:
                pass
        finally:
            Path(staged).unlink(missing_ok=True)


def migrate(connect, catalog):
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        db.execute(SCHEMA[0])
        row = db.execute("SELECT revision FROM schema_migrations WHERE feature = 'HW-COMP-1'").fetchone()
        if row is None:
            for statement in SCHEMA[1:]:
                db.execute(statement)
            db.execute("INSERT INTO schema_migrations VALUES ('HW-COMP-1', ?)", (REVISION,))
        elif row['revision'] != REVISION:
            raise ValueError('组件数据库版本与当前程序不兼容')
        now = time.time()
        for item in catalog.values():
            db.execute('''INSERT INTO component_catalog VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(component_id) DO UPDATE SET category=excluded.category,
                manifest_version=excluded.manifest_version, manifest_json=excluded.manifest_json,
                official_source=excluded.official_source, updated_at=excluded.updated_at
                WHERE component_catalog.manifest_json != excluded.manifest_json
                  AND component_catalog.slug = excluded.slug''',
                (item['component_id'], item['slug'], item['category'], item['schema_version'],
                 json.dumps(item, ensure_ascii=False), item['official']['project_url'], now))
            if db.execute('SELECT slug FROM component_catalog WHERE component_id=?',
                          (item['component_id'],)).fetchone()['slug'] != item['slug']:
                raise ValueError('已注册组件的 slug 不可更改')
