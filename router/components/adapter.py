"""Bridge the existing proxy installers, profiles, processes and counters."""

from datetime import date
import json
import os
from pathlib import Path
import shutil
import time
from typing import Protocol

from router.core_install import _platform_key, bundled_binary, file_digest, rollback_core
from router.independent_core import publisher_core
from router.traffic_history import SAMPLE_SECONDS, _bytes
from router.system_info import core_inventory


class ComponentError(ValueError):
    def __init__(self, code, message, status=409):
        super().__init__(message)
        self.code = code
        self.status = status


class ComponentAdapter(Protocol):
    def probe_host(self, row): ...
    def status(self, row, sampled_at): ...
    def instances(self): ...
    def metrics(self, runtime): ...
    def logs(self): ...
    def validate_config(self, data, instance): ...
    def validate_instance(self, instance): ...
    def run(self, action, data, instance, progress, backup): ...


class ProxyAdapter:
    def __init__(self, store, slug):
        self.store = store
        self.slug = slug

    def probe_host(self, row):
        root = self.store.data_dir.resolve()
        bindir = root / 'bin'
        try:
            _platform_key(None, None)
            code, reason = None, None
        except ValueError as error:
            code, reason = 'HOST_UNSUPPORTED', str(error)
        parent = bindir if bindir.exists() else root
        if not code and (bindir.is_symlink() or not parent.is_dir() or not os.access(parent, os.W_OK | os.X_OK)):
            code, reason = 'PRIVILEGE_REQUIRED', '安装目录不可写，或使用了符号链接'
        if not code and self.slug == 'sing-box' and any(
            policy['active'] for policy in self.store.security.get('policies')['policies']
        ):
            code, reason = 'NETWORK_CHANGE_RISK', '有加密 DNS 策略使用锁定的 sing-box 版本'
        return {'install_allowed': code is None, 'code': code, 'reason': reason,
                'binary_present': row['installed'], 'config_ready': row['config_ready']}

    def status(self, row, sampled_at):
        target = bundled_binary(self.store.data_dir, self.slug)
        source = None
        if row['installed']:
            source = ('router_bin' if not target.is_symlink() and Path(row['path']) == target
                      else 'external_binary')
        active = row['status'] == 'running' or any(instance['running'] for instance in row['instances'])
        state = ('running' if active else 'failed' if row['error'] else
                 'installed' if row['status'] == 'unmanaged' else row['status'])
        uptime = row['uptime_seconds']
        return {
            'installed': row['installed'], 'installed_version': row['version'],
            'install_source': source, 'service_state': state, 'pid': row['pid'],
            'started_at': sampled_at - uptime if uptime is not None else None, 'uptime_seconds': uptime,
            'cpu': row['cpu_percent'], 'memory': row['memory_bytes'], 'traffic': None,
            'latest_probe_at': sampled_at, 'evidence': 'core_inventory / 进程与本机二进制',
            'ports': {'tcp': row['tcp_ports'], 'udp': row['udp_ports']}, 'config_ready': row['config_ready'],
        }

    def instances(self):
        result = []
        with self.store._local_lock:
            for key, profile in self.store.independent_profiles().items():
                if publisher_core(key) != self.slug:
                    continue
                active = self.store.publisher_runtime(key).running()
                result.append({
                    'id': key, 'instance': '' if key == self.slug else key, 'port': profile['port'],
                    'state': 'running' if active else 'failed' if profile.get('enabled') else 'stopped',
                    'desired_state': 'running' if profile.get('enabled') else 'stopped',
                    'source': 'independent_core_profiles / 受管进程', 'sampled_at': time.time(),
                })
            legacy = self.store.legacy_core(self.slug)
            active = legacy and legacy.running()
            profile = self.store._legacy_profile(self.slug, self.store.local_node_settings()) if legacy else {}
            if active or profile:
                result.append({'id': self.slug + ':legacy', 'instance': '', 'port': profile.get('port'),
                               'state': 'running' if active else 'failed',
                               'desired_state': 'running',
                               'source': 'local_node / 旧版进程', 'sampled_at': time.time()})
        return result

    def metrics(self, runtime):
        with self.store.connect() as db:
            samples = db.execute('''SELECT bucket, SUM(up), SUM(down), MAX(estimated)
                FROM publisher_traffic WHERE core=? AND day=? GROUP BY bucket ORDER BY bucket''',
                (self.slug, date.today().isoformat())).fetchall()
            last_sample = db.execute('''SELECT MAX(sampled_at) FROM publisher_traffic_checkpoint
                WHERE publisher IN (SELECT publisher FROM publisher_traffic WHERE core=?)''',
                (self.slug,)).fetchone()[0]
        traffic = _bytes(sum(row[1] for row in samples), sum(row[2] for row in samples),
                         max(row[3] for row in samples)) if samples else None
        return {
            **runtime, 'traffic': traffic, 'traffic_sampled_at': last_sample,
            'traffic_history': [{'timestamp': row[0], **_bytes(*row[1:])} for row in samples[-12:]],
            'metric_capabilities': {
                'cpu': {'source': 'ps', 'unit': '%', 'interval': 'on_request',
                        'availability': 'sampled' if runtime['cpu'] is not None else 'unknown'},
                'memory': {'source': 'ps RSS', 'unit': 'bytes', 'interval': 'on_request',
                           'availability': 'sampled' if runtime['memory'] is not None else 'unknown'},
                'traffic': {'source': 'publisher_traffic', 'unit': 'bytes', 'interval': SAMPLE_SECONDS,
                            'availability': 'sampled' if samples else 'unknown'},
            },
        }

    def logs(self):
        # Raw subprocess lines can contain credentials, even with no known key or URI format.
        levels = ('fatal', 'error', 'warn', 'debug', 'info')
        diagnostics = {'address already in use': '监听端口已被占用', 'permission denied': '权限不足',
                       'certificate has expired': '证书已过期', 'connection refused': '连接被拒绝',
                       'handshake timeout': '握手超时'}
        with self.store.connect() as db:
            events = db.execute('''SELECT timestamp, state FROM update_events WHERE target=?
                                 ORDER BY id DESC LIMIT 40''', (self.slug,)).fetchall()
        states = {'available': '发现官方更新', 'completed': '安装或更新已完成', 'failed': '安装或更新失败'}
        for event in reversed(events):
            if event['state'] in states:
                yield {'source': 'legacy_update', 'at': event['timestamp'],
                       'level': 'error' if event['state'] == 'failed' else 'info', 'message': states[event['state']]}
        for line in self.store.core_logs(self.slug).splitlines()[-100:]:
            if not line.strip():
                continue
            lower = line.lower()
            level = next((key for key in levels if key in lower.split() or f'[{key}]' in lower), 'info')
            detail = next((label for match, label in diagnostics.items() if match in lower), '内核进程日志')
            yield {'source': 'process', 'level': level, 'message': detail, 'at': None}

    def validate_config(self, data, instance):
        return self.store.validate_independent_config(self.slug, data, instance)

    def validate_instance(self, instance):
        return self.store._publisher_profile_id(self.slug, instance, self.store.independent_profiles())

    def _can_remove(self):
        store = self.store
        if any(row['state'] == 'running' or row['desired_state'] == 'running' for row in self.instances()):
            raise ComponentError('NETWORK_CHANGE_RISK', '请先停用此组件的所有发布实例')
        relay = store.relay_settings()
        if relay.get('enabled') and self.slug in relay.get('cores', []):
            raise ComponentError('NETWORK_CHANGE_RISK', '请先解除中转映射')
        if self.slug == 'sing-box' and any(policy['active'] for policy in store.security.get('policies')['policies']):
            raise ComponentError('NETWORK_CHANGE_RISK', '有加密 DNS 策略使用此内核')

    def run(self, action, data, instance, progress, backup):
        store = self.store
        if action in ('install', 'upgrade'):
            row = core_inventory(store, only=self.slug)[0]
            preflight = self.probe_host(row)
            if not preflight['install_allowed']:
                raise ComponentError(preflight['code'], preflight['reason'])
            if action == 'upgrade' and not row['installed']:
                raise ComponentError('DEPENDENCY_MISSING', '请先安装内核')
            result = store.updates.install_core(self.slug, row, progress=progress,
                retain_previous=lambda directory, stage, names: self._retain(directory, stage, names, backup))
            for service in (store.xray, store.singbox, store.hysteria):
                service.locate()
            return {key: result[key] for key in ('version', 'uptodate', 'client_only') if key in result}

        if action in ('start', 'configure'):
            if data is not None:
                store.start_independent_core(self.slug, data, instance)
            else:
                profiles = store.independent_profiles()
                key = store._publisher_profile_id(self.slug, instance, profiles)
                profile = profiles.get(key)
                if not profile:
                    raise ComponentError('CONFIG_INVALID', '请先保存独立发布配置')
                fields = ('public_host', 'port', 'public_listener', 'egress', 'upstream_id',
                          'address_mode', 'address_family', 'ddns', 'tls_mode', 'ip_certificate_email')
                config = {field: profile[field] for field in fields if field in profile}
                if config.get('tls_mode') == 'management_ip':
                    config['tls_mode'] = 'automatic'
                if profile.get('public_listener'):
                    raise ComponentError('CONFIG_INVALID', '请在配置页确认公网监听参数后启动')
                store.start_independent_core(self.slug, config, instance)
        elif action == 'stop':
            store.stop_core(self.slug, instance)
        elif action == 'restart':
            if instance:
                with store._local_lock:
                    store._publisher_profile_id(self.slug, instance, store.independent_profiles())
                    store.publisher_runtime(instance).restart()
            else:
                store.restart_core(self.slug)
        elif action == 'backup':
            return {'filename': store.backup_core_configuration(self.slug)}
        elif action == 'uninstall':
            with store._local_lock:
                self._can_remove()
                store.uninstall_core(self.slug)
        elif action == 'rollback':
            rollback_core(store.data_dir, self.slug, backup, finalize_lock=store._local_lock,
                          check_finalize=self._can_remove)
        return {}

    @staticmethod
    def _retain(directory, stage, names, backup):
        backup.parent.mkdir(mode=0o700, exist_ok=True)
        if backup.parent.is_symlink() or backup.parent.stat().st_mode & 0o077:
            raise ValueError('组件回滚目录须为 Router 的私有目录')
        backup.mkdir(mode=0o700)
        records = {}
        for name in names:
            target = directory / name
            if target.is_symlink() or target.exists() and not target.is_file():
                raise ValueError('安装目标不是受管的常规文件')
            previous = None
            if target.is_file():
                shutil.copy2(target, backup / name)
                previous = file_digest(backup / name)
            records[name] = {'previous': previous, 'installed': file_digest(stage / name)}
        (backup / 'files.json').write_text(json.dumps(records))
