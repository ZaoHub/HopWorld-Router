"""Expose K7 through the shared component catalog and audited job service."""

import json
import time

from router.components.adapter import ComponentError
from router.network.errors import NetError, parse_iso


class WireGuardAdapter:
    slug = 'wireguard'

    def __init__(self, service):
        self.service = service

    def probe_host(self, row):
        del row
        return {**self.service.runtime.capabilities(), 'install_allowed': False, 'code': 'MANUAL_ACTION_REQUIRED'}

    def instances(self):
        return [{**item, 'id': 'K7:' + item['id'], 'instance': item['id'], 'state': item['actual_state'],
                 'port': item['runtime']['port'] or item['listen_port'], 'sampled_at': time.time()} for item in self.service.interfaces()['interfaces']]

    def status(self, row, sampled_at):
        del row
        caps = self.probe_host(None)
        enabled = [item['actual_state'] for item in self.service.interfaces()['interfaces']
                   if item['desired_state'] == 'running']
        installed = caps['tools']['wg'] and caps['tools']['ip']
        version = None
        if caps['tools']['wg']:
            try:
                version = self.service.runtime.call('wg', '--version').stdout.decode().splitlines()[0]
            except (NetError, IndexError):
                pass
        state = ('unknown' if caps['management_only'] else
                 ('degraded' if any(item != 'running' for item in enabled) else 'running' if enabled else 'stopped'))
        return {'installed': installed, 'installed_version': version,
                'install_source': 'external_binary' if installed else None, 'service_state': state,
                'started_at': None, 'cpu': None, 'memory': None, 'traffic': None, 'config_ready': False,
                'latest_probe_at': sampled_at, 'evidence': caps['reason']}

    def metrics(self, runtime):
        data = self.service.peers()
        return {**runtime, **data, 'metric_capabilities': {
            'wireguard': {'source': 'wg show', 'unit': '同行握手时间 / 字节', 'interval': 'on_request'},
        }}

    def logs(self):
        # Commands can emit configuration fields. Publish structured audit events instead.
        with self.service.store.connect() as db:
            rows = db.execute("""SELECT ts,action,target,details_redacted FROM net_audit_events
                              WHERE action LIKE 'wireguard.%' ORDER BY rowid DESC LIMIT 100""").fetchall()
        return [{'source': 'process', 'level': 'info', 'at': parse_iso(row['ts']).timestamp(),
                 'action': row['action'], 'instance': row['target'], **json.loads(row['details_redacted'])}
                for row in rows]

    def validate_config(self, data, instance):
        raise ValueError('请在 WireGuard 接入与上游页面创建和校验配置')

    def validate_instance(self, instance):
        with self.service.store.connect() as db:
            try:
                self.service._find(db, instance)
            except NetError:
                raise ValueError('WireGuard 实例不存在') from None

    def run(self, action, data, instance, progress, backup):
        del data, progress, backup
        if action not in ('start', 'stop', 'restart'):
            raise ComponentError('MANUAL_ACTION_REQUIRED', '请由主机管理员管理 WireGuard 工具和后端版本')
        if not instance:
            raise ComponentError('CONFIG_INVALID', '请选择一个 WireGuard 实例')
        try:
            return self.service.lifecycle(instance, 'apply' if action == 'start' else action, {'confirm': True}, 'component')
        except NetError as exc:
            raise ComponentError(exc.code, exc.message, exc.status) from None


def create_adapter(store, manifest):
    del manifest
    return WireGuardAdapter(store.network.wireguard)
