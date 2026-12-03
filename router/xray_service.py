"""Manage the persistent Xray process used by the local network node."""

import hashlib
import json
import http.client
from contextlib import contextmanager
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import tempfile
import sys
import threading
import time
import uuid
import weakref
from pathlib import Path

from router.local_node import (
    DEFAULT_LOCAL_PORT,
    DEFAULT_NODE_NAME,
    DEFAULT_REALITY_DEST,
    DEFAULT_REALITY_SERVER_NAME,
    LOCAL_EGRESS_SOCKS_PORT,
    build_local_reality_node,
    validate_public_host,
)


class XrayService:
    def __init__(self, data_dir, binary=None):
        self.data_dir = Path(data_dir).resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._legacy = self.data_dir / 'xray-local.json'
        self._front = _IsolatedCore(self.data_dir / 'xray-front.json')
        self._egress = _IsolatedCore(self.data_dir / 'xray-egress.json')
        self._fence = self.data_dir / 'xray-reset.fence'
        self.binary = binary
        self._lock = threading.Lock()
        self._metrics_lock = threading.Lock()
        self._metrics_dir = None
        self._process = None
        if binary is None:
            self.locate()

    @property
    def config_path(self):
        return self._front.path if self._front.path.exists() else self._legacy

    @property
    def pid_path(self):
        return self.config_path.with_suffix('.pid')

    @property
    def log_path(self):
        return self.config_path.with_suffix('.log')

    def _combined(self):
        return any(os.path.lexists(p) for p in (self._legacy, self._legacy.with_suffix('.pid')))

    @contextmanager
    def _transaction(self):
        with self._lock:
            if os.name == 'nt':
                yield
                return
            import fcntl
            with (self.data_dir / 'xray-runtime.lock').open('a+b') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                yield

    def locate(self):
        bundled = self.data_dir / 'bin' / 'xray'
        found = os.environ.get('HOPWORLD_XRAY') or (str(bundled) if os.access(bundled, os.X_OK) else None) or shutil.which('xray')
        if not found and os.access('/usr/local/bin/xray', os.X_OK):
            found = '/usr/local/bin/xray'
        if found:
            self.binary = found
        return self.binary

    def generate_keys(self):
        if not self.binary:
            raise ValueError('未找到 Xray，请安装后设置 HOPWORLD_XRAY')
        try:
            completed = subprocess.run(
                [self.binary, 'x25519'],
                check=True,
                capture_output=True,
                text=True,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError('无法生成 Reality 密钥') from exc
        private_key = public_key = None
        for line in completed.stdout.splitlines():
            lower = line.lower()
            if 'private' in lower:
                private_key = line.split(':', 1)[-1].strip()
            elif 'public' in lower or lower.split(':', 1)[0].strip() == 'password':
                public_key = line.split(':', 1)[-1].strip()
        if not private_key or not public_key:
            raise ValueError('无法解析 Reality 密钥')
        return private_key, public_key

    def default_settings(self, public_host=''):
        host = ''
        if public_host:
            try:
                host = validate_public_host(public_host)
            except ValueError:
                host = ''
        auto_env = os.environ.get('HOPWORLD_PUBLIC_HOST_AUTO', '').strip().lower()
        prefer = os.environ.get('HOPWORLD_PUBLIC_HOST_PREFER', 'ipv4').strip().lower()
        if prefer not in ('ipv4', 'ipv6', 'ipv4_first', 'dual'):
            prefer = 'ipv4'
        return {
            'enabled': False,
            'legacy_singbox_enabled': False,
            'egress_mode': 'fixed',
            'port': DEFAULT_LOCAL_PORT,
            'public_host': host,
            'auto_public_host': auto_env in ('1', 'true', 'yes', 'on'),
            'ddns_enabled': os.environ.get('HOPWORLD_DDNS', '').strip().lower() in ('1', 'true', 'yes', 'on'),
            'ddns_ipv4': '',
            'ddns_ipv6': '',
            'ddns_updated_at': 0,
            'public_host_prefer': prefer,
            'public_host_detected_at': 0,
            'uuid': str(uuid.uuid4()),
            'private_key': '',
            'public_key': '',
            'short_id': secrets.token_hex(4),
            'dest': DEFAULT_REALITY_DEST,
            'server_name': DEFAULT_REALITY_SERVER_NAME,
            'name': DEFAULT_NODE_NAME,
        }

    def ensure_credentials(self, settings):
        if os.name == 'nt':
            raise ValueError('Windows 原生环境暂不支持本地网络节点，请使用 WSL 2 或 Docker')
        updated = dict(settings)
        if not updated.get('uuid'):
            updated['uuid'] = str(uuid.uuid4())
        if not updated.get('short_id') or not re.fullmatch(r'[0-9a-fA-F]{2,16}', str(updated['short_id'])):
            updated['short_id'] = secrets.token_hex(4)
        if not updated.get('private_key') or not updated.get('public_key'):
            private_key, public_key = self.generate_keys()
            updated['private_key'] = private_key
            updated['public_key'] = public_key
        updated.setdefault('dest', DEFAULT_REALITY_DEST)
        updated.setdefault('server_name', DEFAULT_REALITY_SERVER_NAME)
        updated.setdefault('port', DEFAULT_LOCAL_PORT)
        updated.setdefault('name', DEFAULT_NODE_NAME)
        if not isinstance(updated.get('hy2_password'), str) or len(updated['hy2_password']) < 16:
            updated['hy2_password'] = secrets.token_urlsafe(18)
        if not isinstance(updated.get('tuic_password'), str) or len(updated['tuic_password']) < 16:
            updated['tuic_password'] = secrets.token_urlsafe(18)
        return updated

    def _metrics_path(self):
        if os.name == 'nt':
            return None
        with self._metrics_lock:
            if self._metrics_dir is None:
                try:
                    self._metrics_dir = tempfile.mkdtemp(prefix='hwr-metrics-', dir='/tmp')
                    weakref.finalize(self, shutil.rmtree, self._metrics_dir, ignore_errors=True)
                except OSError:
                    return None
            path = os.path.join(self._metrics_dir, 'metrics.sock')
            return path if len(os.fsencode(path)) < 100 else None

    def build(self, settings):
        port = int(settings['port'])
        if port == LOCAL_EGRESS_SOCKS_PORT:
            raise ValueError('TCP 端口与本机 QUIC 出口端口冲突')
        config, link = build_local_reality_node(
            settings['public_host'],
            port,
            settings['uuid'],
            settings['private_key'],
            settings['public_key'],
            settings['short_id'],
            settings.get('dest', DEFAULT_REALITY_DEST),
            settings.get('server_name', DEFAULT_REALITY_SERVER_NAME),
            settings.get('name') or DEFAULT_NODE_NAME,
            (settings.get('proxy_pool') or []) if settings.get('egress_mode') in ('auto', 'local_proxy', 'fixed') else None,
            settings.get('auto_probe_url'),
            settings.get('egress_mode') == 'local_proxy',
            settings.get('auto_interval', 60),
            fixed_upstream=settings.get('egress_mode') == 'fixed',
        )
        if ':' in settings['public_host'] or settings.get('public_host_prefer') in ('ipv6', 'dual', 'ipv4_first'):
            config['inbounds'][0]['listen'] = '::'
        path = self._metrics_path()
        if path:
            _add_metrics(config, path)
        config['inbounds'].append({
            'listen': '127.0.0.1', 'port': LOCAL_EGRESS_SOCKS_PORT, 'protocol': 'socks', 'tag': 'local-socks-in',
            'settings': {'auth': 'noauth', 'udp': True},
        })
        return config, link

    def _split_configs(self, settings):
        egress, link = self.build(settings)
        vless, *metrics, socks = egress['inbounds']
        front = {'log': egress['log'], 'inbounds': [vless], 'outbounds': [
            {'protocol': 'socks', 'settings': {'servers': [{'address': socks['listen'], 'port': socks['port']}]}}]}
        if metrics:
            metrics[0]['listen'] = self._egress_metrics_path()
        egress['inbounds'] = [socks, *metrics]
        return front, egress, link

    def _egress_metrics_path(self):
        # The core outlives the router, and Unix socket names have a short length limit.
        key = hashlib.sha256(os.fsencode(self.data_dir)).hexdigest()[:24]
        directory = Path('/tmp') / f'hwr-egress-{os.getuid()}-{key}'
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('Xray 指标目录权限无效')
        return str(directory / 'metrics.sock')

    def _metrics(self):
        path = self._egress_metrics_path() if self._egress.path.exists() else self._metrics_path()
        return _read_core_counters('/debug/vars', socket_path=path) if path else None

    def auto_observations(self):
        payload = self._metrics()
        observations = payload.get('observatory') if payload else None
        return observations if isinstance(observations, dict) else None

    def node_traffic(self):
        payload = self._metrics()
        split = self._egress.path.exists()
        counted = _inbound_bytes(payload, 'local-socks-in' if split else 'local-node-in')
        if counted is None:
            return None
        up, down = counted
        extra = None if split else _inbound_bytes(payload, 'local-socks-in')
        if extra is not None:
            up += extra[0]
            down += extra[1]
        try:
            stamp = self._egress.ready if split else self.pid_path
            instance = str(stamp.stat().st_mtime_ns)
        except OSError:
            instance = None
        return {'up_bytes': up, 'down_bytes': down, 'total_bytes': up + down, 'instance': instance}

    def public_view(self, settings, running=None):
        is_running = self.running() if running is None else bool(running)
        view = {
            'enabled': bool(settings.get('enabled')),
            'port': int(settings.get('port') or DEFAULT_LOCAL_PORT),
            'public_host': settings.get('public_host') or '',
            'auto_public_host': bool(settings.get('auto_public_host')),
            'ddns_enabled': bool(settings.get('ddns_enabled')),
            'public_host_prefer': settings.get('public_host_prefer') or 'ipv4',
            'public_host_detected_at': int(settings.get('public_host_detected_at') or 0),
            'name': settings.get('name') or DEFAULT_NODE_NAME,
            'dest': settings.get('dest') or DEFAULT_REALITY_DEST,
            'server_name': settings.get('server_name') or DEFAULT_REALITY_SERVER_NAME,
            'running': is_running,
            'egress_protocol_info': self._protocol_info(settings, is_running),
            'egress_mode': settings.get('egress_mode', 'default'),
            'upstream_id': settings.get('upstream_id', ''),
            'upstream_ready': settings.get('egress_mode') == 'fixed' and bool(settings.get('proxy_pool')),
            'local_proxy': settings.get('local_proxy', ''),
            'auto_pool_count': len(settings.get('proxy_pool') or []) if settings.get('egress_mode') == 'auto' else 0,
            'auto_target': settings.get('auto_target', 'google'),
            'auto_interval': settings.get('auto_interval', 60),
            'link': '',
        }
        if any(os.environ.get(key, '').strip() for key in ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy')):
            view['egress_protocol_info']['detail'] += ' Router 服务环境检测到 HTTP_PROXY / HTTPS_PROXY；请确认当前出口配置。'
        if settings.get('enabled') and settings.get('public_host') and settings.get('public_key'):
            try:
                _, link = self.build(settings)
                view['link'] = link
            except ValueError:
                view['link'] = ''
        return view

    def _protocol_info(self, settings, running):
        if not settings.get('enabled') or not running:
            return {'tcp': '未运行', 'udp': '未运行', 'detail': '启用本地网络节点后显示配置状态。'}
        try:
            path = self._egress.path if self._egress.path.exists() else self.config_path
            config = json.loads(path.read_text(encoding='utf-8'))
            outbounds = config['outbounds']
            if not isinstance(outbounds, list) or not outbounds:
                raise ValueError('invalid outbounds')
        except (OSError, ValueError, KeyError, TypeError):
            return {'tcp': '无法确认', 'udp': '无法确认', 'detail': '无法读取运行配置，请检查本地节点状态。'}
        tags = {item.get('tag'): item.get('protocol') for item in outbounds if isinstance(item, dict)}
        if tags.get('egress') == 'http':
            udp, detail = '不支持', '当前使用环境 HTTP 代理出口，公网 UDP 无法通过。请在服务环境中移除 HTTP_PROXY / HTTPS_PROXY 并重启服务，前提是服务器可以直连公网。'
        elif tags.get('local-proxy') == 'http':
            udp, detail = '不支持', '当前使用本机 HTTP 代理出口，UDP 无法通过。'
        elif tags.get('local-proxy') == 'socks':
            udp, detail = '待验证', 'SOCKS 出口是否支持 UDP 需要实际测试；代理扫描只验证 TCP。'
        elif 'fixed-upstream' in tags:
            udp = '已阻断' if tags['fixed-upstream'] == 'http' else '待验证'
            detail = '业务流量只走绑定的上游，上游不可用时会失败。'
            if udp == '已阻断':
                detail += ' 当前 HTTP 上游不支持 UDP。'
        elif any(str(tag).startswith('candidate-') for tag in tags if tag):
            udp, detail = '取决于上游', '自动换线的 UDP 支持取决于所选上游，网页测速不能证明 UDP 可用。'
        elif tags.get('blocked') == 'blackhole':
            detail = '绑定的上游不存在、已停用或配置不受支持。' if settings.get('egress_mode') == 'fixed' else '没有可用的出口配置。'
            return {'tcp': '已阻断', 'udp': '已阻断', 'detail': detail}
        elif tags.get('direct') == 'freedom':
            udp, detail = '已配置', '服务器直连出口已配置 TCP 和 UDP；客户端、服务器网络及防火墙仍需支持，实际可用性尚未测试。'
        else:
            return {'tcp': '无法确认', 'udp': '无法确认', 'detail': '当前出口配置无法识别，请检查本地节点状态。'}
        return {'tcp': '已配置', 'udp': udp, 'detail': detail}

    def _check_layout(self):
        if os.name == 'nt' or self._combined():
            raise ValueError('旧版合并 Xray 或不支持的平台无法隔离重置，请先离线迁移')
        if any(p.is_symlink() for p in (self._front.path, self._front.lease, self._front.ready,
                                         self._front.stop_request, self._fence)):
            raise ValueError('Xray 入口运行文件不能为符号链接')
        if os.path.lexists(self._front.path.with_suffix('.pid')):
            raise ValueError('Xray 入口存在未知 PID 文件，无法确认所有权')
        if self._front.path.exists():
            config = json.loads(self._front.path.read_bytes())
            inbounds = config.get('inbounds') if isinstance(config, dict) else None
            if not (isinstance(inbounds, list) and len(inbounds) == 1 and
                    isinstance(inbounds[0], dict) and inbounds[0].get('protocol') == 'vless'):
                raise ValueError('无法确认 Xray 是独立 VLESS 入口')
        self._front.check_owner()

    @staticmethod
    def _identity(settings):
        return hashlib.sha256(json.dumps([settings.get('uuid'), settings.get('short_id')]).encode()).hexdigest()

    def reset_preflight(self, settings):
        try:
            with self._transaction():
                self._check_layout()
                if settings.get('enabled'):
                    front, egress, _ = self._split_configs(settings)
                    if not self._egress.matches(egress):
                        raise ValueError('共享 SOCKS 出口尚未运行或配置不匹配')
                    self._front.validate(front, self.binary)
        except (OSError, TypeError, KeyError, subprocess.SubprocessError) as exc:
            raise ValueError('无法确认 Xray 入口可独立重置') from exc

    def reset_stop(self):
        with self._transaction():
            self._check_layout()
            _atomic_write(self._fence, b'pending')
            self._front.stop()
            self._front.path.unlink(missing_ok=True)

    def reset_apply(self, settings):
        with self._transaction():
            self._check_layout()
            _atomic_write(self._fence, b'pending')
            if settings.get('enabled'):
                front, egress, link = self._split_configs(settings)
                if not self._egress.matches(egress):
                    raise ValueError('共享 SOCKS 出口尚未运行或配置不匹配')
                self._front.apply(front, self.binary, rollback=False)
                if not self._front.matches(front):
                    raise ValueError('无法验证新的 Xray 入口配置')
            else:
                self._front.stop()
                self._front.path.unlink(missing_ok=True)
                link = ''
            _atomic_write(self._fence, self._identity(settings).encode())
            return link

    def running(self):
        if os.name == 'nt':
            return False
        with self._lock:
            if not self._combined():
                return self._front.running()
            if self._process is not None and self._process.poll() is None:
                return True
            pid = self._read_pid()
            if pid is None:
                return False
            try:
                os.kill(pid, 0)
            except OSError:
                self._clear_pid()
                return False
            return True

    def apply(self, settings, *, rollback=True):
        with self._transaction():
            if os.name == 'nt':
                if settings.get('enabled'):
                    raise ValueError('Windows 原生环境暂不支持本地网络节点，请使用 WSL 2 或 Docker')
                return ''
            if self._fence.exists() and self._fence.read_text() != self._identity(settings):
                raise ValueError('重置期间或凭据过期，拒绝应用 Xray 配置')
            if not self._combined():
                if not settings.get('enabled'):
                    for core in (self._front, self._egress):
                        core.stop()
                        core.path.unlink(missing_ok=True)
                    return ''
                front, egress, link = self._split_configs(settings)
                changed = not self._egress.matches(egress)
                previous = self._egress.path.read_bytes() if changed and rollback and self._egress.running() else None
                if changed:
                    self._egress.apply(egress, self.binary, rollback)
                try:
                    self._front.apply(front, self.binary, rollback)
                except (ValueError, OSError):
                    if changed and rollback:
                        if previous is None:
                            self._egress.stop()
                            self._egress.path.unlink(missing_ok=True)
                        else:
                            self._egress.apply(json.loads(previous), self.binary, rollback=False)
                    raise
                return link
            if self._front.path.exists() or self._egress.path.exists():
                raise ValueError('Xray 新旧配置并存，请先离线迁移')
            if settings.get('enabled'):
                config, link = self.build(settings)
                payload = json.dumps(config, ensure_ascii=False, indent=2).encode('utf-8')
                if self._config_matches(payload) and self._alive_locked():
                    return link
                try:
                    self._activate_locked(config, rollback)
                except OSError:
                    raise ValueError('无法保存或应用 Xray 配置，请检查数据目录权限') from None
                return link
            self._stop_locked()
            if self.config_path.exists():
                self.config_path.unlink()
            return ''

    def _activate_locked(self, config, rollback):
        if not self.binary:
            raise ValueError('未找到 Xray，请安装后设置 HOPWORLD_XRAY')
        with tempfile.TemporaryDirectory(dir=self.data_dir, prefix='.xray-') as directory:
            candidate = Path(directory) / 'candidate.json'
            previous = Path(directory) / 'previous.json'
            self._write_config(config, candidate)
            try:
                subprocess.run(
                    [self.binary, 'run', '-test', '-c', str(candidate)], check=True, timeout=5,
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
            except (OSError, subprocess.SubprocessError):
                raise ValueError('Xray 配置校验失败，请检查内核版本和节点参数') from None
            if self._alive_locked() and (self._process is None or self._process.poll() is not None):
                raise ValueError('无法确认旧版 Xray 进程所有权，请先离线停止')
            if rollback and self._alive_locked() and self.config_path.is_file():
                shutil.copy2(self.config_path, previous)
            os.replace(candidate, self.config_path)
            try:
                self._restart_locked()
            except (OSError, ValueError) as exc:
                if previous.exists():
                    try:
                        os.replace(previous, self.config_path)
                        self._restart_locked()
                    except (OSError, ValueError):
                        self._stop_locked()
                        raise ValueError('Xray 新配置启动失败，旧配置已恢复，需重新启动服务') from exc
                    raise ValueError(f'{exc}。已恢复原有 Xray 服务') from exc
                self._stop_locked()
                self.config_path.unlink(missing_ok=True)
                raise

    def stop(self):
        if os.name == 'nt':
            return
        with self._transaction():
            if not self._combined():
                self._front.stop()
                self._egress.stop()
            else:
                self._stop_locked()

    def restart(self):
        with self._transaction():
            if self._fence.exists() and self._fence.read_text() == 'pending':
                raise ValueError('重置期间拒绝重启 Xray')
            if not self._combined():
                if not self._front.running() or not self._egress.running():
                    raise ValueError('这个内核没有在运行，请先启动')
                for core in (self._egress, self._front):
                    core.stop()
                    core.start(self.binary)
                return
            if not self._alive_locked():
                raise ValueError('这个内核没有在运行，请先启动')
            self._restart_locked()

    def log_text(self):
        return _read_log(self.log_path)

    def _config_matches(self, payload):
        try:
            return self.config_path.read_bytes() == payload
        except OSError:
            return False

    def _alive_locked(self):
        if self._process is not None and self._process.poll() is None:
            return True
        pid = self._read_pid()
        if pid is None:
            return False
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        return True

    def _write_config(self, config, path=None):
        payload = json.dumps(config, ensure_ascii=False, indent=2)
        fd = os.open(path or self.config_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write(payload)

    def _restart_locked(self):
        if not self.binary:
            raise ValueError('未找到 Xray，请安装后设置 HOPWORLD_XRAY')
        self._stop_locked()
        try:
            log = _capture_log(self.log_path)
        except OSError as exc:
            raise ValueError('无法写入 Xray 日志') from exc
        try:
            process = subprocess.Popen(
                [self.binary, 'run', '-c', str(self.config_path)],
                stdout=log,
                stderr=log,
                start_new_session=True,
            )
        except OSError as exc:
            raise ValueError('无法启动 Xray，请检查安装和执行权限') from exc
        finally:
            log.close()
        try:
            process.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            pass
        else:
            raise ValueError('Xray 启动后立即退出，请检查配置和端口占用')
        self._process = process
        self.pid_path.write_text(str(process.pid), encoding='utf-8')
        os.chmod(self.pid_path, 0o600)

    def _stop_locked(self):
        if self._process is not None and self._process.poll() is None:
            self._process.terminate()
            try:
                self._process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait(timeout=5)
        elif self._alive_locked():
            raise ValueError('无法确认旧版 Xray 进程所有权，请先离线停止')
        self._process = None
        self._clear_pid()
        if self._metrics_dir is not None:
            path = Path(self._metrics_dir) / 'metrics.sock'
            try:
                if stat.S_ISSOCK(path.lstat().st_mode):
                    path.unlink()
            except FileNotFoundError:
                pass

    def _read_pid(self):
        try:
            return int(self.pid_path.read_text(encoding='utf-8').strip())
        except (OSError, ValueError):
            return None

    def _clear_pid(self):
        try:
            self.pid_path.unlink()
        except OSError:
            pass


def _atomic_write(path, payload):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        candidate = Path(handle.name)
        try:
            handle.write(payload)
            handle.flush()
            os.replace(candidate, path)
        finally:
            candidate.unlink(missing_ok=True)


class _IsolatedCore:
    """An inherited flock covers fork/exec, even if the router dies before recording a PID."""

    def __init__(self, path):
        self.path = path
        self.lease = path.with_suffix('.lease')
        self.ready = path.with_suffix('.ready')
        self.stop_request = path.with_suffix('.stop')
        self.guard = None

    def occupied(self):
        import fcntl
        try:
            handle = self.lease.open('rb')
        except FileNotFoundError:
            if any(os.path.lexists(p) for p in (self.path, self.ready, self.path.with_suffix('.pid'))):
                raise ValueError('Xray 缺少运行锁，无法确认进程已停止')
            return False
        with handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
        return False

    def running(self):
        import fcntl
        if not self.occupied() or self.stop_request.exists():
            return False
        try:
            with self.ready.open('rb') as handle:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except FileNotFoundError:
            pass
        except BlockingIOError:
            return True
        return False

    def check_owner(self):
        if self.occupied() and self.lease.read_bytes() != hashlib.sha256(self.path.read_bytes()).digest():
            raise ValueError('无法验证独立 Xray 进程的启动配置')

    def matches_bytes(self, payload):
        try:
            return (self.running() and self.ready.read_bytes() == hashlib.sha256(payload).digest()
                    and self.path.read_bytes() == payload)
        except FileNotFoundError:
            return False

    @staticmethod
    def payload(config):
        return json.dumps(config, ensure_ascii=False, indent=2).encode()

    def matches(self, config):
        return self.matches_bytes(self.payload(config))

    def validate(self, config, binary):
        if not binary:
            raise ValueError('未找到 Xray，请安装后设置 HOPWORLD_XRAY')
        with tempfile.NamedTemporaryFile(dir=self.path.parent, suffix='.json') as candidate:
            candidate.write(self.payload(config))
            candidate.flush()
            try:
                subprocess.run([binary, 'run', '-test', '-c', candidate.name], check=True, timeout=5,
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except (OSError, subprocess.SubprocessError) as exc:
                raise ValueError('Xray 配置校验失败，请检查内核版本和节点参数') from exc

    def apply(self, config, binary, rollback):
        payload = self.payload(config)
        if self.matches_bytes(payload):
            return
        self.validate(config, binary)
        previous = self.path.read_bytes() if rollback and self.running() else None
        self.stop()
        self.lease.touch(mode=0o600, exist_ok=True)
        _atomic_write(self.path, payload)
        try:
            self.start(binary)
        except (OSError, ValueError) as exc:
            self.stop()
            if previous is not None:
                _atomic_write(self.path, previous)
                self.start(binary)
                raise ValueError('Xray 启动失败。已恢复原有 Xray 服务') from exc
            self.path.unlink(missing_ok=True)
            raise

    def start(self, binary):
        import fcntl
        self.ready.unlink(missing_ok=True)
        self.stop_request.unlink(missing_ok=True)
        with self.lease.open('r+b') as lease, _capture_log(self.path.with_suffix('.log')) as log:
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
            lease.write(hashlib.sha256(self.path.read_bytes()).digest())
            lease.truncate()
            lease.flush()
            # The supervisor stays the direct parent. Reconnecting routers never signal a recorded PID.
            entry = ('import sys; sys.path.insert(0, sys.argv.pop(1)); '
                     'from router.xray_service import _supervise; _supervise(*sys.argv[1:])')
            self.guard = subprocess.Popen(
                [sys.executable, '-IB', '-c', entry, str(Path(__file__).resolve().parents[1]),
                 str(self.path), str(binary), str(lease.fileno())], pass_fds=(lease.fileno(),),
                stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
        deadline = time.monotonic() + 7
        while time.monotonic() < deadline:
            if self.guard.poll() is not None:
                break
            if self.matches_bytes(self.path.read_bytes()):
                return
            time.sleep(.05)
        raise ValueError('Xray 启动后未就绪，请检查配置和端口占用')

    def stop(self):
        if self.occupied():
            self.stop_request.touch(mode=0o600)
            deadline = time.monotonic() + 8
            while self.occupied():
                if time.monotonic() >= deadline:
                    raise ValueError('无法证明 Xray 进程已停止')
                time.sleep(.05)
        if self.guard is not None:
            self.guard.wait(timeout=2)
            self.guard = None
        self.ready.unlink(missing_ok=True)
        self.stop_request.unlink(missing_ok=True)


def _supervise(config, binary, lease_fd):
    core = _IsolatedCore(Path(config))
    digest = hashlib.sha256(core.path.read_bytes()).digest()
    # Both processes retain the lease. A dead supervisor with a live orphan fails closed.
    with subprocess.Popen([binary, 'run', '-c', config], pass_fds=(int(lease_fd),)) as child:
        try:
            child.wait(timeout=.5)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            import fcntl
            with core.ready.open('xb') as ready:
                ready.write(digest)
                ready.flush()
                fcntl.flock(ready, fcntl.LOCK_EX)
                while child.poll() is None and not core.stop_request.exists():
                    time.sleep(.1)
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            core.ready.unlink(missing_ok=True)


def _capture_log(path):
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError('日志文件无效')
        if info.st_size > 200_000:
            os.ftruncate(fd, 0)
        return os.fdopen(fd, 'ab', closefd=True)
    except OSError:
        os.close(fd)
        raise


def _read_log(path):
    try:
        if path.is_symlink() or not path.is_file():
            return ''
        with path.open('rb') as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(0, handle.tell() - 8000))
            return handle.read().decode('utf-8', 'replace')
    except OSError:
        return ''


def _add_metrics(config, path):
    config['inbounds'][0]['tag'] = 'local-node-in'
    config['stats'] = {}
    config['policy'] = {'system': {'statsInboundUplink': True, 'statsInboundDownlink': True}}
    config['metrics'] = {'tag': 'internal-metrics'}
    config['inbounds'].append({'tag': 'internal-metrics-in', 'listen': path, 'protocol': 'dokodemo-door',
                               'settings': {'address': '127.0.0.1', 'port': 80, 'network': 'tcp'}})
    routing = config.setdefault('routing', {'domainStrategy': 'AsIs', 'rules': []})
    routing['rules'].insert(0, {'type': 'field', 'inboundTag': ['internal-metrics-in'], 'outboundTag': 'internal-metrics'})


def _read_core_counters(path, *, socket_path=None, port=None, secret=None):
    conn = http.client.HTTPConnection('127.0.0.1', port=port, timeout=0.5)
    try:
        if socket_path:
            conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.sock.settimeout(0.5)
            conn.sock.connect(socket_path)
        headers = {'Connection': 'close'}
        if secret:
            headers['Authorization'] = secret
        conn.request('GET', path, headers=headers)
        response = conn.getresponse()
        if response.status != 200:
            return None
        raw = response.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            return None
        payload = json.loads(raw)
        return payload if isinstance(payload, dict) else None
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def _inbound_bytes(payload, tag):
    try:
        traffic = payload['stats']['inbound'][tag]
        up, down = traffic['uplink'], traffic['downlink']
    except (TypeError, KeyError):
        return None
    if any(type(value) is not int or value < 0 for value in (up, down)):
        return None
    return up, down
