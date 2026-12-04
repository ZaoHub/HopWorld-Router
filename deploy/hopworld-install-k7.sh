#!/usr/bin/env bash
# Provision the isolated K7 worker for an existing systemd Router installation.
set -euo pipefail

if [[ $(id -u) != 0 ]]; then
  echo '请以 root 启用 K7' >&2
  exit 1
fi
anchor=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
router_root=$(systemctl show hopworld-router.service -p WorkingDirectory --value)
router_user=$(systemctl show hopworld-router.service -p User --value)
router_group=$(systemctl show hopworld-router.service -p Group --value)
if [[ "$anchor" != "$(realpath "$router_root")" || ! -f "$anchor/router/network/wireguard/worker.py" ||
      ! "$router_root" =~ ^/[a-zA-Z0-9_/-]+$ || ! "$router_group" =~ ^[a-zA-Z0-9_-]+$ ||
      ! "$router_user" =~ ^[a-zA-Z0-9_-]+$ || "$router_user" == root ]]; then
  echo '请使用当前已安装的 HopWorld-Router 运行目录中的 K7 安装脚本' >&2
  exit 1
fi

exec 9>/run/lock/hopworld-router-k7.lock
flock -n 9
if [[ ! -f /etc/systemd/system/hopworld-k7-net.service ]] &&
   { [[ -e /run/netns/hwr-wireguard ]] || [[ -n "$(ss -H -lun 'sport = :51820')" ]]; }; then
  echo 'hwr-wireguard 命名空间或 UDP 51820 已被占用' >&2
  exit 1
fi

apt-get install -y --no-install-recommends age iproute2 nftables slirp4netns wireguard-tools
if ! command -v wireguard-go >/dev/null; then
  if ! apt-cache show wireguard-go >/dev/null 2>&1 ||
     ! apt-get install -y --no-install-recommends wireguard-go; then
    echo '当前 APT 软件源未能安装 wireguard-go，K7 仍可使用 Linux 内核后端。' >&2
  fi
fi
if [[ ! -c /dev/net/tun ]] && command -v modprobe >/dev/null; then
  modprobe tun || true
fi
if [[ ! -c /dev/net/tun ]]; then
  echo '主机缺少 /dev/net/tun；请检查宿主机的 TUN 模块或容器设备权限。' >&2
fi
getent passwd hopworld-k7 >/dev/null || useradd --system --user-group --no-create-home hopworld-k7
install -d -m 0700 -o hopworld-k7 -g hopworld-k7 /var/lib/hopworld-k7
if [[ ! -f /var/lib/hopworld-k7/age.identity ]]; then
  runuser -u hopworld-k7 -- age-keygen -o /var/lib/hopworld-k7/age.identity >/dev/null 2>&1
fi
recipient=$(age-keygen -y /var/lib/hopworld-k7/age.identity)
echo_ip=$(getent ahostsv4 api.country.is | awk 'NR==1 {ip=$1} END {print ip}')
[[ "$echo_ip" =~ ^[0-9.]+$ ]]

dropin=/etc/systemd/system/hopworld-router.service.d/k7.conf
first_install=0
if [[ ! -e "$dropin" ]]; then first_install=1; fi
rollback() {
  if (( first_install )); then
    rm -f "$dropin"
    systemctl disable --now hopworld-k7.service 2>/dev/null || true
    systemctl stop hopworld-k7-net.service 2>/dev/null || true
    systemctl daemon-reload
    systemctl restart hopworld-router.service
  fi
}
trap rollback ERR

cat >/etc/systemd/system/hopworld-k7-net.service <<EOF
[Unit]
Description=HopWorld K7 isolated network
Wants=network-online.target
After=network-online.target
Before=hopworld-k7.service

[Service]
Type=simple
RuntimeDirectory=hopworld-k7-net
RuntimeDirectoryMode=0711
ExecStartPre=/bin/sh -c 'stat -Lc %%i /proc/1/ns/net > /run/hopworld-k7-net/host-netns-inode'
ExecStartPre=/usr/sbin/ip netns add hwr-wireguard
ExecStartPre=/usr/sbin/ip -n hwr-wireguard link set lo up
ExecStartPre=/usr/sbin/ip netns exec hwr-wireguard /usr/sbin/sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.default.rp_filter=2
ExecStart=/usr/bin/slirp4netns --configure --disable-host-loopback --netns-type=path --api-socket=/run/hopworld-k7-net/slirp.sock /run/netns/hwr-wireguard tap0
ExecStartPost=/usr/bin/python3 -m router.network.wireguard.underlay
ExecStopPost=-/usr/sbin/ip netns delete hwr-wireguard
WorkingDirectory=$router_root
Environment=PYTHONDONTWRITEBYTECODE=1
EOF

cat >/etc/systemd/system/hopworld-k7.service <<EOF
[Unit]
Description=HopWorld K7 WireGuard worker
Requires=hopworld-k7-net.service
After=hopworld-k7-net.service
PartOf=hopworld-k7-net.service hopworld-router.service

[Service]
Type=notify
User=hopworld-k7
Group=$router_group
RuntimeDirectory=hopworld-k7
RuntimeDirectoryMode=0750
NetworkNamespacePath=/run/netns/hwr-wireguard
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/run/hopworld-k7
# The kernel backend configures reverse-path filtering in the isolated namespace.
WorkingDirectory=$router_root
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=HOPWORLD_WG_RUNTIME=isolated
Environment=HOPWORLD_WG_L3=1
Environment=HOPWORLD_WG_AGE_IDENTITY=/var/lib/hopworld-k7/age.identity
Environment=HOPWORLD_WG_AGE_RECIPIENT=$recipient
Environment=HOPWORLD_WG_WORKER_SOCKET=/run/hopworld-k7/control.sock
ExecStart=/usr/bin/python3 -c 'from router.network.wireguard.worker import main; main()'
Restart=on-failure
RestartSec=2s

[Install]
WantedBy=multi-user.target
EOF

install -d "$(dirname "$dropin")"
cat >"$dropin" <<EOF
[Unit]
Wants=hopworld-k7.service
After=hopworld-k7.service

[Service]
Environment=HOPWORLD_WG_WORKER_SOCKET=/run/hopworld-k7/control.sock
Environment=HOPWORLD_QUALITY_HTTPS_URL=https://api.country.is/
Environment=HOPWORLD_QUALITY_HTTPS_IP=$echo_ip
EOF

cat >/etc/systemd/system/hopworld-k7-userspace-install.service <<'EOF'
[Unit]
Description=Install the HopWorld K7 WireGuard userspace backend

[Service]
Type=oneshot
Environment=DEBIAN_FRONTEND=noninteractive
ExecStartPre=-/usr/sbin/modprobe tun
ExecStart=/usr/bin/apt-get -o DPkg::Lock::Timeout=30 install -y --no-install-recommends wireguard-go
TimeoutStartSec=180
EOF
sudo_rule=$(mktemp)
printf '%s ALL=(root) NOPASSWD: /usr/bin/systemctl start --no-block hopworld-k7-userspace-install.service\n' "$router_user" > "$sudo_rule"
/usr/sbin/visudo -cf "$sudo_rule"
install -m 0440 "$sudo_rule" /etc/sudoers.d/hopworld-k7-userspace-install
rm -f "$sudo_rule"

systemctl daemon-reload
systemctl enable --now hopworld-k7.service
systemctl restart hopworld-router.service
(cd "$anchor" && PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -c 'from router.system_update import require_service_ready; require_service_ready()')
trap - ERR
echo 'K7 已启用，请在原管理面板打开 WireGuard。接入端口为 UDP 51820。'
