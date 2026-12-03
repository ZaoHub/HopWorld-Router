#!/usr/bin/env bash
set -euo pipefail

confirm_firewall_change() {
    local reply
    while true; do
        printf '%s [y/N] ' "$1" >&3
        read -r -u 3 reply || return 1
        case "$reply" in
            [Yy]) return 0 ;;
            [Nn]|'') return 1 ;;
            *) printf '请输入 Y 或 N。\n' >&3 ;;
        esac
    done
}

open_public_admin_ports() (
    local status='' ssh_peer ssh_port zone active_zones port failed=0
    local -a ports=()
    if ! { exec 3<>/dev/tty; } 2>/dev/null; then
        echo '未检测到交互终端，已跳过防火墙修改。' >&2
        return 1
    fi

    if command -v ufw >/dev/null; then
        status=$(LC_ALL=C ufw status) || return 1
        printf '%s\n' "$status"
    fi
    if confirm_firewall_change '是否放行 TCP 80（HTTP 证书验证和续期）？'; then
        ports+=(80/tcp)
    fi
    if confirm_firewall_change '是否放行 TCP 443（公网 HTTPS 后台）？'; then
        ports+=(443/tcp)
    fi
    if (( ${#ports[@]} == 0 )); then
        echo '已跳过防火墙修改。'
        return 0
    fi

    if [[ "$status" == 'Status: active'* ]]; then
        for port in "${ports[@]}"; do
            ufw allow "$port" || failed=1
        done
    elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
        active_zones=$(firewall-cmd --get-active-zones) || return 1
        zone=$(awk '/^[^[:space:]]/{print $1}' <<< "$active_zones")
        if [[ -z "$zone" ]]; then
            zone=$(firewall-cmd --get-default-zone) || return 1
        fi
        if [[ ! "$zone" =~ ^[[:alnum:]_-]+$ ]]; then
            echo 'firewalld 有多个活动区域或无法识别区域，请在公网入口所属区域放行端口。' >&2
            return 1
        fi
        for port in "${ports[@]}"; do
            firewall-cmd --zone="$zone" --permanent --add-port="$port" &&
                firewall-cmd --zone="$zone" --add-port="$port" || failed=1
        done
    elif [[ "$status" == 'Status: inactive' ]]; then
        read -r ssh_peer _ _ ssh_port <<< "${SSH_CONNECTION:-}"
        if [[ ! "$ssh_peer" =~ ^[[:xdigit:].:]+$ ||
              ! "$ssh_port" =~ ^[1-9][0-9]{0,4}$ ]] || (( ssh_port > 65535 )); then
            echo 'UFW 未启用，且无法识别当前 SSH 连接。请先确认 SSH 放行规则，再启用 UFW。' >&2
            return 1
        fi
        if ! confirm_firewall_change "UFW 未启用。是否放行来自 $ssh_peer 的 SSH TCP $ssh_port 并启用 UFW？"; then
            echo '已跳过启用 UFW 和修改防火墙规则。'
            return 0
        fi
        # Put the active SSH peer ahead of any existing user deny rules before enabling UFW.
        ufw prepend allow from "$ssh_peer" to any port "$ssh_port" proto tcp || return 1
        for port in "${ports[@]}"; do
            ufw allow "$port" || return 1
        done
        ufw --force enable || return 1
    else
        return 1
    fi
    return "$failed"
)

if [[ ${EUID} != 0 || $# < 1 || $# > 2 ]] || ! command -v apt-get >/dev/null; then
    echo '用法：在 Ubuntu 或 Debian 上以 root 执行 bash hopworld-enable-public-admin.sh 域名 [公网IP] / 公网IP / --firewall-only' >&2
    exit 2
fi

if [[ "$1" == --firewall-only ]]; then
    echo '检测到已配置的公网 HTTPS 后台，等待确认是否放行 TCP 80、443…'
    if ! open_public_admin_ports; then
        echo '防火墙配置未完成，请检查主机防火墙和云安全组的 TCP 80、443 入站规则。' >&2
    fi
    echo 'HopWorld Router 管理服务已就绪。'
    hopworld-router-check --instructions
    exit
fi

host=$(python3 - "$1" <<'PYTHON'
import ipaddress
import re
import sys

host = sys.argv[1].lower().rstrip(".")
try:
    address = ipaddress.ip_address(host)
except ValueError:
    address = None
if address and address.is_global and not address.is_multicast and not address.is_reserved and "%" not in host:
    print(address)
    sys.exit(0)
elif re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", host):
    print(host)
    sys.exit(0)
sys.exit("请填写一条有效的公网 IP 或域名。")
PYTHON
)
extra_ip=
if [[ $# == 2 ]]; then
    extra_ip=$(python3 - "$host" "$2" <<'PYTHON'
import ipaddress
import sys

host, raw = sys.argv[1:]
if ":" in host or host.replace(".", "").isdigit():
    sys.exit("双证书配置应先填写域名，再填写公网 IP。")
try:
    address = ipaddress.ip_address(raw)
except ValueError:
    sys.exit("第二个参数须为公网 IP。")
if not address.is_global or address.is_multicast or address.is_reserved or "%" in raw:
    sys.exit("第二个参数须为公网 IP。")
print(address)
PYTHON
    )
fi
web_host=$host
if [[ "$host" == *:* ]]; then web_host="[$host]"; fi

local_url=http://127.0.0.1:8080
curl --noproxy '*' -fsS --max-time 5 "$local_url/health/ready" >/dev/null
site=/etc/nginx/conf.d/hopworld-public-admin.conf
settings=/etc/hopworld-router.env
marker='# Managed by HopWorld Router public admin setup'
if [[ -e "$site" ]] && ! grep -Fxq "$marker" "$site"; then
    echo "已有 $site，请先检查现有的 Nginx 配置。" >&2
    exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get install -y nginx
if [[ ! -x /snap/bin/certbot ]]; then
    apt-get install -y snapd
    snap install --classic certbot
fi

webroot=/var/www/hopworld-public-admin
cert_name=hopworld-public-admin-$host
cert_dir=/etc/letsencrypt/live/$cert_name
backup=$(mktemp -d)
if [[ -e "$settings" ]]; then cp -p "$settings" "$backup/router.env"; fi
if [[ -e "$site" ]]; then cp -p "$site" "$backup/nginx.conf"; fi

changed_settings=0
finished=0
cleanup() {
    if (( !finished )); then
        if [[ -f "$backup/nginx.conf" ]]; then
            cp -p "$backup/nginx.conf" "$site"
        else
            unlink "$site" 2>/dev/null || true
        fi
        nginx -t && systemctl reload nginx || true
        if (( changed_settings )); then
            if [[ -f "$backup/router.env" ]]; then
                cp -p "$backup/router.env" "$settings"
            else
                unlink "$settings" 2>/dev/null || true
            fi
            systemctl restart hopworld-router || true
        fi
    fi
    if [[ -f "$backup/router.env" ]]; then unlink "$backup/router.env"; fi
    if [[ -f "$backup/nginx.conf" ]]; then unlink "$backup/nginx.conf"; fi
    rmdir "$backup"
}
trap cleanup EXIT

install -d -m 0755 "$webroot/.well-known/acme-challenge"
write_http() {
    local name=$1 action=$2
    cat <<NGINX
server {
    listen 80;
    listen [::]:80;
    server_name $name;
    location ^~ /.well-known/acme-challenge/ {
        root $webroot;
        try_files \$uri =404;
    }
    location / { $action }
}
NGINX
}
write_http_site() {
    printf '%s\n' "$marker"
    local action='return 404;'
    if [[ "$1" == redirect ]]; then action="return 308 https://$web_host\$request_uri;"; fi
    write_http "$web_host" "$action"
    if [[ -n "$extra_name" ]]; then
        if [[ "$1" == redirect ]]; then action="return 308 https://$extra_name\$request_uri;"; fi
        write_http "$extra_name" "$action"
    fi
}

extra_name=$extra_ip
if [[ "$extra_ip" == *:* ]]; then extra_name="[$extra_ip]"; fi
if [[ ! -r "$cert_dir/fullchain.pem" || ( -n "$extra_ip" && ! -r "/etc/letsencrypt/live/hopworld-public-admin-$extra_ip/fullchain.pem" ) ]]; then
    write_http_site challenge > "$site"
    nginx -t
    systemctl enable --now nginx
    systemctl reload nginx
fi

echo '正在检查主机防火墙，等待确认是否放行 TCP 80、443…'
if ! open_public_admin_ports; then
    echo '防火墙配置未完成，将继续申请证书。请检查主机防火墙的 TCP 80、443 入站规则。' >&2
fi
echo '如果通过云安全组或 NAT 接入，请确认公网 TCP 80、443 可以到达本机。'

here=$(cd "$(dirname "$0")" && pwd)
data_dir=/var/lib/hopworld-router
if [[ -f "$settings" ]]; then
    data_dir=$(awk -F= '/^[[:space:]]*HOPWORLD_DATA=/{value=$2} END{print value}' "$settings")
    data_dir=${data_dir:-/var/lib/hopworld-router}
fi
issue_and_deploy() {
    local target=$1 name="hopworld-public-admin-$1"
    local -a args=(-d "$target")
    if [[ "$target" =~ ^[0-9.]+$ || "$target" == *:* ]]; then
        args=(--preferred-profile shortlived --ip-address "$target")
    fi
    /snap/bin/certbot certonly --non-interactive --agree-tos --register-unsafely-without-email \
        --keep-until-expiring --webroot --webroot-path "$webroot" --cert-name "$name" "${args[@]}"
    RENEWED_LINEAGE="/etc/letsencrypt/live/$name" HOPWORLD_DATA="$data_dir" \
        bash "$here/hopworld-certbot-renew-hook.sh"
}
issue_and_deploy "$host"
if [[ -n "$extra_ip" ]]; then issue_and_deploy "$extra_ip"; fi
bash "$here/hopworld-install-certbot-renew-hook.sh"

write_http_site redirect > "$site"
write_https() {
    local target=$1 name=$2 v4=$3 v6=$4
    local cache=${HOPWORLD_NGINX_CERT_CACHE:-/etc/nginx/hopworld-certs}
    printf 'server {\n    listen 443 ssl%s;\n    listen [::]:443 ssl%s;\n' "$v4" "$v6"
    cat <<NGINX
    server_name $name;
    ssl_certificate "$cache/$target/fullchain.pem";
    ssl_certificate_key "$cache/$target/privkey.pem";
    ssl_protocols TLSv1.2 TLSv1.3;
    location / {
        proxy_pass $local_url;
        proxy_set_header Host $name;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For \$remote_addr;
    }
}
NGINX
}
if [[ -n "$extra_ip" ]]; then
    write_https "$extra_ip" "$extra_name" ' default_server' ' default_server' >> "$site"
fi
write_https "$host" "$web_host" '' '' >> "$site"
nginx -t

changed_settings=1
if [[ ! -e "$settings" ]]; then install -m 0600 /dev/null "$settings"; fi
sed -i -E '/^[[:space:]]*HOPWORLD_MANAGEMENT_(HTTPS_HOST|LOCAL_ONLY)=/d' "$settings"
printf '\nHOPWORLD_MANAGEMENT_HTTPS_HOST=%s\nHOPWORLD_MANAGEMENT_LOCAL_ONLY=1\n' "$host" >> "$settings"
systemctl restart hopworld-router
curl --noproxy '*' --retry 5 --retry-connrefused -fsS --max-time 5 "$local_url/health/ready" >/dev/null
systemctl enable --now nginx
systemctl reload nginx
curl --noproxy '*' --connect-to "$web_host:443:127.0.0.1:443" --retry 5 --retry-connrefused -fsS --max-time 5 \
    "https://$web_host/health/ready" >/dev/null
if [[ -n "$extra_ip" ]]; then
    curl --noproxy '*' --connect-to "$extra_name:443:127.0.0.1:443" --retry 5 --retry-connrefused -fsS --max-time 5 \
        "https://$extra_name/health/ready" >/dev/null
fi
finished=1

printf '\n%s\n' '公网 HTTPS 后台配置完成。'
if ! command -v hopworld-router-check >/dev/null || ! hopworld-router-check --instructions; then
    printf '本地管理地址：%s/\n外网管理地址：https://%s/\n' "$local_url" "$host"
    echo '新装用户请先通过本地地址完成首次管理员改密，再用新密码登录外网管理地址。'
fi
