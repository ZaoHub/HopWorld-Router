#!/usr/bin/env bash
# Sync public-admin Let's Encrypt cert into Router's data-dir cache so HTTPS
# subscription can reuse it after package upgrades. Safe no-op when unset/missing.
set -euo pipefail

env_file=${HOPWORLD_ENV_FILE:-/etc/hopworld-router.env}
data=${HOPWORLD_DATA:-/var/lib/hopworld-router}
hook=${HOPWORLD_CERTBOT_HOOK:-/usr/lib/hopworld-router/deploy/hopworld-certbot-renew-hook.sh}
letsencrypt_root=${HOPWORLD_LETSENCRYPT_ROOT:-/etc/letsencrypt}

if [[ -f "$env_file" ]]; then
  # shellcheck disable=SC1090
  set -a
  # Only pull known keys; avoid executing arbitrary shell from env.
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
      HOPWORLD_DATA=*|HOPWORLD_MANAGEMENT_HTTPS_HOST=*)
        key=${line%%=*}
        value=${line#*=}
        printf -v "$key" '%s' "$value"
        ;;
    esac
  done < "$env_file"
  set +a
fi
data=${HOPWORLD_DATA:-$data}
host=${HOPWORLD_MANAGEMENT_HTTPS_HOST:-}
host=$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')
host=${host%.}
if [[ -z "$host" ]]; then
  exit 0
fi

lineage=
for candidate in \
  "$letsencrypt_root/live/hopworld-public-admin-$host" \
  "$letsencrypt_root/live/$host"
do
  if [[ -r "$candidate/fullchain.pem" && -r "$candidate/privkey.pem" ]]; then
    lineage=$candidate
    break
  fi
done
if [[ -z "$lineage" ]]; then
  exit 0
fi
if [[ ! -x "$hook" ]]; then
  echo "缺少证书同步脚本：$hook" >&2
  exit 0
fi
if ! getent passwd hopworld-router >/dev/null; then
  exit 0
fi

RENEWED_LINEAGE=$lineage HOPWORLD_DATA=$data "$hook" || {
  echo "管理后台证书同步失败，公网订阅需稍后手工同步。" >&2
  exit 1
}
echo "已同步公网管理 HTTPS 证书到 Router：$host"
