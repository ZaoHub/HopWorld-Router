#!/usr/bin/env bash
# certbot renew deploy-hook: copy certs for HopWorld Router and reload nginx.
# Installed to: /etc/letsencrypt/renewal-hooks/deploy/hopworld-router.sh
set -euo pipefail

DATA="${HOPWORLD_DATA:-/var/lib/hopworld-router}"
LINEAGE="${RENEWED_LINEAGE:-}"

if [[ -z "$LINEAGE" || ! -d "$LINEAGE" ]]; then
  exit 0
fi

domain="$(basename "$LINEAGE")"
public_admin=0
web_cache=${HOPWORLD_NGINX_CERT_CACHE:-/etc/nginx/hopworld-certs}
# Public-admin install uses lineage hopworld-public-admin-<host>; cache under <host>
# so Router public subscription can reuse the same certificate.
if [[ "$domain" == hopworld-public-admin-* ]]; then
  domain="${domain#hopworld-public-admin-}"
  public_admin=1
fi
if [[ ! "$domain" =~ ^[a-zA-Z0-9.:_-]+$ || "$domain" == . || "$domain" == .. ]]; then
  echo "证书名称无效" >&2
  exit 1
fi
dest="$DATA/certs/$domain"
if [[ -L "$DATA/certs" || -L "$dest" || -L "$dest/fullchain.pem" || -L "$dest/privkey.pem" ]]; then
  echo "证书目标位置不能是符号链接" >&2
  exit 1
fi
install -d -m 700 -o hopworld-router -g hopworld-router "$dest"
stage="$(mktemp -d "$dest/.certbot.XXXXXX")"
web_stage=
web_dest="$web_cache/$domain"
cleanup() {
  rm -rf -- "$stage"
  if [[ -n "$web_stage" ]]; then rm -rf -- "$web_stage"; fi
}
trap cleanup EXIT
install -m 600 -o hopworld-router -g hopworld-router \
  "$LINEAGE/fullchain.pem" "$stage/fullchain.pem"
install -m 600 -o hopworld-router -g hopworld-router \
  "$LINEAGE/privkey.pem" "$stage/privkey.pem"
cert_pub="$(openssl x509 -in "$stage/fullchain.pem" -noout -pubkey)"
key_pub="$(openssl pkey -in "$stage/privkey.pem" -passin pass: -pubout)"
if [[ -z "$cert_pub" || "$cert_pub" != "$key_pub" ]]; then
  echo "证书与私钥不匹配" >&2
  exit 1
fi
backup_pair() {
  local part
  for part in fullchain.pem privkey.pem; do
    if [[ -f "$1/$part" ]]; then cp -p "$1/$part" "$2/previous-$part"; fi
  done
}
restore_pair() {
  local part
  for part in fullchain.pem privkey.pem; do
    if [[ -f "$2/previous-$part" ]]; then
      mv -f -- "$2/previous-$part" "$1/$part"
    else
      rm -f -- "$1/$part"
    fi
  done
}
replace_pair() {
  mv -f -- "$2/privkey.pem" "$1/privkey.pem" &&
    mv -f -- "$2/fullchain.pem" "$1/fullchain.pem"
}
if (( public_admin )); then
  if [[ -L "$web_cache" || -L "$web_dest" || -L "$web_dest/fullchain.pem" || -L "$web_dest/privkey.pem" ]]; then
    echo "Nginx 证书目标位置不能是符号链接" >&2
    exit 1
  fi
  install -d -m 700 -o root "$web_cache" "$web_dest"
  web_stage=$(mktemp -d "$web_dest/.certbot.XXXXXX")
  for part in fullchain.pem privkey.pem; do
    install -m 600 -o root "$stage/$part" "$web_stage/$part"
  done
  backup_pair "$web_dest" "$web_stage"
fi
backup_pair "$dest" "$stage"
rollback_pair() {
  restore_pair "$dest" "$stage"
  if [[ -n "$web_stage" ]]; then restore_pair "$web_dest" "$web_stage"; fi
}
if ! replace_pair "$dest" "$stage" || { [[ -n "$web_stage" ]] && ! replace_pair "$web_dest" "$web_stage"; }; then
  rollback_pair
  exit 1
fi

nginx_active=0
caddy_active=0
if command -v nginx >/dev/null && systemctl is-active --quiet nginx; then nginx_active=1; fi
if command -v caddy >/dev/null && systemctl is-active --quiet caddy; then caddy_active=1; fi

reload_website() {
  if (( nginx_active )); then nginx -t || return 1; fi
  if (( caddy_active )); then
    caddy validate --config "${HOPWORLD_CADDY_CONFIG:-/etc/caddy/Caddyfile}" || return 1
  fi
  if (( nginx_active )); then systemctl reload nginx || return 1; fi
  if (( caddy_active )); then systemctl reload caddy || return 1; fi
}
write_deployment_status() {
  printf '%s\n' "$1" > "$stage/deployment-status"
  install -m 600 -o hopworld-router -g hopworld-router \
    "$stage/deployment-status" "$stage/deployment-status.publish"
  mv -f -- "$stage/deployment-status.publish" "$dest/deployment-status"
}
if ! reload_website; then
  rollback_pair
  if ! reload_website; then
    write_deployment_status rollback_reload_failed
    echo "证书文件已恢复，网站重新加载仍失败" >&2
  else
    write_deployment_status rolled_back
  fi
  echo "网站配置校验或重载失败，已恢复证书文件" >&2
  exit 1
fi
if (( nginx_active || caddy_active )); then
  write_deployment_status reload_ok
fi
