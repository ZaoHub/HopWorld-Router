set -euo pipefail

version=$1 mode=$2 output=$3
log=/var/log/hopworld-router-online-install.log

if [[ $EUID != 0 || $(uname -s) != Linux || ! -d /run/systemd/system || ! -r /etc/os-release ]]; then
  exit 20
fi
. /etc/os-release
case "${ID:-}:${VERSION_ID:-}" in
  ubuntu:18.04|centos:7) legacy=yes ;;
  ubuntu:*|debian:*)
    command -v apt-get >/dev/null && command -v dpkg-query >/dev/null || exit 20
    legacy=no
    ;;
  *) exit 20 ;;
esac
command -v curl >/dev/null && command -v flock >/dev/null || exit 21
printf '%s\n' '通过 Linux、systemd 和管理员权限检查。正在获取指定版本的安装脚本…'

workdir=$(mktemp -d)
trap 'rm -rf -- "$workdir"' EXIT
curl --fail --silent --show-error --location --retry 2 --max-time 90 \
  --output "$workdir/install.sh" \
  "https://raw.githubusercontent.com/ZaoHub/HopWorld-Router/$version/deploy/install.sh" || exit 22
[[ $mode != check ]] || exit 0

exec 9>/run/hopworld-router-online-install.lock || exit 26
flock -n 9 || exit 23

current=''
if [[ $legacy == no ]]; then
  current=$(dpkg-query -W -f='${Version}' hopworld-router 2>/dev/null) || current=''
fi
if [[ -n $current ]] && dpkg --compare-versions "$current" gt "${version#v}"; then
  [[ $mode == update ]] && exit 10
  exit 24
fi
if [[ $mode == update ]]; then
  [[ -n $current ]] || exit 25
  if dpkg --compare-versions "$current" eq "${version#v}" &&
      systemctl is-active --quiet hopworld-router.service &&
      curl --noproxy '*' --fail --silent --output /dev/null --max-time 5 http://127.0.0.1:8080/health/ready; then
    exit 10
  fi
fi

install -m 600 /dev/null "$log" || exit 26
printf '%s\n' '正在安装 HopWorld-Router 并等待服务就绪…'
if [[ $output == stream ]]; then
  bash "$workdir/install.sh" 2>&1 | tee "$log" || exit 27
else
  bash "$workdir/install.sh" >"$log" 2>&1 || exit 27
fi
