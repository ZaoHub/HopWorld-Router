"""GitHub Actions and Codespaces entry point for the shared SSH installer."""

import argparse
from getpass import getpass
import os
from pathlib import Path
import shlex
import sys

import paramiko

from installer import HostKeyMismatch, KEY_LIMIT, ssh_execute, validation

VERSIONS = ("v1.0.6", "v1.0.5")
LOG = "/var/log/hopworld-router-online-install.log"
ERRORS = {
    1: "远程命令未能启动。请确认账号为 root，或可以免交互执行 sudo。",
    20: "目标需要受支持的 Linux、运行中的 systemd 和管理员权限。",
    21: "目标缺少安装所需的 curl 或 flock。",
    22: "下载指定版本的安装脚本失败。请检查目标服务器到 GitHub 的连接。",
    23: "该服务器已有安装任务运行，请完成后再试。",
    24: "已安装的整包版本更高，已停止以避免降级。",
    25: "定时更新需要目标已通过 Debian 软件包安装 HopWorld-Router。",
    26: "无法在目标创建安装锁或日志。请检查系统权限和磁盘。",
    27: f"安装或服务就绪检查失败。请在服务器查看 {LOG}。",
}


def read_actions_target():
    password = os.environ.pop("HOPWORLD_SSH_PASSWORD", "")
    key = os.environ.pop("HOPWORLD_SSH_PRIVATE_KEY", "")
    passphrase = os.environ.pop("HOPWORLD_SSH_KEY_PASSPHRASE", "")
    if bool(password) == bool(key):
        raise ValueError("请在目标 Environment 中配置 SSH 密码或 SSH 私钥，两者只填一种。")
    return {
        "host": os.environ.get("HOPWORLD_SSH_HOST", "").strip(),
        "port": int(os.environ.get("HOPWORLD_SSH_PORT", "").strip() or "22"),
        "username": os.environ.get("HOPWORLD_SSH_USER", "").strip() or "root",
        "fingerprint": os.environ.get("HOPWORLD_SSH_FINGERPRINT", "").strip(),
        "method": "key" if key else "password",
        "password": password,
        "privateKey": key,
        "passphrase": passphrase,
    }


def read_terminal_target():
    target = {
        "host": input("服务器 IP 或域名：").strip(),
        "port": int(input("SSH 端口 [22]：").strip() or "22"),
        "username": input("SSH 账号 [root]：").strip() or "root",
        "fingerprint": input("SSH 主机 SHA256 指纹：").strip(),
        "method": input("验证方式 password / key / agent [password]：").strip() or "password",
    }
    if target["method"] == "password":
        target["password"] = getpass("SSH 密码：")
    if target["method"] == "key":
        path = Path(input("SSH 私钥文件路径：").strip()).expanduser()
        with path.open(encoding="ascii") as key:
            target["privateKey"] = key.read(KEY_LIMIT + 1)
        target["passphrase"] = getpass("私钥口令（无口令直接回车）：")
    return target


def send_progress(kind, message, *, actions):
    if kind == "output":
        if not actions:
            print(message, end="", flush=True)
    elif kind == "heartbeat":
        print("远程任务仍在运行…", flush=True)
    else:
        print(message, flush=True)


def main():
    parser = argparse.ArgumentParser(description="通过受信任的 SSH 连接管理 HopWorld-Router 安装")
    parser.add_argument("mode", choices=("check", "install", "update"))
    parser.add_argument("--version", choices=VERSIONS, default=VERSIONS[0])
    parser.add_argument("--actions", action="store_true")
    args = parser.parse_args()
    if not args.actions and not sys.stdin.isatty():
        parser.error("交互模式需要终端。")
    try:
        data = read_actions_target() if args.actions else read_terminal_target()
        target = validation(data, web=args.actions)
        print(f"{args.version} · 正在执行 {args.mode}", flush=True)
        output = "quiet" if args.actions else "stream"
        script = Path(__file__).with_suffix(".sh").read_text(encoding="utf-8")
        command = f"set -- {shlex.join((args.version, args.mode, output))}\n{script}"
        code = ssh_execute(target, command, lambda kind, msg: send_progress(kind, msg, actions=args.actions),
                           web=args.actions, heartbeat=args.actions)
    except ValueError as error:
        message = str(error) if not str(error).startswith("invalid literal") else "SSH 端口须为整数。"
    except HostKeyMismatch:
        message = "SSH 主机指纹不匹配。请从服务器控制台重新核对指纹。"
    except paramiko.AuthenticationException:
        message = "SSH 身份验证失败，请检查账号与凭据。"
    except TimeoutError:
        message = f"SSH 连接或远程任务超时，请检查目标连通性及服务器日志 {LOG}。"
    except (OSError, EOFError, paramiko.SSHException):
        message = "无法读取密钥文件、连接 SSH 或打开远程会话。请检查文件、目标连通性和 SSH 服务。"
    except KeyboardInterrupt:
        return 130
    else:
        if code == 0:
            print("环境检查通过。" if args.mode == "check" else "安装完成，管理服务已就绪。")
            return 0
        if code == 10 and args.mode == "update":
            print("当前版本已就绪或更高，跳过更新。")
            return 0
        message = ERRORS.get(code, f"远程任务未完成（退出码 {code}）。请检查服务器状态。")
    print(message, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
