# HopWorld-Router 在线安装

GitHub Pages 提供 Actions 和 Codespaces 两条安装路径。登录和授权在 GitHub 完成。两种方式都核对可信 SSH 主机指纹，再在目标服务器运行同一版本的官方发布脚本。官网包括产品首页、安装中心、版本下载和技术文档。使用 `bash landing/pages/build.sh 输出目录` 生成 GitHub Pages 静态文件。

## GitHub Actions

**仓库所有者（ZaoHub）**可以直接在 [原仓库 Environments](https://github.com/ZaoHub/HopWorld-Router/settings/environments) 配置目标的 SSH Secrets。打开[在线安装工作流](https://github.com/ZaoHub/HopWorld-Router/actions/workflows/online-install.yml)，在 **Run workflow** 中选择 `codex/online-install-test`，先运行 `check`，再运行 `install`。该分支供手动测试。使用其他账号请按下方 Fork 流程配置。

1. 将仓库 Fork 到自己的 GitHub 账号，打开 Fork 的 **Actions**，按提示启用工作流。有旧 Fork 时，先同步默认分支。
2. 打开 Fork 的 **Settings → Environments**。每台服务器新建一个环境，格式为 `hopworld-目标名`，如 `hopworld-vps1`、`hopworld-vps2`。为每个环境分别设置分支保护与以下 **Environment secrets**。

| Secret | 值 |
| --- | --- |
| `HOPWORLD_SSH_HOST` | 目标服务器公网单播 IP |
| `HOPWORLD_SSH_FINGERPRINT` | 从可信控制台获得的 `SHA256:…` SSH 主机指纹 |
| `HOPWORLD_SSH_PORT` | SSH 端口，省略时使用 22 |
| `HOPWORLD_SSH_USER` | root 或免交互 sudo 的 SSH 账号，省略时使用 root |
| `HOPWORLD_SSH_PASSWORD` | SSH 密码，与私钥二选一 |
| `HOPWORLD_SSH_PRIVATE_KEY` | 完整 OpenSSH 或 PEM 私钥，与密码二选一 |
| `HOPWORLD_SSH_KEY_PASSPHRASE` | 加密私钥的口令 |

3. 在 **Actions → HopWorld-Router 在线安装 → Run workflow** 选默认分支。填写环境名去掉 `hopworld-` 的部分（如 `vps1,vps2`，最多 10 个）。先用 `check` 验证 SSH、权限、基本环境和发布脚本下载，再用 `install` 安装指定版本；`update` 用于更新已安装的 Debian 软件包。工作流按目标显示进度及结果。修正连接或服务器问题后可用 **Re-run failed jobs**。
4. 定时更新由 Fork 的仓库变量启用。打开 **Settings → Secrets and variables → Actions → Variables**，设置 `HOPWORLD_AUTO_UPDATE_TARGETS` 为已安装的目标清单，设置 `HOPWORLD_AUTO_UPDATE_VERSION` 为允许部署的版本（`v1.0.6` 或 `v1.0.5`）。工作流按星期一 19:23 UTC（北京时间星期二 03:23）的计划检查并应用设定版本，跳过已就绪的同版本或更高版本。删除任一变量即可关闭定时执行。GitHub 可能延迟排队，Fork 的定时工作流也需要在 Actions 中启用。

工作流日志会显示连接状态、进度和错误类别。完整安装输出保存在目标的 `/var/log/hopworld-router-online-install.log`，使用 `sudo tail -n 100 /var/log/hopworld-router-online-install.log` 查看。一次只允许一项在线安装修改同一台服务器。不再使用部署工作流时，删除相应环境中的 SSH Secrets。

## GitHub Codespaces

用自己的 GitHub 账号[创建或恢复 Codespace](https://codespaces.new/ZaoHub/HopWorld-Router?quickstart=1)。等待依赖初始化完成，在网页终端运行：

```bash
.venv/bin/python landing/github_install.py check
.venv/bin/python landing/github_install.py install
```

终端会询问服务器地址、端口、账号、可信主机指纹和验证方式。密码与私钥口令输入时不回显。私钥方式接受工作区外的私钥文件路径，使用 `agent` 时需要提前加载 Codespace 内的 SSH Agent。可加 `--version v1.0.5` 选择另一个受支持的发布版本。安装输出实时显示，排查可以在自己的终端运行 `ssh`、`systemctl status hopworld-router.service` 或 `journalctl -u hopworld-router.service`。验证完成后，在 [GitHub Codespaces](https://github.com/codespaces) 停止环境。用完的临时 Codespace 可以删除，释放存储。

如依赖初始化失败，在仓库根目录运行 `python3 -m venv .venv && .venv/bin/python -m pip install -r landing/requirements.txt`。

## 访问管理后台

在自己的电脑运行以下命令，替换地址、端口与账号并保持 SSH 隧道打开。随后在同一台电脑访问 [http://127.0.0.1:18080/](http://127.0.0.1:18080/)。

```bash
ssh -N -p 22 -L 18080:127.0.0.1:8080 root@SERVER
```

## 本机独立安装器

在运行安装器的电脑上安装 Python 3.10+，解压后执行：

```sh
bash start.sh
```

打开 http://127.0.0.1:18731/。输入服务器地址、SSH 端口、账号和从可信途径获得的 SHA256 主机指纹。SSH 密码只由本机进程用于登录。使用 SSH Agent 时，先把密钥加载到当前终端连接的 Agent。使用非 root 账号时，服务器需要允许该账号以 `sudo -n` 执行安装。下载包运行其中固定的发布版本，版本号可在解压后的安装页面查看。

安装完成后按页面给出的 SSH 隧道命令访问后台。已有部署建议先按项目文档备份。按 Ctrl+C 关闭本机安装器。

## 终端管理

解压目录包含 `manage.py`，通过已配置的回环管理入口执行下列操作：

```sh
python3 manage.py password --url http://127.0.0.1:8080
python3 manage.py username --url http://127.0.0.1:8080
python3 manage.py port --url http://127.0.0.1:8080 --port 18081
```

CentOS 7 若无系统 Python 3，请用 `/opt/hopworld-router-legacy/current/python/bin/python3` 代替 `python3`。修改端口须在 Router 服务器本机执行，以便直接确认新入口。修改账号或密码可通过 SSH 隧道，URL 使用隧道的本地地址。其他 systemd、Docker、清理和排障命令见落地页的「命令大全」。
