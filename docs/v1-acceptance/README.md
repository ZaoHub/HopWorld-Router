# V1.0 实施与运行验收

## 内核版本与上游

[core-lock.json](../../router/core-lock.json) 记录六内核的发行版本、发布资产地址、架构、SHA-256 和已验证日期。受管安装和更新按此文件下载并校验。现有系统安装和 `HOPWORLD_*` 指定的外部二进制沿用管理员的版本。升级锁定版本需更新清单并重复运行配置及数据面测试。

[内核与上游能力矩阵](protocol-matrix.csv) 由发布配置使用的判定规则生成。支持表示可由当前适配器渲染，具体参数和运行配置仍需校验。Xray 的 HTTP/HTTPS 上游只支持 TCP。受选定 SOCKS5 上游的能力影响，UDP 还需逐一验证。Shadowsocks-rust 和独立 TUIC 的固定 SOCKS5 出站需要受控网关，当前发布表单禁用该组合。已有的 [固定上游与网关测试](../V1网络安全与验收.md) 覆盖范围见对应记录。

## 状态、审计与诊断

发布配置对话框显示未保存、已保存未生效、内核启动中、本地监听成功。发布节点通过客户端测试后显示握手验证成功。使用节点详情的「验证出口」时，需由系统管理员按现有网络质量监测规范配置 `HOPWORLD_QUALITY_HTTPS_URL` 与 `HOPWORLD_QUALITY_HTTPS_IP`，然后输入预期公网 IP。通过 TLS 回显并匹配后才显示出口验证成功。进程、发布地址或端口变化后旧证据失效，成功状态有效期为五分钟。

SQLite 的 `audit_events` 记录管理操作的主体、请求方法、路由范围、响应状态和时间，保留最近一万条。`config_revisions` 在保存发布配置、中转、管理入口、公网订阅、域名和证书配置时记录校验和及前一修订引用。运行期回滚仍由现有内核部署和备份流程处理。

Deb 及 Linux 旧系统安装提供 `hopworld-router status` 和 `hopworld-router doctor`。前者显示 systemd 状态和管理服务就绪情况，后者增加 HTTP 存活检查，并在失败时提供本机入口与日志命令。源码运行时可使用 `bash deploy/hopworld-router-check.sh doctor`，也可设置与运行服务一致的 `HOPWORLD_HOST` 和 `HOPWORLD_PORT`。

## VPS 中转流量

在 VPS 的 frps 上启用回环 Prometheus 监听。FRP 0.72.0 支持独立的 `metricsServer`，旧版可在回环 Dashboard 启用 `enablePrometheus`。Router 在本机回环采集，同机部署可直接连接，分机部署可用受管 SSH 本地端口转发。 [FRP 监控](https://gofrp.org/en/docs/features/common/monitor/)

```toml
metricsServer.addr = "127.0.0.1"
metricsServer.port = 7501
metricsServer.user = "monitor"
metricsServer.password = "REPLACE_WITH_A_STRONG_PASSWORD"
```

在 Router 服务环境设置 `HOPWORLD_FRPS_METRICS_PORT`、`HOPWORLD_FRPS_METRICS_USER` 和 `HOPWORLD_FRPS_METRICS_PASSWORD` 为本机转发端口和对应认证信息。凭据由服务环境提供。流量页可选择「VPS 中转」查看按 TCP/UDP 映射的方向、当前速率、当日及累计。FRP 的上传方向为客户端到 VPS，下载方向为 VPS 到客户端。由 FRP 更新连接计数的时点决定采样延迟。首个读数建立基准，缺失读数保留缺口，中转字节单独聚合。旧版 Xray 流量视图与采集入口已移除，历史 SQLite 数据随原库保留。

## P0 发布闸门

运行 `python3 docs/v1-acceptance/release_gate.py` 生成机器可读结果。20 项均标记 `PASS` 且每项证据位于证据目录时退出 0；其余情况退出 1。脚本检查证据文件和状态，实测结论由验收方审核。

- [验收矩阵](acceptance-matrix.csv)
- [2026-12-03 隔离验收](evidence/2026-12-03-isolated.md)
- [2026-12-03 服务器验收](evidence/2026-12-03-server.md)
