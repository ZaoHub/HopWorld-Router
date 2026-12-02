# HW-NET-1 服务端实施与验收

更新于 2026-12-02。来源为《HopWorld-Router 服务端开发规范》及配套客户端规范。第 6 项保留在[待实现进度表](待实现进度表.md)。

## 变更与回滚

| 文件 | 变更 |
| --- | --- |
| `router/network/egress_probe.py`、`egress_registry.py`、`quality.py` | 保留 HTTPS 出口回显的原始采样时间，出口证据 3 分钟失效。检查 IP 与地址族一致性，依据独立 UDP 证据计入 UDP 能力。登记时检查已知 Router 公网入口。跨地区授权池优先选择请求地区，自动重选禁止换到本地直连 |
| `router/network/policy_engine.py`、`policy_compiler.py` | 显式换池与故障冷却独立处理。读取和回滚时重新检查当前节点、池授权及证据。策略快照使用原子替换，写入失败回滚 SQLite 修订 |
| `router/network/enrollment.py`、`api.py` | 接收 HopWorld 的嵌套能力声明，返回它需要的令牌字段。网关策略和 304 响应提供数据面状态标头 |
| `router/static/v1-net.js` | 按池授权显示故障处理选项，跨地区容灾要求确认，并在策略页标明转发状态。实测出口 IP 在出口池显示 |
| `tests/test_net_{contract,egress,policy}.py` | 覆盖配对兼容、证据超时、回环、换池、策略写入失败和 304 |

沿用现有 `hw-net-1` revision 1，继续使用原 SQLite 表。需要回退策略时，后台的「回滚到上一版本」会重新校验上一策略并发布更高的修订号。需要回退程序时，可部署上一版本并继续使用当前数据库。安装前可按现有流程保存 SQLite 或 age 加密备份。

## HTTP 示例

设备使用一次性配对码和公钥提交 `POST /api/v1/net/devices/enroll`。请求同时兼容旧版顶层能力字段。

```json
{
  "pairing_code": "<一次性配对码>",
  "name": "HopWorld",
  "public_key": "<设备公钥>",
  "capabilities": {
    "platform": "macos",
    "os_version": "15",
    "app_version": "1.0",
    "features": ["proxy_only", "dns_guard"]
  }
}
```

响应提供 `device_id`、`access_token`、`expires_at`、`allowed_modes`，并保留 `token`、`token_expires_at`。当前宣告的可执行模式为 `client_direct`。成功保存 `router_gateway` 策略时，或以其 `ETag` 轮询得到 304 时，返回 `X-HopWorld-Dataplane: inactive`。当前节点失去有效证据或移出授权池后，读取该网关策略返回 409 和 `EGRESS_UNAVAILABLE`。

## 验收结果

| 规范验收项 | 当前证据 |
| --- | --- |
| 50 台设备并发、幂等分配、固定租约和隔离期 | 自动测试覆盖 50 路并发、重复幂等键、进程重开、固定地址与隔离期。系统重启与公网隧道的联合验收待完成 |
| 逻辑身份、配对重放、撤销、过期、越权和探测目标限制 | Python 测试通过。授权池、登记回环拒绝及策略快照回滚通过回归用例 |
| 订阅与六内核独立发布 | macOS ARM64 上六个真实进程通过 IPv4/IPv6 回环 TCP/UDP，停止 Xray 时其余五个进程和订阅可用，重启后恢复启用项 |
| 证书、FRP、DDNS、备份 | Hysteria 2 使用临时证书，模拟续签失败后保留旧证书，重试与手动导入后通过真实 TCP/UDP。FRP 0.72.0 的真实进程通过回环 TCP/UDP、中继重启和 Router 重启恢复。DDNS 使用自动化模拟提供商，age 加密备份测试通过 |
| 出口地址、协议证据与换池 | 真实 Xray 子进程通过回环 TLS 回显和独立 UDP 挑战，上游停止后回显端未收到直连请求。回显数据为测试夹具。公网日本出口、切换后新连接、网关侧 UDP/IPv6 阻断仍待实测 |
| 管理界面、JSON、错误码、ETag | Chrome 已核对池授权选项、取消跨地区确认和控制面保存。HTTP 自动测试覆盖修订、错误码、ETag/304 和数据面标头 |
| HopWorld 契约 | 用现有 Swift 客户端解码本地 HTTP 响应，配对和网关策略通过。直连策略使用 `passthrough`，现有 Swift 客户端的模式枚举仅接受 `tunnel_only`。完整策略同步仍待客户端兼容及 macOS/iOS 真机联调 |
| SSH 与高权限恢复 | 网关启用仍受预检和后端闸门限制。统一 L3 环境接入后，需要 Linux 实机证明管理 API、SSH、失败回滚及旧服务共存 |

Python 全量 370 项通过，另跑 HW-NET-1 与质量控制面的定向测试及 HTTP 集成测试 44 项。可复跑的回环入口为 `python -m tests.e2e_independent_cores`（`HOPWORLD_TEST_DUAL_STACK=1`）、`python -m tests.e2e_certificate_renewal`、`python -m tests.e2e_relay` 和 `python -m tests.e2e_upstream_quality`。所需二进制环境变量见脚本开头。第 9 项已取得的 WireGuard 隔离隧道结果见 [HW-WG-1 验收记录](wireguard/e2e-report.md)。
