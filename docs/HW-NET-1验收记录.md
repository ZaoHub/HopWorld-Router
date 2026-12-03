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


## Ubuntu 服务器验收补记（2026-12-02）

生产进程运行 `f19b0d7`，安装包版本为 1.0.7，线上 SQLite 已有 `hw-net-1` 和 `hw-wg-1` revision 1。公网登录页返回 HTTP 200，TLS 校验通过，设备 API 无凭据返回 `UNAUTHORIZED`。隔离测试使用已部署代码与独立数据库。

- 50 台并发设备获得 50 个唯一地址。12 路相同幂等键返回同一租约，固定地址跨两个独立 Python 进程保留。配对、撤销、令牌过期、策略回滚及 ETag/304 通过。
- 服务器定向套件 59 项通过，首次因缺少 age 跳过的加密备份用例使用临时 age 二进制补跑通过。SQLite 备份恢复和 DDNS 模拟提供商用例通过。
- 独立 Linux 网络命名空间内，六内核双栈回环 TCP/UDP、单内核停机后其余订阅保持、启用项恢复、Hysteria 2 证书切换、FRP TCP/UDP 与重连均通过。五个内核使用服务器已有二进制，TUIC、FRP 和 age 使用校验摘要后的临时二进制。Xray 受控回显和 UDP 挑战通过，上游停止后未发现直连旁路。
- 网关预检返回 `READY_FOR_TOPOLOGY`。启用请求由部署代码以 `CONFIG_APPLY_FAILED` 拒绝，原因为缺少 L3 后端。检查前后双栈策略规则、主路由表和 nftables 规则一致，生产 Router 进程持续运行，SSH 可用。
- 生产数据库没有已登记的出口节点或日本出口池。缺少后端和实际出口拓扑时，网关公网 IP、新连接切换、NAT、DNS 及 IPv6 防漏仍待验收。系统重启恢复与 HopWorld 真机同步也待验收。


## WireGuard L3 转发（2026-12-03）

在专用 `hwr-wireguard` 网络命名空间内，`HOPWORLD_WG_RUNTIME=isolated` 和 `HOPWORLD_WG_L3=1` 显式启用 IPv4 转发。进程需要网管权限、现有 WireGuard 和 age 依赖。专用命名空间由部署方提供 IPv4 转发、可达的 WireGuard UDP 底层网络和默认路由。IPv4 反向路径检查可使用宽松模式，避免把来自已指定隧道的回包按底层默认接口丢弃。部署应先提供可独立维护的管理与 SSH 通道。

1. 使用现有 WireGuard 管理接口创建入站、绑定设备租约并启动。导入并启动授权的 WireGuard 上游。上游需声明 `0.0.0.0/0`，每个上游的 IPv4 隧道地址应唯一，并配置隧道内可达的 IPv4 DNS。
2. 配置 `HOPWORLD_QUALITY_HTTPS_URL` 和 `HOPWORLD_QUALITY_HTTPS_IP` 指向受信 HTTPS 回显。回显返回 `ip`、`country_code` 和 `geo_source`。 如回显服务有可靠的网络类型数据，可附带 `ip_type`，取值为 `residential` 或 `hosting`。未返回该字段的出口只参与不限类型的选择。可用 `HOPWORLD_QUALITY_UDP_IP`、`HOPWORLD_QUALITY_UDP_PORT` 配置独立回显来验证 UDP。
3. 在出口池登记并验证上游。在「虚拟 IP 管理 → 发布虚拟 IP 节点」选择已有 WireGuard Peer 的活动 IPv4 租约、地区和所需的公网 IP 类型，然后发布。出口失效或核验过期时阻断。`GET /api/v1/net/devices/me/wireguard/config` 返回 `scope=policy_gateway`、默认路由和隧道 DNS，`forwarding` 标示配置状态。策略响应的 `X-HopWorld-Dataplane` 同步该状态。
4. IPv4 正向和反向流量按租约、出口接口和连接标记过滤。TCP/UDP 53 只允许经虚拟网关发往选中上游的 DNS。未经 UDP 回显验证时仅允许 TCP DNS。其他加密应用流量仍受隧道路径约束，公网 IPv6 在服务端阻断。连接换线使用新的连接标记，旧连接可能中断。
5. 停止、撤销或证据过期会收紧 nftables 条件。策略失败保留原路径。启用健康监测和自动切换授权，并选用同地区容灾后，探测失败才会触发同国候选复查。手动切换与自动故障切换均写入调度审计。回撤可先将设备切回直连策略或撤销网关绑定，再停止独立实例及清理专用网络命名空间。

数据面使用现有策略表、K7 表及出口探测表，无新增数据库迁移。可用 `PYTHONPATH=. python3 -m tests.e2e_wireguard_l3` 在一次性 Linux 环境中复跑。受控回显中的日本地区和公网地址是测试数据，真实日本公网出口仍需授权上游和回显端点。


### L3 实测

在 Ubuntu 22.04、Linux 5.15 的服务器上，以独立命名空间和临时数据库运行两种后端。Linux 内核态与 wireguard-go 都通过了两条 WireGuard 出口、IPv4 NAT、网关 DNS、IPv6 阻断、显式换池、同地区自动切换、停机防直连、策略回滚、证据过期阻断及撤销。模拟的证据过期由真实 nftables 元素超时执行。系统级重启、公网出口地区和 HopWorld 真机仍待验收。
