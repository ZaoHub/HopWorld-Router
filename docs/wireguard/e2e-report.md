# HW-WG-1 · K7 WireGuard 实施与验收

2026-12-02，范围为 HopWorld-Router V1.0 的隔离隧道验证。第 9 项保留在[待实现进度表](../待实现进度表.md)，等公网网关和 HopWorld 客户端验收通过后再移除。

## 组件和变更范围

```text
HW-COMP-1 组件管理
├── K1 sing-box             ├── K4 Hysteria2
├── K2 Xray-core            ├── K5 shadowsocks-rust
├── K3 mihomo               └── K6 TUIC Server
└── K7 WireGuard · 协议 07 · network_vpn
    ├── kernel_wireguard    Linux WireGuard 网络接口
    ├── wireguard_go        独立前台进程 + TUN
    └── HW-NET-1           设备鉴权、IPAM、出口池、审计
```

| 文件 | 职责 |
| --- | --- |
| `router/network/wireguard/` | 受限配置导入、双后端管理、修订与恢复、设备 Peer、采样、SQLite 迁移及 API |
| `router/components/adapters/wireguard.py`、`router/components/catalog.json` | K7 实例、预检、生命周期任务、指标和审计日志 |
| `router/egress_guard.py` | 按接口绑定的 nftables 规则，限制虚拟网关回显和租约时效 |
| `router/network/{api,__init__,errors,enrollment,ipam,egress_registry}.py`、`router/server.py` | HW-NET-1 扩展路由、已有设备与租约的撤销联动、出口候选、PATCH |
| `router/static/{index.html,v1.css,v1.js,v1-components.js,v1-net.js}` | K7 管理、预览确认、接口启停、Peer 状态及出口候选 |
| `tests/test_wireguard.py`、`tests/e2e_wireguard.py`、`tests/test_components.py` | API 和迁移检查、真实 Linux 拓扑、统一组件回归 |

原有代理发布继续使用 K1–K6。K7 通过隔离运行时管理 `hwi-*` 或 `hwo-*`，校验接口别名和防火墙表的所有权。内核态检测接口，用户态使用 TUN、进程及控制 socket。后台将软件安装和版本维护交给主机管理员。

## 部署条件和撤回

在临时 Linux VM 中安装 `iproute2`、`nftables`、`wireguard-tools`、`age`、Python 以及项目依赖。显式使用用户态时，额外提供 `wireguard-go` 和 `/dev/net/tun`。启用前准备命名空间 `hwr-wireguard`、测试 underlay、可达 UDP 端口和独立测试数据库。进程在该命名空间内以 `CAP_NET_ADMIN` 运行，应用的数据面默认关闭。复现命令会自行建立两端拓扑并在结束后清理。

```sh
sudo env PYTHONPATH=. python3 tests/e2e_wireguard.py kernel_wireguard wireguard_go
```

服务联调使用受保护的 age 私钥，先运行 `age-keygen -o <identity-file>`，再用 `age-keygen -y <identity-file>` 取得公开接收者。运行用户拥有私钥文件，权限为 `0600`。从本机管理入口配置测试接口，路由和监听范围由隔离环境控制。

| 环境配置 | 值 |
| --- | --- |
| `HOPWORLD_WG_RUNTIME` | 在专用命名空间中显式设为 `isolated` |
| `HOPWORLD_WG_AGE_IDENTITY` | age 私钥文件的绝对路径 |
| `HOPWORLD_WG_AGE_RECIPIENT` | 对应的 `age1…` 公钥 |
| `HOPWORLD_DATA` | 独立测试数据目录 |

数据库迁移为 `hw-wg-1` revision 1。新增接口、Peer、导入来源、运行快照和配置修订五张 `wg_*` 表。迁移前生成权限为 `0600` 的 `<数据库文件名>-before-hw-wg-1.db`。Peer 按租约存储，双栈租约使用同一公钥时合并到一个运行时 Peer。WireGuard 私钥和 PSK 在数据库中为 age 密文，普通数据库快照仅包含密文。age 私钥按原密钥管理流程独立保存。

撤回前以管理接口停止所有 K7 实例，再停止测试服务。保留迁移以来的其他配置时，先从池中移除 K7 出口并删除 K7 接口，备份数据库后调用 `router.network.wireguard.migrations.rollback(store)`。需要恢复到迁移前整库时，先备份当前数据库，再运行下列命令。整库恢复会回到快照时点。

```sh
python3 -m router.database_backup /path/to/router.db-before-hw-wg-1.db \
  --data-dir /path/to/data --apply
```

## API 和示例

[OpenAPI](openapi.yaml) 沿用 `/api/v1/net`。管理变更要求管理员鉴权与同源 `Origin`。设备端使用已配对的 Bearer Token，提交独立的 WireGuard 公钥及本人租约。设备配置和含密钥的导入操作要求 HTTPS 或本机管理访问。

| 请求 | 返回示例 |
| --- | --- |
| `GET /wireguard/capabilities` | `{"management_only":true,"gateway_forwarding":false,"egress_routing":false,…}` |
| `POST /admin/wireguard/interfaces`，输入包含 `network_id` 与 `endpoint` | `{"id":"…","role":"inbound_gateway","desired_state":"disabled","revision":1,…}` |
| `POST /admin/wireguard/interfaces/{id}/apply`，输入 `{"confirm":true}` | 隔离运行成功时返回后端、实测端口和状态。条件不足时返回 `WIREGUARD_UNSUPPORTED` |
| `GET /devices/me/wireguard/config` | 返回服务器公钥、接入端点、租约地址及网关主机路由，`scope` 为 `gateway_reachability_only` |

设备允许访问对应虚拟网关的 ICMP 回显。设备间转发和公网转发均受规则阻断。上游配置可导入、握手并登记到原出口池，候选保持未验证。握手和累计流量来自 `wg show`，仅握手时间距今较长时不会判定掉线。

## 测试结果

| 范围 | 结果 | 实测 |
| --- | --- | --- |
| Alpine ARM64 VM · Linux 6.12.115 · 内核态 | PASS | IPv4/IPv6 隧道、网关回显、握手与双向计数、应用新修订、端口冲突回滚、重启后恢复上一已应用修订、设备撤销后双栈阻断、停止和上游握手 |
| Alpine ARM64 VM · wireguard-go 0.0.20250522 | PASS | 同上，另外验证用户态进程启动、TUN 和控制 socket 生命周期 |
| 上游和安全边界 | PASS | 本地上游真实握手，age 密文落库，默认路由保留，未验证 WireGuard 出口无法被探测确认 |
| macOS ARM64 · K1–K6 回归 | PASS | 六个发布内核均完成 IPv4/IPv6 回环 TCP/UDP；组件任务启停、独立订阅和重启恢复通过 |
| Chrome 桌面与移动视口 | PASS | 1440 px 与 390 px 检查，K7 导航、建草稿、不具备运行条件时的操作状态以及预览脱敏 |
| Python 测试 | PASS | macOS 全量执行 362 项，361 项通过，原有加密备份用例因缺少 age 跳过，并在 Linux VM 补跑通过。新增 7 项全部通过 |
| 公网拓扑与 HopWorld 客户端 | 待验收 | 公网 IPv4-only/IPv6-only、NAT、指定池实际 IP、故障切换、DNS 和 IPv6 防漏、休眠唤醒 |

内核态和用户态均记录了真实握手时间及收发字节。测试链路在 Linux VM 的专用命名空间内，实测 WireGuard 入站访问网关和转发阻断。公网出口 IP、地域和端到端上网质量留待可用的公网拓扑测试。

## 后续验收

1. 通过 HW-NET-1 的统一路由所有者完成既有策略到转发规则的编译，接入 NAT、DNS 防漏和 Kill Switch。
2. 为上游分配独立路由作用域，使用受控目标核验 TCP/UDP、IPv4/IPv6、公网 IP 和地区，接通同区容灾和断线阻断。
3. 将 WireGuard 主动 RTT、抖动、探测丢包及经认证的流量和 DNS 证据接入质量中心，完成后端版本锁与正式部署回滚。
4. 在 HopWorld macOS/iOS 复用现有隧道协调器完成设备私钥保存、接入配置、正常切换和撤销清理。

后端和命名空间行为参考 [wg(8)](https://git.zx2c4.com/wireguard-tools/about/src/man/wg.8)、[WireGuard 网络命名空间](https://www.wireguard.com/netns/) 和 [wireguard-go 项目](https://git.zx2c4.com/wireguard-go/about/)。

## 在现有管理面板启用 K7

对使用 systemd、APT 和签名运行时的 Linux 安装，先从更新中心安装包含 K7 的运行时，再以 root 执行：

```sh
/var/lib/hopworld-router-runtime/current/deploy/hopworld-install-k7.sh
```

安装器启用一个隔离网络命名空间和后台进程，并重启现有 Router 服务。启用后在原管理面板的「WireGuard」页操作。后台与管理面板通过本地 Unix 套接字通信。

系统服务版为接入网关转发公网 IPv4 UDP 51820。若使用云防火墙，需允许这个端口。上游配置在各自管理面板导入，私钥由该服务器自己的 age 密钥加密保存。完成准确的国家探测后，再从「虚拟 IP 管理」发布节点。
