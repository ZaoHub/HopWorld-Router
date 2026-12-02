# HW-UPQ-1 与 HW-ACC-1 评分和调度

网络质量监测由现有 Router 服务启动。监测与自动切换授权在升级后均关闭。

```text
                         L1：解析并固定上游地址，TCP 协议可测入口
Router 后台工作线程 ────────> 上游入口
       │
       └─ 隔离的单出站测试客户端 ── L2：经指定上游建立通道并验证目标 TLS
                                          └─ L3：HTTPS 出口回显 / 可选 UDP 回显
                       │
                       └─ SQLite 样本、时间窗、探测任务 → 后台视图和设备调度建议
```

- `router/network/quality_probe.py` 复用 `router/probe.py` 的临时配置和内核进程生命周期，绑定上游入口和 HTTPS 目标的数字地址。TLS 使用目标名称验证证书，HTTP 请求不跟随跳转。单个内核实例只配置一个出站。可选 UDP 探测通过同样固定的 SOCKS5 出站发送三枚随机挑战。
- `router/network/quality.py` 复用 Router 节点身份、订阅来源与 HW-NET-1 审计。阶段、入口地址、目标、协议、地址族、内核二进制和配置变动都会分开存样本。
- `quality_metrics.py` 计算质量指标与评分。设备建议先按现有池、国别、能力与新鲜的出口核验证据过滤，再评估故障或评分收益。普通质量比较要求 3 个同类连续窗口，使用 EMA 检查持续收益。
- `router/network/policy_engine.py` 持久化显式要求的 UDP 和 IPv6 能力，保持 HW-NET-1 文档结构。
- `router/network/api.py` 沿用后台登录、CSRF 校验、设备令牌、策略作用域和统一错误。后台从 `v1-net.js` 读取实时 API。
- 当前 HW-NET-1 的网关适配器还没有可用的 L3 路由后端。建议返回 `applied=false`，不改活动策略或主机路由。实际切换、切换前即时复核、独立故障阻断证明和应用后审计依赖可用网关。既有本地节点发布与客户端直连继续走原入口。
