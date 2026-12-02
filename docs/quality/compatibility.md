# 探测能力与兼容性

现有工作树已提供节点和订阅的统一 ID、六内核隔离测试入口、HW-NET-1 出口池和策略、数据库快照。此前未见 `net_accel_*` 表、`/acceleration/*` 路由或专用评分器。本次沿用现有网络和探针入口，在同一服务中增加质量采样及建议。支持同一个连接身份出现在多个来源，重新导入改变连接参数的节点会获得新身份。

| 测试客户端 | 匹配方式 | 当前证据 |
|---|---|---|
| Xray | VLESS、VMess、Trojan、受支持的 Shadowsocks、HTTP 和 SOCKS | HTTP 上游经过真实 Xray 进程的回环联调，SOCKS5 上游通过 UDP 回显和丢包注入 |
| sing-box | Hysteria 2 和 TUIC 的客户端备选 | 复用现有单出站配置，已接受控 UDP 回显，专项实链路待测 |
| mihomo | 可用时作为 Shadowsocks 备选 | 复用现有规则模式配置，专项实链路待测 |
| Hysteria 2 | 已安装原生客户端时优先 | 代理 HTTPS 可作为通道证据，UDP 及 QUIC 定量遥测待测 |
| shadowsocks-rust | 已安装 `sslocal` 时优先 | 复用现有 HTTP 测试入站，UDP echo 待接入和实测 |
| TUIC | 已安装 `tuic-client` 时优先 | 复用原生服务探测配置，UDP echo 待接入和实测 |

不兼容协议、缺失内核和无法归因的测量会显示未知或暂不支持。当前一套部署只配置一个固定 HTTPS 目标，不跨地区或跨目标计算一条全局质量分。IPv4 和 IPv6 样本独立。Xray 和 sing-box 测试客户端支持配置受控 UDP 回显，其中 Xray SOCKS5 已在回环验证。其余客户端的 UDP 数据面、内核专用鉴权和 QUIC 错误分类需专用适配及实机验证。
