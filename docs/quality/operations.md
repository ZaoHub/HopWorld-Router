# 监测运维与回滚

在服务环境中配置项目控制的 HTTPS 回显。把示例的域名和地址换成真实端点。服务应持有与域名匹配的有效 TLS 证书，并在 HTTP 200 中返回连接方的公网地址。端点应从可信连接源地址取值。支持纯文本 IP，或 JSON `{"ip":"<公网 IP>","country_code":"JP","geo_source":"<GeoIP 数据库和版本>"}`。地理结果已配置时，管理员在「出口 IP 池」触发检测可复用仍有效的质量证据进行出口验证。

```dotenv
HOPWORLD_QUALITY_HTTPS_URL=https://echo.example.net/exit-ip
HOPWORLD_QUALITY_HTTPS_IP=<受控端点的公网 IPv4 或 IPv6 地址>
# 可选，回显端点返回收到的原始 UDP 载荷
HOPWORLD_QUALITY_UDP_IP=<受控 UDP 回显的公网 IP 地址>
HOPWORLD_QUALITY_UDP_PORT=<受控 UDP 回显的端口>
```

重启服务后，在「网络质量监测中心」启用监测。未配置合法端点时暂停定时探测，管理员手动检测可查看入口证据。默认间隔 30 秒，样本有效期 180 秒，每节点手动触发间隔至少 10 秒。任务最多排队 32 个，每个 Router 一次执行一个任务。首次异常以最多 10 秒的基础间隔复查，持续异常或鉴权错误采用退避。同国质量建议的默认评分差为 10 分，冷却 60 秒，15 分钟最多 3 次已应用的优化切换。样本不足时继续观察。

迁移版本登记为 `hw-upq-1/1`，在一个 SQLite 写事务中新增 `net_quality_*` 表和索引。升级前经「系统设置 → 维护 → 备份」保留快照。停用监测后停止排队新任务，已失效样本仍可在历史查询中查看。回滚程序时由兼容版本继续读取原业务表。需要恢复到升级前数据状态时，停服后使用升级前的备份，或运行 `python -m router.database_backup /path/to/snapshot.db --data-dir /path/to/data --apply` 并检查其保留的恢复前快照。恢复前备份保留升级以来的后续修改。

## 接通 WireGuard L3 数据面

按 [HW-NET-1 网关配置](../HW-NET-1验收记录.md) 准备专用命名空间、已绑定的入站设备和已核验的 WireGuard 出口。启用 `HOPWORLD_WG_RUNTIME=isolated` 与 `HOPWORLD_WG_L3=1` 后，后台会显示 IPv4 转发已启用。在「出口调度记录」选择设备，可复查并切换到同一池的同国 WireGuard 出口。管理操作按策略修订作并发校验。

只有同时启用健康监测和自动切换授权，且设备策略允许容灾时，已核验出口故障才触发同国切换。自动故障切换受冷却时间及 15 分钟限额控制。无可用出口时阻断受保护流量。WireGuard 公网 IPv6 当前阻断，代理路径评分在后台提供建议。
