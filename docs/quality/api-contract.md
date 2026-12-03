# 质量监测 API

前缀为 `/api/v1/net`。管理员写入需要同源 Origin。设备令牌仅能读取自身路由模式及同国授权出口范围。

| 路径 | 方法 | 功能 |
|---|---|---|
| `/admin/quality/summary` | GET | 节点状态、探测段结果、最多 20 条当前路径指标、汇总时间和设置 |
| `/admin/quality/upstreams` | GET | `q`、`country`、`source`、`protocol`、`core`、`status`、`sort`、`limit`、`offset` |
| `/admin/quality/upstreams/{id}` | GET | 当前分段证据、窗口指标和出口 |
| `/admin/quality/upstreams/{id}/series` | GET | 用 `range`、`path_id`、`limit`、`offset` 选时间序列。范围支持 `30s`、`5min`、`1h`、`24h`、`7d`、`30d` |
| `/admin/quality/upstreams/{id}/events` | GET | 节点触发、异常及恢复审计 |
| `/admin/quality/upstreams/{id}/probe` | POST | 空 JSON 对象，返回 `task_id` 和队列状态 |
| `/admin/quality/probes/{task_id}` | GET | 管理员发起的检测任务状态及分段结果 |
| `/admin/quality/agents` | GET | 本机 Router 探针 |
| `/admin/quality/config`、`/admin/acceleration/config` | GET / PUT | 监测及调度设置，写入必须携带当前 `revision` |
| `/admin/acceleration/probes/run` | POST | 仅接受已登记上游的 `node_id` |
| `/admin/acceleration/switch` | POST | 接收 `device_id`、`expected_revision`、`node_id` 和 `confirm: true`。复查同国 WireGuard 候选，成功后返回 `applied: true` 和新策略。网关未启用时返回 `CONFIG_APPLY_FAILED` |
| `/acceleration/paths`、`/acceleration/events`、`/acceleration/status` | GET | 管理员或设备自己的路径、事件和状态。管理员可通过 `device_id` 查询设备作用域 |
| `/acceleration/recommendation` | GET | 设备建议和排除理由，管理员查询时传 `device_id` |

错误响应沿用 HW-NET-1 的 `error.code`、`message`、`retryable`、`request_id`。停用时返回 `QUALITY_DISABLED`，排队超限返回 `PROBE_RATE_LIMITED`，设置版本冲突返回 `POLICY_STALE`。

设备路径接口返回其授权池内的同国 WireGuard 出口，以及当前是否允许作为手动切换候选的 `switch_eligible`。成功切换写入 `acceleration.switch.applied`，设备只能读取自身事件。
