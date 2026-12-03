# Neon Fusion / 霓虹幻彩 R2 审计与交付说明

第 1–8 节为初版源码审计记录。2026-12-03 的代码变更、浏览器复测及截图见第 9 节。时间基准为本地 Asia/Shanghai。

## 1. 布局下移：根因与修复

截图中顶栏高度正常，侧栏仍在左侧，但「公网接入」主标题被推到约 y402，中间大片紫渐变空白。

**根因（已核对 CSS 层叠，不是环境层自己占了 grid 轨道）：**
`router/static/v1-theme-neon-fusion.css` 曾用一条堆叠规则把 `.topbar`、`.v1-sidebar`、`.toast-host` 一并写成 `position: relative; z-index: 1`。该选择器特异性高于基表：

- `.v1-sidebar { position: fixed; inset: 68px auto 0 0; width: 216px; z-index: 20; }`（`v1.css`）
- `.topbar { position: sticky; z-index: 25; }`
- `.toast-host { position: fixed; z-index: 1300; }`（`style.css`）

侧栏因此进入普通文档流，按其内容高度占据顶栏与 `main.v1-page` 之间的一整段纵向空间，主内容被推到侧栏底部之后；`position: fixed; inset: 0` 的 `.nf-ambient` 本身不占流，所以空白里露出环境紫光。环境层插入位置（`body` 首个子节点）不是这次位移的主因。`body` 也不是 grid 容器。

**最小修复：** 只给原来是 `static` 的 `.v1-page`、`.login-shell` 设置 `position: relative; z-index: 1`，以叠在环境层（`z-index: 0`）之上；不再改写顶栏 / 侧栏 / toast 的定位方案。环境层选择器改为 `html[data-theme="neon-fusion"][data-nf-ambient="on"] body > .nf-ambient`，并明确 `position: fixed; inset: 0; pointer-events: none; margin: 0`。

本地预览 `127.0.0.1:18080`（PID 45510）**未重启、未清数据**。静态 CSS 强刷即可加载本修复；不要清站点数据或改密码。

## 2. 实际主题系统

| 项 | 事实 |
| --- | --- |
| 主题列表 | `default`（默认）、`neon-fusion`（霓虹幻彩 · Neon Fusion） |
| 切换入口 | 系统设置 → 外观 → 「界面主题」`#v1-theme-select`；仅 neon-fusion 显示「动效强度」`#v1-theme-motion`（subtle / full / off，默认 subtle）与「环境光效」`#v1-theme-ambient` |
| 存储 | `localStorage` 键 `hopworld-v1-theme`；动效偏好隔离在 `hopworld-v1-theme-neon-fusion`。非法值回退默认。不写业务键 |
| 启动 | `index.html` / `login.html` 头内联脚本先写 `data-theme` / `data-nf-*`，避免 FOUC |
| 品牌 | 顶栏仍为现有 `HopWorld-Router <b>V1</b>` + 副标题「多协议网络接入与节点管理平台」。未硬编码产品版本 V1.0（R2 修订号不是产品版本）。Logo、关于菜单与九项导航均未改 |

## 3. 相对参考图的视觉 / 动效四分类

### 截图已展示且源码已实现（本轮加强）

- 深紫底 `#120D26` / `#1A1430`，卡片深玻璃 `--nf-surface`，局部四角蓝紫粉高光（非全页匀强 glow）
- 顶栏细霓虹描边；侧栏选中橙粉紫渐变与发光边（既有规则保留）
- 图标 `filter` 轻立体，不改宽高或导航布局
- 流量折线端点弱发光（沿用真实采样最后一点，不造点）
- 资源环配色在 neon-fusion 下为紫 / 粉 / 青（`--v1-resource-cpu/memory/disk`）；默认主题仍用原来的绿青蓝回退值
- 导航仍为：首页、内核管理、节点管理、订阅管理、域名与证书、公网接入、流量监控、系统设置、关于（不按参考图八项删「关于」）

### 已实现但参考图未必展示

- 设置外观中的动效 / 环境光开关与持久化
- 登录页共用主题 CSS（登录流程未改）
- 弹窗、toast/message、表格 hover、空状态、二维码白底、敏感字段掩码、重置确认
- 连接中呼吸、成功/失败一次闪示、图表真实采样 LERP、主题切换 280ms 色过渡

### 部分实现

- 环境光：subtle 默认 **2 个弱紫粉 / 蓝光团、0 粒子**；full 仍 2 光团 + **8** 个低密度粒子（仅装饰，`pointer-events: none`，`z-index: 0` 在内容之下；可用环境光开关关掉）。未做避让排版碰撞的几何计算，依靠分层避免盖住导航 / 文本 / 图线
- 头部进入主题只一次 550ms 渐显，**已去掉 Logo 扫光**；刷新已是该主题时不重复播放
- 稳定在线时顶栏低频微呼吸（3.2s，需真实 `online` 类）；`prefers-reduced-motion` 与动效 off 时关闭
- CPU / 内存 / 磁盘：**已补弧长过渡**。首次有效值直接落在真实读数（不从 0 假转）；读数变化 400–500ms 插值到精确新值；相同读数重绘一次、不旋转；空值不当 0
- 首次统计数字：空/破折号直接显示真实值并短渐入，不从假历史滚动；之后真实变化短高亮并插值（含 `12%` 这类百分数）
- 未发现「内核稳定后六行循环高亮」的既有实现，也未新造

### 未发现或不实施（按规范主动不做）

- 参考图中的虚构数字、迷你曲线、没有业务入口的模块
- 地球大图 / 3D / 整屏 video / 重 Canvas 环境
- 新业务页面（见第 5 节）
- 用浏览器自动化生成的逐页截图（仍禁止 Chrome / headless / 驱动用户浏览器）。请在本地预览中人工查看

## 4. 现有页面与公共组件主题覆盖（源码审计）

侧栏 `data-v1-link` / `data-v1-view` 实际页面：`overview`、`cores`、`nodes`、`subscriptions`、`certificates`、`public`、`traffic`、`settings`、`about`。
`#ikev2-monitor` 不是独立导航页，只是公网接入内锚点滚动。

主题 CSS 已覆盖的公共表面包括：顶栏 / 侧栏 / 主区、`.card`、`.v1-metric`、`.v1-resource`、表格（`.v1-table` / `.v1-core-table` 等）、表单控件、`.v1-dialog` 与 backdrop、`.message` / toast、`.empty` / `.v1-traffic-empty`、菜单面板、设置 tabs、登录壳、二维码白底、状态色、进度/重启指示。所有规则限定在 `html[data-theme="neon-fusion"]`。

未单列定制、但落在上述通用表面里的区域：IKEv2 监视与诊断、本机发布/上游表单、证书与公网端口表、各类 `dialog`（含首次登录、内核向导、订阅扫码、管理确认、重启屏）。没有独立「日志告警」或「自有网络监测」一级页面；内核/中继日志走既有对话框与 `/api/v1/cores/logs`、`/api/v1/relay/logs`。

## 5. 专项业务候选（只审计，不实现）

### 网络质量中心 / 延迟、抖动、丢包、健康评分

- **未发现** 名为网络质量中心的视图、导航或 `/api`。源码无「健康评分」。
- **部分实现：** 节点探测把真实 `probe.latency_ms` 画在节点预览表「延迟」列；首页/节点状态文案用探测结果，不用新阈值。
- 公网页「通道延迟（VPS）」在 `router/static/v1.js` 中写死为占位 `dash`，不是实时序列。
- `--v1-chart-latency/jitter/loss` 色板已在主题和 `v1.css` 中预留，但现有图表 series 只有流量的上/下行/总量，**没有**抖动/丢包图。

### 本地上游路径优化 / CDN

- **部分实现：** 内核资料「固定上游」与 `egress_mode` / `upstream_id`，本机发布有 `local-upstream`、`local-egress-mode` 控件。这是上游选择，不是路径优化算法。
- **未发现** CDN 调度或「路径优化」业务（`CDN` 只出现在无关的图标静态测试里）。

### 虚拟 IP / 出口 IP 池 / 出口地区调度

- **部分实现：** 公网接入内的 IKEv2（`/api/ikev2`、`/api/ikev2/live`、`/api/ikev2/mobileconfig`、`/api/ikev2/sync`）。`router/ikev2_service.py` 的 `virtual_ip` 是 strongSwan 分配给客户端的 VPN 虚地址（解析 `10.66.x.x` 租约），用于在线设备与流量诊断，**不是**出口 IP 池。
- **未发现** 出口 IP 池或出口地区调度的路由、开关或 UI。

### DNS 防泄漏验证

- **部分实现：** 内核安全文案写「已应用加密 DNS，出口防泄漏待验证」「严格出口尚未开放，客户端 DNS 和 WebRTC 需要单独实测」（`v1.js` 与 `network_security.py` 的 `ACTIVE_UNVERIFIED` / `CLIENT_LIMIT`）。
- `/api/local/dns-verify` 调用 `router/dns_verify.py` 的 `verify_dns_resolution`：把域名解析结果和预期本机公网 IP 比较，是**解析校验**，不是泄漏测试。
- **未发现** 完整的 DNS 防泄漏自动验证流程。

### 证书 IPv4 / IPv6 可达性

- **部分实现：** 内核地址族 `ipv4` / `ipv6` / `dual`；概览展示公网 IPv4/IPv6 证书地址与挑战方式；签发说明要求外网访问对应地址的 TCP 80。另有 `/api/acme/preflight`、`/api/v1/cores/address-check` 等既有检查。
- 公网端口注释为「公网可达性待异地验证」（`v1.js`），不是自动双栈可达性测试中心。
- **未发现** 独立的证书 IPv4/IPv6 可达性检测模块。

## 6. 动效触发、时长与降级

| 动效 | 触发 | 时长 / 行为 | 降级 |
| --- | --- | --- | --- |
| 环境光团 | 主题=neon-fusion 且环境光开 | 2 团，约 22–26s 慢漂；subtle 更淡；满屏 fixed、不占布局 | 关环境光 / off / 离题 / hidden 时移除或暂停 |
| 粒子 | 仅 full + 环境光开 | 8 个，约 12–22s，偏向内容留白区域百分比坐标 | subtle=0；off / 关环境光为 0 |
| 顶栏入场 | 从其他主题切到 neon-fusion，一次 | 550ms 渐显，不循环、不扫 Logo | off 或已播放过则跳过 |
| 导航 hover | CSS | 160–240ms 色过渡（约 200ms） | reduced-motion 不强制位移 |
| 卡片 hover | 主区卡片 | 上浮 subtle 1px / full 3px，约 220ms；press 回落 180ms | off / reduced-motion 无位移 |
| 主按钮光泽 | hover | 约 240ms，一次，危险/禁用无装饰 | off 去掉伪元素 |
| 统计数字 | 真实文本变化 | 400–500ms 插值到精确新值；首次有效值不从 0 滚 | off 或同值直接落字 |
| 资源环弧 | 真实 CPU/内存/磁盘百分比变化 | 同上；静止不转；空值不按 0 插值 | 无 motion 钩子则瞬时绘制 |
| 流量曲线 | 真实新采样且可衔接 | 400–520ms LERP，跳过 gap/NaN | off 直接用新样本 |
| 连接中呼吸 | 真实 connecting | 约 2s 交替 | 同状态不重触发；hidden 暂停 |
| 成功 / 失败 | 真实状态边沿（unknown 不当成功） | 约 520ms 一次 | 同状态轮询不重复 |
| 在线顶栏呼吸 | 稳定 online 类 | 3.2s 低频 | off / reduced-motion 关闭 |
| 弹窗进入 | dialog open | 约 200ms opacity+微位移 | off 无动画 |
| 不定进度 | 重启等未知进度 | 流光指示，不假百分比 | off 无流光 |
| 主题切换 | 换主题 | `--nf-theme-shift` 280ms 背景/文字/边框 | 不卸载业务模块 |

降级优先级：用户 off 不被系统偏好抬高；`prefers-reduced-motion` 强制降低；`saveData` / 低性能探测仅在已有 API 时保守降为 subtle。页面 hidden、离题、离视窗会取消 rAF；重复切主题不叠监听。不新增 `fetch` / `setInterval`。

## 7. 本轮修改文件

- `router/static/v1-theme-neon-fusion.css` — 布局修复 + R2 视觉 / 动效样式
- `router/static/v1-theme.js` — 粒子/光团数量、入场一次、在线类、指标与资源环动画
- `router/static/v1.js` — 资源环钩子与主题色、折线端点弱光
- `tests/test_v1_theme_ambient_layout.js` — **新增**，检验定位层叠契约（不只看有没有 `position: fixed`）
- `tests/test_v1_theme_motion.js` — 粒子默认、环弧、首次读数、在线类 / 入场一次
- `tests/test_v1_theme_neon_fusion_css.js` — 资源色板、禁止 Logo 扫光
- `docs/neon-fusion-r2-audit.md` — 本文件

未改 `router/server.py`（主题静态路由已存在），**不必重启** 预览 45510，也不必替换后端。强刷静态资源即可。未提交、未推送、未部署。

## 8. 测试结果与未测限制

已跑（纯 JS / 静态，无浏览器、无全量套件、无服务重启）：

- `node --check`：`v1-theme.js`、`v1.js` 通过
- `tests/test_v1_theme_ambient_layout.js` 5 ok
- `tests/test_v1_theme_motion.js` 11 ok
- `tests/test_v1_theme_neon_fusion_css.js` 3 ok（含对比 ≥ 4.5:1）
- `tests/test_v1_theme.js` 7 ok
- 定向回归：`test_v1_overview_secret.js` 11 passed、`test_v1_node_domain_secret.js` 9 ok、`test_v1_overview_secret_eye_css.js` ok

**未测 / 不能声称：** 浏览器目视与逐页截图；长时间 GPU / 内存；所有弹窗在真实会话中的观感；业务端到端；默认主题像素级对照（仅源码隔离断言）。请在已有预览 `http://127.0.0.1:18080/` 人工强刷后，于设置 → 外观选择「霓虹幻彩 · Neon Fusion」查看（含公网接入主内容是否已回到顶栏下方，而不再被紫色空带下推）。

## 9. 2026-12-03 浏览器复测

- 首页、六内核运维表和组件目录的状态文字按各自 API 的连续样本比较。已知状态变化触发 520 ms 的单次描边。初次加载、相同状态、默认主题、动效关闭或系统减少动态效果时保持静态。
- 动效跟随浏览器会话中的系统偏好变化。离开主题时清理监听、观察器和动画任务。指标中断时补齐最后一个实际采样值。
- 修复虚拟 IP 管理、出口 IP 池、网络身份监控的窄屏布局。宽表格在自身容器内横向滚动，表单与页面保持视窗宽度。
- 在独立本地 Router 会话中用 Chrome 检查 18 个页面和 320、390、768、1024、1440 px 五个宽度，页面级横向溢出和 JavaScript 异常均为零。检查主题切换、重载保存、动效强度、系统减少动态效果、移动导航、更新提醒开关和 Escape 关闭。对首页、六内核运维表和组件目录，用受控状态响应验证变化只播放一次。
- 主题 JavaScript 回归、静态检查及 Debian 打包通过。本地 Python 全量运行 381 项，其中 1 项跳过。
- 截图取自独立空库会话。生产内核启停、真实流量和订阅更新、其余弹窗逐一验收及长时 CPU/GPU 和内存测量仍待完成。

| 场景 | 截图 |
| --- | --- |
| 首页切换前后 | [默认 1440 px](neon-fusion-evidence/overview-default.webp) · [霓虹幻彩 1440 px](neon-fusion-evidence/overview-1440.webp) |
| 移动导航和弹窗 | [导航 390 px](neon-fusion-evidence/navigation-390.webp) · [更新提醒 390 px](neon-fusion-evidence/dialog-390.webp) |
| 子页面 | [内核管理 1440 px](neon-fusion-evidence/cores-1440.webp) · [网络身份监控 390 px](neon-fusion-evidence/net-identity-390.webp) |
