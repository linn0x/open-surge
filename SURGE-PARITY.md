# Open Surge 功能普查与兼容性基线

普查日期为 2026-11-22。项目从空目录起步。Mac 参照物固定为本机 Surge **6.12.0（12900）**，移动端按 **Surge iOS / iPadOS 6.0** 的发布说明、电视端按 **Surge tvOS 6** 的部署指南建档。移动端和电视端的实际 build 仍待真机登记。在线手册会滚动更新，例如 Smart Group 文档已列出 Mac 6.13 / iOS 6.1 的行为，晚于本次基线。[Mac 发布记录](https://nssurge.com/support/mac/release-notes/) · [iOS 6.0 发布说明](https://nssurge.com/surge-ios-6/release-notes) · [tvOS 指南](https://kb.nssurge.com/surge-knowledge-base/guidelines/tvos) · [Smart Group 版本标记](https://manual.nssurge.com/policy-groups/smart.html)

这里把「1:1」定义为固定版本的可观察行为兼容。导入同一份配置、发出同一条请求，两端应该给出相同的命中规则、出口、客户端结果和诊断信息。既有脚本和 API 客户端也应能直接使用。界面按平台逐项比较入口、操作、状态和结果。Mac 以完整 UI 为目标，逐像素视觉对照仍待验收。原厂云服务互通及商业授权流程也未验收。


## Mac 订阅导入与代理互通（2026-12-07）

以 Surge Mac 6.12.0（12900）为对照。Open Surge 从 Profiles 导入 Surge 配置和策略订阅，也能从 Clash/Mihomo、sing-box、Xray/V2Ray、SIP008、Quantumult X 节点和常见分享链接提取出站节点。正常刷新能切换到新节点，断网、无效订阅和原生校验失败时保留上次可用配置。Base64 VLESS 和 Clash 订阅均经真实 HTTP 下载、应用配置和显式代理请求验收。[订阅入口与使用说明](README.md#导入订阅) · [应用回归](Tests/OpenSurgeTests/LiveSubscriptionTests.swift)

将四份独立的 VLESS 配置交给两款成品的 `--check` 检查，REALITY + Vision、gRPC multi + TLS、XHTTP + REALITY 和 HTTPUpgrade + TLS 均被两端接受。[Surge VLESS 参数](https://manual.nssurge.com/policies/vless.html)

本机测试以 Xray 26.3.27 为独立服务端。测试请求的目的端口只有经服务端转发才能到达源站，检查 HTTPS 响应正文与 UDP 回显。通过 TCP 和 UDP 验收的七种组合包括 VLESS 的 REALITY + Vision、gRPC、gRPC + REALITY、XHTTP + REALITY（stream-one）、HTTPUpgrade，以及 VMess gRPC、Trojan TLS gRPC。错误 REALITY 公钥和 TLS 固定证书均无法到达源站。原生重载与关闭回收对应的适配进程。测试包含真实独立进程和应用内核两种入口。[协议互通用例](NativeCore/xray_peer_test.go)

本次两款成品都接受了 `GEOIP,US,DIRECT` 和 `IP-ASN,13335,DIRECT`。Parity Preview 使用随包的 DB-IP Lite 数据，支持 IPv4/IPv6 国家及 ASN 查表。核对已知地址的结果还覆盖 `no-resolve`、规则集和配置重载。原版使用的地理数据来源不同，边界网段的逐地址结果可能不同。[内核回归](NativeCore/geo_test.go) · [数据来源](Resources/GeoIP/NOTICE.txt) · [原版 IP 规则说明](https://manual.nssurge.com/rules/ip.html)

本机回环 DIRECT 的短请求延迟、8 并发吞吐和 1 MiB 吞吐已有成品对照。加密协议的同条件端到端性能、全系统透明接管与原厂 Ponte 双机互通仍待验收。[成品性能复测](audit/loopback-performance.md)

## Mac 成品复核（2026-11-23）

在同一台 Mac 上使用原版 Surge 6.12.0（12900）的 `surge-cli --check` 与 Open Surge 自带的 `--check` 检查了独立临时配置。既有 22 个样例均返回预期结果，涵盖成功和应当被拒绝的输入。额外的 7 个配置分别在 `[Rule]` 放入一条待测规则，再以 `FINAL,DIRECT` 或 `FINAL,REJECT` 结束。这个对照检验配置接受度；流量行为由成品回环测试另行覆盖。

| 额外规则样例 | 原版 | Open Surge |
| --- | --- | --- |
| `DOMAIN-SUFFIX,example.test,REJECT`、`PROCESS-NAME,curl,DIRECT`、`IP-CIDR6,2001:db8::/32,DIRECT,no-resolve`、`DOMAIN-KEYWORD,fixture,DIRECT` | 4 项接受 | 4 项接受 |
| `GEOIP,US,DIRECT,no-resolve` | 接受 | 拒绝 |
| `IP-ASN,13335,DIRECT,no-resolve` | 接受 | 拒绝 |
| `IP-CIDR,192.0.2.0/24,REJECT,pre-matching,no-resolve` | 接受 | 拒绝 |

当前还有独立的验收缺口。全系统透明接管需要 Apple 签名后的实机数据；Ponte 的原厂路径需要两台已配对设备；WebKit 脚本缺少页面 DOM 和部分宿主接口。UI 已有原生视图和行为回归，逐页像素一致性尚未验证。[网络部署](NETWORK-DEPLOYMENT.md) · [脚本验收边界](verification/NativeScript.md) · [Ponte 互通范围](audit/snell-device-interop.md) · [回环性能对照](audit/loopback-performance.md)

## 起点与实测

本机应用包包含主程序、独立 Surge Dashboard、surge-cli 和 surge-dhcpd。已核查版本、CLI 帮助和离线配置校验器。下表是原版 Mac 的实测结果。首次普查时，工作区只有这份基线和复现脚本。后续 Mac 实现、已验证的功能和当前限制见[项目说明](README.md)。

| 原版配置样例 | 观察结果 |
| --- | --- |
| 最小 FINAL,DIRECT；域名拒绝后接 FINAL | 均返回 0 |
| 未知配置段；已知规则附加未知标志 | 均通过离线校验。保存时能否保留原文需另测 |
| 未知规则类型；引用不存在的策略；代理端口非法 | 均返回 1，并定位到主文件第 2 行 |
| 规则列表缺 FINAL | 返回 1，并报告规则须以 FINAL 结束 |
| 在 Proxy 段分别重定义 DIRECT、REJECT | 前者通过校验，后者报内置名称冲突 |
| Snell 入站服务声明版本 4 | 返回 1，错误指向第 5 行，并提示可选 1 或 6 |
| Rule 段 include 只有裸规则的文件；改为含 Rule 段的文件 | 前者失败，后者通过 |
| 带 Rule 段的子文件使用未知策略 | 错误指向子文件第 2 行 |

最初的 **14/14** 个样例已分别在本机原版 Surge 6.12.0 CLI 和打包的 Open Surge 0.2 CLI 复跑通过，判据涵盖退出码和指定诊断片段。脚本只在临时目录生成自有配置，校验退出码和诊断片段。复跑用 `python3 audit/check_profiles.py`；Open Surge 对照用 `python3 audit/check_profiles.py --cli "build/Open Surge.app/Contents/MacOS/OpenSurge"` 运行。[复现脚本](audit/check_profiles.py)

## 本轮 Mac 交付与差异

离线 CLI 基准增加 Smart Group 正反例，共 19 项。Snell v4、v5、v6 有逐版本的原厂服务端互通记录。Ponte 的原厂 iCloud 服务与独立的双向 TLS 自管通道分别验收。系统扩展的本机签名部署、物理局域网端到端接管与 UI 逐像素一致性仍未验收。详细入口及边界见[运行说明](README.md)、[网络部署](NETWORK-DEPLOYMENT.md)、[协议实测](audit/snell-device-interop.md)及[状态检查](verification/README.md)。

## 功能与验收矩阵

各行列出目标功能域。「验收例」是后续可执行的对照实验。产品资料能确定功能范围；上节记录原版 CLI 对照。新实现的协议互通、打包测试及有界模型检查分别见项目说明与验证报告。[官方手册索引](https://manual.nssurge.com/llms.txt)

| 功能域 | 对齐范围 | 验收例 |
| --- | --- | --- |
| 配置语言与编辑器 | 分段语法、注释、引号、顺序、未知段、include 来源与写回、行条件、General、Host List、Keystore | 在 GUI 改一条来自子文件的规则，比较写回文件、注释位置、最终展开顺序和错误行号。[配置格式](https://manual.nssurge.com/profile/format.html) |
| 配置生命周期 | 本地与托管配置、模块参数和覆盖顺序、外部规则集及策略订阅、定时更新、配置切换；移动端另有本地历史、diff 和回滚 | 模块覆盖同一项，记录生效值；使更新失败，比较保留的资源、错误和下次重试；恢复旧版本后重载。[模块](https://manual.nssurge.com/profile/module.html) · [托管配置](https://manual.nssurge.com/profile/managed-profile.html) · [移动端历史](https://nssurge.com/surge-ios-6/release-notes) |
| 流量入口 | 显式 HTTP 代理与 CONNECT、SOCKS5、系统代理、VIF，Wi-Fi 代理共享。区分应用主动使用代理、系统转交以及其他设备接入 | 用同一测试服务分别承接 HTTP 客户端、直接开 TCP 的应用和 UDP 客户端，记录每个入口是否接管、能获得什么元数据。[接管原理](https://manual.nssurge.com/getting-started/how-surge-works.html) |
| 路由与规则 | Direct / Global / Rule 三模式；域名、IP/CIDR、GeoIP/ASN、端口、源设备、网络、协议、进程、HTTP、逻辑、脚本、规则集与 FINAL；临时规则与匹配解释 | 构造两条均可命中的规则，交换顺序；再测 pre-matching、no-resolve、dns-failed 和 extended-matching，记录 DNS 查询次数与命中依据。[规则求值](https://manual.nssurge.com/rules/overview.html) |
| 出站策略 | DIRECT、REJECT 系列、蜂窝策略、接口绑定、代理链、TLS 与证书、Shadow TLS、UDP relay、QUIC 处理 | 用本地源站识别实际出口；区分拒绝响应、丢包和超时；为不支持 UDP 的策略单测回退行为。[内置策略](https://manual.nssurge.com/policies/built-in.html) · [UDP](https://manual.nssurge.com/policies/udp.html) |
| 代理协议 | HTTP、HTTPS、H2 CONNECT、SOCKS5/TLS、Shadowsocks、Snell、VMess、VLESS、Trojan、TUIC、Hysteria 2、MASQUE、AnyTLS、Trust Tunnel、SSH、WireGuard、Tailscale、Mac 外部代理程序 | 按协议版本、传输、认证、TCP/UDP 能力做互通表。例：Snell 出站支持 v1–v6，内置入站只支持 v1/v6；VLESS 的各传输组合分别验收。[协议索引](https://manual.nssurge.com/llms.txt) · [Snell 出站](https://manual.nssurge.com/policies/snell.html) · [Snell 入站](https://manual.nssurge.com/features/snell-server.html) · [VLESS](https://manual.nssurge.com/policies/vless.html) |
| 策略组 | select、url-test、fallback、load-balance、smart、subnet；外部成员、嵌套、筛选、临时固定与回避 | 用两台自有端点分别模拟高延迟、首包失败和恢复。记录首选、重试、恢复时间、用户手选及重启后的状态。Smart 还需按站点与历史样本比较选择分布。[策略组](https://manual.nssurge.com/policy-groups/overview.html) · [Smart](https://manual.nssurge.com/policy-groups/smart.html) |
| DNS | 系统与指定上游、按域名选服务器、Host 通配、并发查询、缓存、Fake IP、真实 IP 例外、IPv6、DNS 接管、DoH/DoH3/DoQ/DoT 及 TCP | 两个本地 DNS 返回不同答案并记录查询，分别测冷缓存、热缓存、NXDOMAIN、超时和网络切换；用 Fake IP 建连后确认所命中的域名规则。[DNS](https://manual.nssurge.com/dns/overview.html) · [高级 DNS](https://manual.nssurge.com/dns/advanced.html) |
| HTTP 调试与改写 | HTTPS 解密、CA 与目标主机、客户端证书、原始 TCP、URL/Header/Body Rewrite、Map Local、HTTP 请求与响应脚本、HTTP/2 trailers | 在自有测试域同时配置多步改写，核对服务端收到的顺序；Map Local 命中时上游请求计数应为零；对同一目标分别检查 TLS 透传与解密。[处理顺序](https://manual.nssurge.com/http/overview.html) · [MITM](https://manual.nssurge.com/http/mitm.html) |
| JavaScript 与面板 | 请求、响应、规则、DNS、事件、cron、generic；脚本引擎、网络、持久化、通知、完成回调、Panel 按钮与刷新 | 让同一份脚本在两端直接运行，比较二进制 body、异常、超时、重复完成、跨重启存储和面板结果。[脚本 API](https://manual.nssurge.com/scripting/api.html) · [面板](https://manual.nssurge.com/tools/panel.html) |
| 请求查看、抓包与统计 | Dashboard、活跃和最近请求、筛选、详情、重放、终止连接、内存记录与落盘会话、包捕获、用量统计、日志与 Logbook | 生成一个成功、一个被拒和一个超时的请求，核对时间线、策略、流量和正文；重开会话再分页读取压缩正文，比较原始字节。[产品说明](https://nssurge.com/) · [捕获会话](https://manual.nssurge.com/tools/http-capture.html) · [Logbook](https://manual.nssurge.com/tools/logbook.html) |
| 网络诊断与控制 | DNS trace、GeoIP、延迟、带宽、出口 IP、NAT、UDP 与策略测试；CLI、本地及远程控制、HTTP API、Web Dashboard、MCP、Prometheus、URL Scheme、Shortcuts、离线 LSP 与在线配置校验 | 比较 CLI 输出、API 路径与字段、鉴权错误、事件流；从 CLI 切换策略后检验 GUI、API 与下一条真实连接。离线校验和在线服务分别立项。[HTTP API](https://manual.nssurge.com/tools/http-api.html) · [CLI](https://manual.nssurge.com/tools/cli.html) · [在线校验](https://manual.nssurge.com/tools/profile-validation.html) |
| 网关与设备 | Mac VIF 网关与二层 VM Gateway、DHCP 租约、逐设备接管、IPv6 RA、SSID/子网设置、IP Rewrite、端口转发、计费网络模式 | 在隔离 LAN 上接入第二台设备，分别检查 IPv4/IPv6 路径、租约续期和设备退出接管后的默认路由。VM Gateway 的观测对象是其他设备。[网关指南](https://kb.nssurge.com/surge-knowledge-base/guidelines/gateway) · [平台差异](https://manual.nssurge.com/getting-started/platform-differences.html) |
| 远程组网与入站服务 | Ponte 发现、共享、设备名与 DEVICE 策略、通道选择；WG 对端接入；Tailscale 子网路由与出口节点；内置 Snell 和 Telegram MTProto 监听 | 分开测同 LAN、异地和网络切换；既测本项目两端互连，也为「原版客户端 ↔ 新实现」保留独立结果。Ponte 使用 iCloud 注册，第三方与原厂设备互见仍待验证。[Ponte](https://manual.nssurge.com/features/ponte.html) · [WG/Tailscale 更新](https://nssurge.com/surge-ios-6/release-notes) · [MTProto](https://manual.nssurge.com/features/mtproto.html) |
| 原生客户端与扩展 | Mac 菜单栏、设置、Dashboard 与远程 USB/Wi-Fi 调试；iOS 首页、请求列表、规则编辑、Terminal、快捷指令、iPad 分栏；Apple TV 本地操作与 iOS 部署；Mac 插件、内置 UniFi AP Controller | 按启动、选策略、从请求新增规则、查看历史并回滚等用户流程验收；Mac 插件验证本地装载、配置、启停及离线打包。6.12.0 的 CLI 明确标记从 URL 安装插件尚不可用。[平台差异](https://manual.nssurge.com/getting-started/platform-differences.html) · [iOS 交互](https://nssurge.com/surge-ios-6/release-notes) · [tvOS 部署](https://kb.nssurge.com/surge-knowledge-base/guidelines/tvos) |

## 跨平台容易做错的四处

- 同一份配置在三个系统上的处理有差异。例如 iOS 忽略 PROCESS-NAME，external 策略按 REJECT 处理。把配置解析成功、功能是否生效、失败时的行为分别记录。[平台差异](https://manual.nssurge.com/getting-started/platform-differences.html)
- Mac 可分别开系统代理、增强模式和网关。iOS 通过 Network Extension VPN 接管，蜂窝、Wi-Fi 切换以及扩展被系统重启都要在真机上验。Apple 对 iOS、macOS、tvOS 的扩展打包及部署条件分别定义。[平台差异](https://manual.nssurge.com/getting-started/platform-differences.html) · [Apple TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)
- Apple TV 有自己的控制界面，由 iOS 部署配置，可担任 Ponte 服务端。iPhone 能充当 Ponte 客户端，Mac 和 Apple TV 能承担服务端角色。TV 验收至少需要一部 iOS 设备和一台 Apple TV。[tvOS 指南](https://kb.nssurge.com/surge-knowledge-base/guidelines/tvos) · [Ponte 角色](https://manual.nssurge.com/features/ponte.html)
- Smart Group 的兼容性取决于前序连接、首包延迟、丢包和按站点保留的记忆。公开资料给出部分评分和重试规则，具体阈值、并发竞争和选择分布要对指定 build 重复采样。Ponte 的自建发现服务与原厂设备互通也应分别标注完成度。[Smart Group](https://manual.nssurge.com/policy-groups/smart.html) · [Ponte](https://manual.nssurge.com/features/ponte.html)

## 建议实施顺序与完成条件

| 阶段 | 交付 | 可以进入下一阶段的证据 |
| --- | --- | --- |
| 1. Mac 显式代理 | 配置加载与诊断、域名规则和 FINAL、DIRECT/REJECT、本地 HTTP/CONNECT、每条请求的匹配记录 | 本文样例中已实现的配置行为逐项对齐；同一个 curl 客户端在两端访问自有源站，允许的请求到达源站，被拒的请求从未到达，两端解释相同 |
| 2. 共享引擎 | UDP、SOCKS5、DNS、完整规则族、策略组和协议适配器 | 按版本和选项逐项对接参考服务端；在丢包、超时和上游宕机下比较选择、回退和诊断 |
| 3. 系统接管与调试 | Mac VIF、iOS 隧道、HTTP 引擎、脚本、Dashboard、CLI/API，统一读取引擎事件 | 同一请求从显式代理和隧道进入都能解释其处理结果；老脚本和外部客户端可复用；记录真机吞吐、首字节延迟、CPU 和峰值内存 |
| 4. 设备与产品对齐 | VM 网关、DHCP/IPv6、Ponte、TV 部署、插件、各端编辑与远程管理 | 双端互通表、真机操作记录、长连接与睡眠恢复结果齐备；原厂服务依赖逐项注明实测状态 |

建议从第一阶段就并行验证三个会改变架构的前提：Apple 扩展签名与真机部署、Snell 版本互通、Ponte 设备发现边界。对每个功能记录「平台/build、配置、环境、操作、原版结果、新实现结果、复现命令」。性能对比应在相同硬件、网络和负载下多次采样。当前仍待补齐逐键默认值表、GUI 全页面与状态清单、运行时协议互通结果和性能基线，这些都影响最终能否宣称 1:1。
