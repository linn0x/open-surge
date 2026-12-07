# Open Surge 代码审计 · 2026-12-07

本轮以上一轮的 **Performance Preview** 为基准。四条审计线覆盖从订阅导入、策略选择、转发、调试到界面显示的日常使用路径，并检查 CLI、应用打包与生命周期模型。商业版 Surge 与 Open Surge 已知的功能差异另有逐项记录。[上一轮直连性能报告](direct-performance.md) · [Surge 功能对照](../SURGE-PARITY.md)

## 修复与用户影响

| 范围 | 已修复的问题 |
| --- | --- |
| 代理内核与连接生命周期 | UDP 按入队顺序交付首批数据，关闭控制连接可以打断阻塞写。释放 Xray 等辅助进程时，在共享锁外等待退出。取消单个请求时保留健康会话。[UDP 转发](../NativeCore/udp.go) · [辅助进程管理](../NativeCore/advanced.go) |
| 策略与控制面 | 全局成员查询和大型手选组使用索引。重载保留在途请求的策略选择，脚本得到独立的组成员和事件数据。连接列表只在锁内复制快照，排序和格式化移到锁外。历史查询按游标跳过未变记录。[路由](../NativeCore/routing.go) · [重载](../NativeCore/runtime.go) · [控制器](../NativeCore/controller.go) · [脚本数据](../NativeCore/script_jobs.go) |
| 订阅、配置库与模块 | 跨进程刷新时校验整批缓存版本，包含离线回退项。文件导出、复制和编辑快照保留相对策略路径的来源以及行内条件。HTTP 重定向后按每份响应的最终 URL 解析相对引用，保留原订阅 URL 供刷新。完整 Surge 配置遇到无法执行的证书固定或客户端证书要求时会报错。[缓存提交](../Sources/OpenSurge/PolicySubscriptionStore.swift) · [快照](../Sources/OpenSurge/ProfileSubscriptions.swift) · [远端引用](../Sources/OpenSurge/RemoteProfileIncludes.swift) · [证书选项](../Sources/OpenSurge/ExternalPolicies.swift) |
| 调试、协议适配与扩展 | Map Local 响应头独立保存。每步正文改写均有大小限制，并修正空串替换、无正文响应和协议升级时的捕获。Snell v6 的 SOCKS 握手可以取消，握手成功后连接可继续传输。损坏的 SOCKS UDP 数据报按包丢弃，透明代理扩展处理重复启动。脚本日志可输出 BigInt 和循环引用的值，输入按块限量读取。[DebugProxy](../DebugProxy/processing.go) · [Snell 适配](../SnellAdapter/server.go) · [SOCKS 流](../Sources/FlowTransport/SOCKSFlow.swift) · [系统扩展](../Sources/OpenSurgeProxyExtension/main.swift) · [脚本运行时](../Sources/ScriptRuntime/main.swift) |
| macOS 界面、CLI 与交付 | 两个面板轮询时复用历史游标，并清除失效的隐藏项。修正无效已存端口、会话切换后的残留状态以及测速超时处理。审计还覆盖 CLI 调用、成品启动、签名与模型检查入口。[面板](../Sources/OpenSurge/Dashboard.swift) · [引擎状态](../Sources/OpenSurge/Engine.swift) · [CLI](../Sources/OpenSurge/CLI.swift) · [打包](../scripts/build.sh) · [模型](../verification/README.md) |

## 实测与验证

- **功能与并发。** Swift 65 项通过。NativeCore 在启用 Xray、ScriptRuntime、Snell helper 和官方 macOS arm64 Snell v6.0.0 的同一次 Go 竞态检测中，205 个命名用例（含子用例）全部通过，零跳过。官方 Snell 互通覆盖 3 种模式的 TCP、UDP 和连接复用，共 9 个叶用例。DebugProxy、SnellAdapter 的竞态检测和三个 Go 模块的 `go vet` 均通过。订阅链路包含 Base64 VLESS/gRPC、Clash 热刷新与离线重启、外部策略回退，以及两级 HTTP 302 后的实际转发。[回环订阅测试](../Tests/OpenSurgeTests/LiveSubscriptionTests.swift)
- **成品与模型。** arm64 ad hoc 成品通过签名、路由 helper 与核心内嵌 SHA/CDHash 核对，以及 9 组冒烟验证。透明代理扩展已独立构建，本轮未激活。TLC 的 18 个模型和 38 个负对照均符合预期。成品核心 SHA-256 为 `a6b06eb2f54ce2a712c359e1bcf7552ee1585b111837a8dc814e5bd077a7a426`。[Audit Preview 应用](<../build/Audit Preview/Open Surge.app>) · [成品冒烟](mac_smoke.py) · [模型检查](../verification/check.py)

| 性能测量 | Performance Preview | Audit Preview |
| --- | ---: | ---: |
| 4,096 个订阅节点，并发 8（首轮 / 长负载，请求/秒） | 10,245 / 11,907 | 18,285 / 18,488 |
| 同组短请求 p95（首轮 / 长负载，ms） | 0.528 / 0.602 | 0.350 / 0.353 |
| 4,096 节点单次路由，中位数（µs / 分配字节） | 135.825 / 240,064 | 0.317 / 128 |
| 8 节点单次路由，中位数（ns） | 548.45 | 309.6 |
| 500 条历史无变化，读取并解析响应（ms / 响应字节） | 3.901 / 262,297 | 0.151 / 54 |

4,096 节点端到端测试使用占位节点，实际路径为 GLOBAL → 手选组 → DIRECT，首轮纯直连为 33,575 请求/秒。新版在两种负载下的并发吞吐分别提升 78.5% 和 55.3%。普通小配置下分别下降 7.3% 和 0.4%。单次路由取六次微基准的中位数。历史查询取六批、每批 30 次的批均值中位数，计时从请求回环控制 API 到读完并解析 JSON。界面渲染在计时区间之外。[基准程序](loopback_bench.go)

千兆限速下，gRPC TLS 下载 / 上传为 **992.7 / 977.9 Mbit/s**，REALITY + Vision 为 **994.3 / 995.2 Mbit/s**，分别达到同场直连的 99.7% / 98.0% 和 99.7% / 99.7%。下载由源站限速，上传由客户端限速，两个方向依次测量。不限速长负载下，两者的下载 / 上传分别为直连的 **29.6% / 36.7%** 和 **24.4% / 41.3%**。相对上一版，gRPC TLS 首轮为 −7.2% / −3.7%，长负载为 +1.3% / −2.2%。REALITY 首轮为 +7.5% / +0.3%，长负载为 +3.1% / +1.5%。

十组性能对照均在单台 Apple M3 Pro 的回环网络运行，177,012 次正式请求全部成功，另有 90 次预热。50,124 次应经过 VLESS 对端的请求（含预热）全部抵达源站，绕过次数为零。复跑 4,096 节点长负载可在仓库根目录执行以下命令，其他场景的参数见原始数据。[测量参数与逐轮结果](code-audit-measurements-2026-12-07.json)

```sh
go run audit/loopback_bench.go -open-only -direct-baseline -interleave-serial \
  -core "$PWD/build/Performance Preview/Open Surge.app/Contents/MacOS/open-surge-core" \
  -compare-core "$PWD/build/Audit Preview/Open Surge.app/Contents/MacOS/open-surge-core" \
  -traffic keepalive-http -selection-nodes 4096 -workers 8 -short 180 -concurrent 1536 \
  -bulk 8 -stream 8 -upload 8 -stream-mib 16
```

## 仍需验证或补齐

- 本节的旧构建中，公网 GEOIP 国家匹配与 IP-ASN 路由缺相应数据库。增强模式的扩展尚未向核心传递原始应用进程身份，按原始进程分流存在实现缺口。扩展激活、系统授权和重启后的流量接管，还需具备匹配 Developer ID 与描述文件的 Mac 实机验收。[规则实现](../NativeCore/routing.go) · [系统扩展部署条件](../NETWORK-DEPLOYMENT.md)
- 订阅验证使用本机样本和参考对端。厂商私有订阅格式、认证流程及公网 CDN 行为仍需对应服务的真实样本。公网延迟、节点拥塞、其他硬件和商业版 Surge 的同场性能也需分别实测。[订阅转换器](../NativeCore/subscription.go) · [性能基准程序](loopback_bench.go)

## Repair Preview 之后的复查

本轮从用户实际使用的入口复查订阅导入和刷新、规则编辑、DNS 解析、调试代理以及 macOS 的 CLI 安装与校验。使用临时配置目录和回环对端复现旧行为。商业版的配置接受性参照为本机 Surge Mac 6.12.0（12900）。

| 路径 | 旧版本的可见结果 | 修复及回归证据 |
| --- | --- | --- |
| 订阅导入与重定向 | 两个别名重定向到同一份可变订阅时，策略组可能引用另一版的节点，导致导入失败。缺少规则的原生多章节配置还可能在导入时丢失 Host 和 MITM 设置，得到一条新生成的 FINAL。 | 在单次展开内固定每个最终 URL 的首份正文，区分查询串。保留原生多章节全文，交给原生校验器报告缺失规则。纯节点订阅仍可生成选择组。[重定向回归](../Tests/OpenSurgeTests/RemoteProfileIncludesTests.swift) · [原生订阅回归](../Tests/OpenSurgeTests/SubscriptionImportTests.swift) |
| DNS 与远程规则集 | 当加密 DNS 的主机名也匹配它要服务的域名后缀时，引导可能等待自身直至超时。规则订阅返回 HTTP 200 的维护页或整份无效规则时，曾经被 REJECT 的域名会改走 DIRECT。 | 回环测试验证默认 DNS、静态地址、独立 Host 和同组独立上游的引导。刷新失败会保留磁盘及内存中的有效规则，仅含注释的合法清单仍可用于清空规则。[DNS 回归](../NativeCore/dns_test.go) · [规则集回归](../NativeCore/ruleset_test.go) |
| HTTP 压缩与续传 | 调试代理会改写客户端的压缩偏好，也会解包完全没有修改的正文。分段下载原本返回 5 字节，经过改写后发出 11 字节，仍标注原来的范围。 | 保留客户端压缩协商、未改正文的编码字节及校验信息。完整正文发生改写时更新表示元数据。206 分段响应及带范围的上传保持原字节。回环覆盖 gzip、Brotli、Zstandard 和多段响应。[HTTP 回归](../DebugProxy/wire_test.go) |
| 配置编辑与 CLI | 编辑引号里含注释分隔符的值时，旧密码的一部分会重新出现在保存的文件中。主程序能校验的配置，用包内的 surge-cli 却会报未知参数或找不到 debug-proxy。点击安装 CLI 还会删除同名工具，甚至同名非空目录。 | 编辑器和解析器共用识别引号的注释逻辑。两个包内命令和外层软链接均调用同一套校验器，支持长短检查参数。用户目录的安装过程保留同名文件、目录和其他软链接，并可重复安装同一版本。[编辑回归](../Tests/OpenSurgeTests/ProfileWorkflowTests.swift) · [成品 CLI 与安装回归](../Tests/OpenSurgeTests/PackagedCLITests.swift) · [原版 CLI 参数](https://manual.nssurge.com/tools/cli.html) |
| CLI 新增规则与热加载 | 子文件展开改变了行号，新规则可能插入主文件的 Host 区。对正在运行的代理加规则，命令可能返回成功，但应用里的规则没有更新，已经选中的订阅节点会返回 502。旧内核拒绝规则后文件中仍留有错误内容。离线时也能把非法 CIDR 写进配置。 | 按声明来源定位 FINAL。若插入需要改变共享文件中已有规则的优先级，返回带来源的诊断。新内核由正在运行的应用执行验证与提交，保留订阅和选中节点。旧内核拒绝后保留旧文件，离线修改通过原生校验后才保存。[CLI 回归](../Tests/OpenSurgeTests/CLITests.swift) · [真实选路和回滚](../Tests/OpenSurgeTests/LiveSubscriptionTests.swift) |

离线或连接旧内核时，两个同时成功返回的 CLI 加规则操作原先可能只留下其中一条。现在两个命令在同一配置目录上串行完成读取、校验、热加载和保存。回归核对两条规则都存在，并在旧内核场景比对最后提交的规则顺序。外部编辑器直接写文件时不参与此锁。旧版运行中的内核无法通过应用提交订阅配置，遇到含外部策略的配置会提示升级或停机编辑。[并发回归](../Tests/OpenSurgeTests/CLITests.swift)

远程订阅快照的新模型穷举了 **349 个可达状态**。对同一目标改用后一次下载的正文，以及合并两个不同查询串，两种负对照均在第三个状态检出反例。该模型覆盖单轮展开内的资源身份和内容一致性。[模型与边界](../verification/README.md)

**成品复验。** 使用本地 ad hoc 签名的 arm64 [Review Preview](<../build/Review Preview/Open Surge.app>) 通过深度签名校验及内嵌核心、路由 helper 身份核对，核心 SHA-256 为 `3e73bb2e97bea910777ad21e92d4ba9667b6b8ddcbe4b898fdab592f03d9e439`。把 22 个配置样例分别交给本机 Surge 6.12.0 和新包内的 surge-cli，两端的退出码及指定诊断均符合既定预期。另以独立的临时用户目录启动 8 个成品 CLI 进程并发添加不同规则，8 条全部各保存一次。提交无效 CIDR 后原文件逐字节保留。[配置兼容用例](check_profiles.py) · [离线签名校验](system_route_bundle.py)

**回归与模型。** 78 个 Swift 测试通过。三个 Go 模块在竞态检测下共通过 355 个命名用例（NativeCore 331、DebugProxy 20、SnellAdapter 4，均含子用例），零跳过，并通过 go vet。真实参考对端包括包内 Xray 和本机原厂 Snell v6 服务端。9 组冒烟检查及 3 组原厂脚本结果对照通过。23 个 TLA+ 模型共穷举 130,833 个不同可达状态（各模型分别计数），75 个负对照均检出指定反例。模型、配置和所列实现文件的 SHA-256 已逐项核对。[机器可读结果](../verification/results.json) · [成品冒烟](mac_smoke.py)

**Review Preview 的功能差距。** GEOIP 可识别 LAN 和 PRIVATE。国家级 GEOIP 与 IP-ASN 缺少查表实现。增强模式只用来源应用标识排除代理自身，转发给核心的 SOCKS 帧未携带原应用身份，因此按原进程分流仍有缺口。系统扩展 Release 构建已通过，系统签名激活和真机转发未验收。本轮订阅互通的样本覆盖公开格式与回环对端，服务商私有登录、实际 CDN 和公网拥塞仍需在对应环境验证。[地理分流](../NativeCore/routing.go) · [扩展转发](../Sources/OpenSurgeProxyExtension/main.swift) · [部署条件](../NETWORK-DEPLOYMENT.md)

### Review Preview 与商业版、直连的同机性能

Apple M3 Pro 上每种场景跑六轮。商业版使用已启用的 Surge Mac 6.12.0 配置，预检确认短请求和 1 MiB 下载的目标都走 DIRECT。Open Surge 使用独立临时核心和 DIRECT 规则。两端的功能开关与日志配置可能不同。

| 新建连接的 HTTP 请求 | Open Surge | Surge Mac 6.12.0 | 无代理直连 |
| --- | ---: | ---: | ---: |
| 串行短请求 p95（ms） | 1.477 | 15.642 | 0.701 |
| 并发 8（请求/秒） | 3,177 | 109 | 6,423 |
| 串行 1 MiB 下载（MiB/s） | 388.85 | 62.17 | 643.60 |

另外测量了经独立 Xray 对端的 16 MiB 传输，源站和客户端分别对下载、上传设置 1,000 Mbit/s 上限。表中速率按下载 / 上传排列，各自对比同轮的无代理直连。

| 通路 | Review Preview（Mbit/s） | 同场直连（Mbit/s） | 达到同场直连 |
| --- | ---: | ---: | ---: |
| VLESS gRPC-TLS | 977.9 / 958.2 | 992.9 / 995.2 | 98.5% / 96.3% |
| VLESS REALITY + Vision | 993.8 / 993.7 | 997.6 / 996.5 | 99.6% / 99.7% |

三组共 4,590 次正式请求和 27 次预热，全部到达源站。预期经 VLESS 对端的 516 次请求全部抵达，绕行次数为零。商业版对照覆盖本机显式 HTTP。VLESS 表覆盖同机限速回环。公网以及相同远端节点条件下的商业版加密吞吐对照仍待实测。[参数、摘要和逐轮数据](review-performance-2026-12-07.json)

## Parity Preview 的地理与原进程分流

国家与 ASN 规则现在使用随包的 2026-12 DB-IP Lite 数据库。成品从默认资源目录加载 IPv4 与 IPv6 数据，按规则计数分别核对国家、ASN 和 `UNKNOWN`。未解析域名上的 `no-resolve` 会跳过查表，显式 `FINAL,策略,dns-failed` 允许在目的地址 DNS 失败后走指定兜底。自定义国家库经过格式、数据库结构及地区字段校验。并发切换校验配置修订号，每次路由决策只读开始时取得的数据库。测试持有已授权的本地路由会话，并在换库后核对会话、脚本授权和规则计数。错误更新后的离线重启使用上次验证通过的版本。DB-IP 与原版的 MaxMind 数据在具体网段上可能不同。[规则回归](../NativeCore/geo_test.go) · [并发切换](../NativeCore/geo_hot_test.go) · [国家库应用集成](../Tests/OpenSurgeTests/LiveSubscriptionTests.swift) · [成品冒烟](mac_smoke.py) · [数据许可](../Resources/GeoIP/NOTICE.txt) · [原版 IP 规则](https://manual.nssurge.com/rules/ip.html)

增强模式通过每次核心启动生成的会话凭据，把 macOS 给出的原应用路径和签名标识传给 TCP、UDP 路由。回环验证使用独立进程的真实 audit token，按原应用路径或签名标识选路，核对了普通显式代理路径的隔离、热切换和重启后的旧凭据拒绝。系统扩展构建号已升至 5。Release 扩展已单独编译。ad hoc 应用包支持显式代理。全系统接管仍需匹配的 Developer ID、宿主与扩展描述文件，以及 macOS 批准后的实机验证。[跨进程回归](../Tests/OpenSurgeTests/EnhancedFlowTests.swift) · [内核验证](../NativeCore/enhanced_flow_test.go) · [签名与部署范围](../NETWORK-DEPLOYMENT.md)

成品通过 83 个 Swift 测试，三个 Go 模块在竞态检测下共通过 398 个命名用例（含子用例），均无跳过。成品与 Surge Mac 6.12.0 的 25 个配置样例均符合预期，成品另通过 13 项冒烟检查和深度签名、内嵌 helper 身份核对。内核 SHA-256 为 `ee529061a8d82dc78db7364629e13a002b9362cf26e641a2d6e78408d4394f3e`。[成品](<../build/Parity Preview/Open Surge.app>) · [CLI 对照脚本](check_profiles.py)

TLC 穷举 25 个有限模型，91 个负对照均出现预期反例。新增的国家库热切换模型覆盖 19,152 个不同状态和 9 个负对照，原应用身份模型覆盖 138 个不同状态和 7 个负对照。已逐项核对报告中记录的模型、配置及实现文件散列。[模型及假设](../verification/README.md) · [机器可读报告](../verification/results.json)

同机回环上测了六种执行顺序。千兆限速、每个方向 18 次 16 MiB 传输，REALITY + Vision 下载为同组直连的 **99.8%**、上传 **99.8%**，gRPC/TLS 分别为 **99.1%** 和 **99.0%**。百分比按各路径六轮吞吐中位数相除，两组各有 258 次应经独立节点的请求，均通过了节点且未绕行。每次新建连接的 HTTP 短请求，新包、无代理直连、本机 Surge 6.12.0 的每轮 p50 中位数分别为 **0.565 / 0.332 / 8.363 ms**。不限速 1 MiB HTTP 下载分别为 **407 / 792 / 66 MiB/s**。原版使用现行配置，公开 CLI 确认测试目标走 DIRECT。该性能测试使用显式代理和回环对端。公网同节点及启用系统扩展后的吞吐仍待实测。[测量参数与六轮数据](parity-performance-2026-12-07.json) · [测试程序](loopback_bench.go)
