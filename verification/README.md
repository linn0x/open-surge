# Open Surge 0.4 状态转移与并发验证

使用 TLC 2.19 对 27 个 TLA+ 有限模型执行广度优先穷举。下表记录每个子系统的不同可达状态数和搜索深度。增强模式 DNS 模型覆盖域名共享同一真实地址、客户端缓存、核心重启和连接到达的交错。

| 模型 | 边界与交错事件 | 已检查性质 | 不同可达状态 | 最大深度 |
| --- | --- | --- | ---: | ---: |
| [国家 GeoIP 库热切换](GeoCountrySwitch.tla) | 两个下载、一次配置重载、两个可重叠的路由请求、一条连接及一个字节的累计流量 | 同一修订最多提交一次，过期或失败保留当前库；请求开始时固定库，单独换库保留活动连接和计数 | 19,152 | 13 |
| [远程订阅引用](RemoteIncludeSnapshot.tla) | 两个仅查询串不同的最终 URL、三个重定向别名、每个响应两种修订、连续至多三次读取 | 同一次展开中，每个最终 URL 的各次读取均使用首次取得的内容；不同查询串保持独立 | 349 | 4 |
| [订阅批量发布](SubscriptionPublish.tla) | 批内两个订阅、一个无关订阅；下载、缓存复用、离线回退和另一发布者交错 | 每个候选的修订号都须有效；共用进行中的下载时，调用方读到的缓存修订号须与下载启动时相同；发生冲突时保留整份旧清单 | 12,840 | 10 |
| [HTTP/1 上游连接复用](HTTPOriginLease.tla) | 同一客户端连续两个请求，三个复用键各取两值，旧请求延迟关闭，一次读操作 | 每次采用该请求的路由；复用前匹配配置代、authority 和路由地址；旧句柄关闭不干扰新流，归档计入已接纳的读取 | 370 | 8 |
| [SOCKS5 UDP 转发](UDPAssociation.tla) | 单目的地、单代会话、容量 8 的等待队列和 11 个依次到达的数据报 | 本地成功写入保持接收顺序；队满丢新；控制连接取消后可以打断阻塞写，并在公平调度下完成清理 | 3,852 | 40 |
| [高级代理共享会话](AdvancedPeerLifecycle.tla) | 两个策略名、三个会话对象，另设同一 QUIC 节点的两个拨号请求 | 回收 helper 时其他节点可借用；退役等待已登记的回收；单节点最多一个底层开流操作，取消可退出等待，迟到的连接会被释放 | 37,340 | 20 |
| [域名规则顺序](DomainRuleOrder.tla) | 一个连续规则段的三个索引槽、四种谓词和四类查询；包含重复项、嵌套后缀、精确命中与未命中 | 索引返回的规则位置与逐条扫描一致；故意让相同谓词的后项覆盖前项可检出反例 | 256 | 4 |
| [系统主机路由](SystemRoutes.tla) | 两个目标，授权、安装、撤销与外部路由替换可交错 | 成功授权后才进入设置，不覆盖外部路由，部分安装可恢复，撤销后不再新增主机路由 | 100 | 10 |
| [Ponte 桥接](PonteBridge.md) | 固定监听器、两个配置槽、独立调试器及远端连接 | 只发布有效配置，远端桥接失败不会改走 DIRECT | 2,210 | 9 |
| [原生脚本执行](NativeScript.md) | 双引擎、子进程回收、配置更替与停止 | 在当前配置代发布结果，已停止的任务释放执行名额 | 2,824 | 10 |
| [原生脚本存储](NativeStore.tla) | 单次事务、并发键写入、重载和停止 | 已读和待写键仍匹配才提交，保留不相关键，持久化与内存同步发布 | 7,776 | 11 |
| [脚本网络回调](ScriptCallbacks.md) | 三个操作、两个名额、取消、回调排队和调用 | 控制并发数，取消后停止派发，在公平调度下清空待处理请求 | 154 | 11 |
| [内核生命周期](CoreLifecycle.tla) | 两个客户端，每个客户端各有一次读和写；两个监听器、一次热重载。拨号、I/O 完成、关闭、归档与停机可交错 | 监听就绪才接单、关闭后不登记新流、连接固定配置代、最终记录含全部已完成字节、在公平调度假设下停机可排空 | 25,264 | 23 |
| [HTTP/2 连接池](H2Pool.md) | 两个底层连接、三个客户端、每连接两个流和两个定时器标识。TLS 握手完成、复用、退役及延迟回调可交错 | 引用计数和流数上限、退役后禁止分配、旧定时器不得回收新空闲周期、公平完成后最终排空 | 2,096 | 18 |
| [规则快照](RuleSnapshot.md) | 两代配置、两个规则资源、两种手选出口。一次路由求值可与两个刷新任务、重载及停机交错 | 每次决策固定规则视图及策略、并发发布保留两方更新、解析失败保留有效快照、退休配置禁止发布 | 14,262 | 18 |
| [配置切换](ProfileSwitch.tla) | 单个 GUI 写者、两个配置名、两个修订、两个并发下载；校验、内核确认、文件提交、应答丢失和停启可交错 | GUI 与已提交文件一致、内核只处于允许的过渡状态、每份配置的下载有唯一所有者、过期回包无法改变新会话 | 3,904 | 13 |
| [脚本生命周期](ScriptJobs.md) | 三个任务竞争两个执行位，期间允许重载、任务结束与关闭 | 旧代写入受阻、存储发布一致、关闭后禁止接单，公平结束后排空 | 780 | 12 |
| [增强模式 DNS 映射](EnhancedDNS.tla) | 两个域名共享真实地址，两个虚拟地址可供分配，客户端可持有旧答复 | 只有接管连接存活时才发出虚拟应答，重启后保留地址隔离期，缓存未过期的地址只能还原到原域名或被拒绝 | 600 | 11 |
| [增强模式原应用身份](EnhancedAttribution.tla) | 两次核心启动，每次至多两个控制连接，两个 UDP 源端口，三种原应用身份可用性 | 私有协商限回环且需启用，扩展先校验核心身份，核心再校验绑定本连接及原应用的应答。只有当前关联的标签可以固定 UDP 来源，后续包保持端口归属。缺失的身份保持未知 | 138 | 8 |
| [增强模式 flow](EnhancedFlow.tla) | 两个激活回调与两个 flow，系统设置完成、半关闭、停止和回收可交错 | 过期激活回调无效、停止封住准入、底层资源至多关闭一次 | 252 | 13 |
| [DHCP 租约](DHCPLease.tla) | 竞争地址的两个客户端，分配、确认、释放、地址冲突、超时与重启 | 不重复占用、不抢租、冲突退避、已发租约与持久数据一致 | 56 | 7 |
| [虚拟网关与封包](PacketGateway.tla) | 一个代表性的虚拟客户端、TCP/UDP 两类任务、两个并发包写者 | 监听与任务准入封闭、关闭等待任务、帧前缀和负载保持配对 | 168 | 12 |
| [Snell 复用](SnellWorker.md) | 四条流、两个物理套接字与两种底层承载 | 活跃流保留 helper、退役排空、过期计时器无效、底层承载保持一致 | 2,438 | 10 |
| [设备隧道准入](DeviceAdmission.md) | 三个连接与三代配置，握手验证后可发生拨号、换代或停机 | 发布前再次验证配置身份，过期验证无法授权新隧道 | 11,286 | 16 |
| [Smart 故障恢复](SmartRecovery.tla) | 单节点、单站点与探测事件 | 冷却有界、成功重置、站点故障隔离 | 584 | 27 |
| [Smart 反馈](SmartAndModules.md) | 站点绑定与并发的连接反馈 | 旧绑定的失败或延迟样本不能覆盖新绑定 | 1,499 | 15 |
| [模块事务](ModuleOverlay.tla) | 两个编辑者并发打开模块列表、验证并切换 | 过期编辑被拒，已提交模块与可见配置一致 | 757 | 19 |

## 实现与验证如何对应

- 国家库模型允许两个下载持有同一修订号，在校验期间穿插另一次发布或完整配置重载。每个路由请求从首次查表到后续查表始终持有同一份国家库，后到请求可见已经提交的新库。模型假设内核锁内的修订比较与发布是原子的，文件校验及取消检查用一个布尔结果表示。真实数据库的解析、Swift 缓存落盘和进程退出后的恢复需分别验证。[发布实现](../NativeCore/geo.go) · [路由读取](../NativeCore/routing.go) · [热切换回归](../NativeCore/geo_hot_test.go)
- 增强模式身份模型以核心启动代和控制连接序号表示两端随机数绑定的会话。它允许来自其他会话的证明、与已签身份不同的声明、错误的 UDP 标签和端口出现在任意相应步骤。7 个负对照分别省略关键校验或把未知身份误填为中继进程，在 2–6 个状态内检出指定反例。模型假设系统提供的原应用元数据和宿主传递密钥的路径可信，随机数新鲜且 HMAC 具有所需的认证性质。模型检验的是绑定和归属的状态转换，Apple 元数据采集、加密库实现、实际系统扩展激活及在真实网络上的性能需分别验证。[Swift 实现](../Sources/FlowTransport/SOCKSFlow.swift) · [内核握手](../NativeCore/enhanced_flow.go) · [TCP、UDP、热加载回归](../NativeCore/enhanced_flow_test.go)
- 远程引用模型允许同一文件的两个别名返回不同修订。移除按最终 URL 复用内容的步骤，或把不同查询串归到同一缓存项，两种改动都会在第三个状态违反快照一致性。Swift 测试用同一份远端文件的节点和策略组交叉引用，另外覆盖查询串产生的独立资源。模型只考察一次展开，下载失败、重定向协议限制、跨轮刷新和递归上限由实现回归单独验证。[展开实现](../Sources/OpenSurge/RemoteProfileIncludes.swift) · [回归测试](../Tests/OpenSurgeTests/RemoteProfileIncludesTests.swift)
- 订阅模型比对每个 URL 捕获的修订号，允许另一发布者在校验前提交，也允许另一调用者先提交同一下载。下载尚未结束时，若另一发布者更新缓存，后来的请求须按新修订另行下载。移除共享下载的版本条件后，TLC 在 9 个状态内检出旧节点覆盖新清单。Swift 在目录锁内校验全部候选，最后原子替换索引。模型假设锁和文件替换满足操作系统接口，每个 URL 最多经历一次竞争发布。下载内容解析、磁盘损坏和断电恢复另需实测。[实现](../Sources/OpenSurge/PolicySubscriptionStore.swift) · [并发发布回归](../Tests/OpenSurgeTests/PolicySubscriptionStoreTests.swift)
- HTTP/1 模型从第一个 DIRECT 请求归还连接开始，对第二个请求考察可复用 DIRECT、专用连接和 REJECT。Go 测试枚举三个复用键的八种组合，另用真实 HTTP 请求切换策略、热重载并关闭旧流句柄。读取用一个成功字节表示，自动重试、多客户端和内核网络调度超出该模型范围。[复用实现](../NativeCore/http_reuse.go) · [实现回归](../NativeCore/http_reuse_test.go)
- UDP 模型区分等待队列、已取出的首批数据和接收循环的直接写入。取消路径假设调度器最终执行已就绪的回调、已取消的拨号能返回、关闭套接字能唤醒阻塞 I/O。顺序性质针对本机上游套接字成功写入；远端到包、丢包和重排由网络决定。[实现](../NativeCore/udp.go) · [阻塞写回归](../NativeCore/udp_test.go)
- 共享会话模型把持锁摘除条目与锁外清理拆为两个动作，允许子进程一直未退出。对同一 QUIC 节点还检查了两个调用者排队、取消和移交连接的顺序。底层建连可以一直等待，已取消的调用者仍可退出；如果建连随后成功，后台任务负责关闭逻辑流并归还借用。进程启动、LRU 排名和具体的超时毫秒数超出模型范围。实际回归让本机 TUIC 对端收到首包后停止回复，16 个调用者均在取消后 1 秒内返回，物理拨号共 1 次。[实现](../NativeCore/advanced.go) · [共享会话回归](../NativeCore/advanced_test.go)
- 内核用同一把注册表锁串行化拨号准入和停止接单。停机先取消未完成的拨号，再等待它们退出。每次读写完成时，连接及全局字节计数在同一个临界区提交。归档先封住连接的 I/O 入口、关闭底层套接字并等待已经进入的读写完成，最后记录流量。重复 Close 通过 sync.Once 汇合。在真实实现的回归中，假连接已经收到了两个字节，但故意推迟返回，四个并发关闭调用最终只产生一条含这两个字节的记录。另一个用例让 HTTP 上游接收连接但迟迟不答复，测试停机可取消握手。[实现](../NativeCore/runtime.go) · [回归](../NativeCore/lifecycle_test.go)
- HTTP/2 连接建立前后均检查连接池的退役状态。回收时核对定时器身份，保留重用后的连接。规则匹配在单个请求内读取一份不可变快照。Go 测试强制握手、超时回调以及 DNS 阻塞时的刷新发生在这些边界上。[连接池测试](../NativeCore/h2_test.go) · [路由快照测试](../NativeCore/ruleset_test.go)
- Swift 等待内核确认后提交活动配置。遇到确认丢失或确认后的持久化失败，会停止状态不确定的内核并保留旧的有效配置。下载回调核对会话及下载标识。Swift 回归通过真实内核验证热更新、旧下载迟到和提交失败。[实现](../Sources/OpenSurge/Engine.swift) · [回归](../Tests/OpenSurgeTests/LiveProfileTests.swift)

## 复现

在项目根目录运行。模型需要 Java 和 TLC，安装后可以使用 tlc 命令，或者把 TLA2TOOLS_JAR 设为本机 tla2tools.jar 的路径。每次检查都在独立临时目录生成状态图和解包 TLC 标准模块，可以同时运行多个检查。

```sh
python3 verification/check.py --report verification/results.json
(cd NativeCore && go vet ./... && go test -race -shuffle=on -count=5 ./...)
bash scripts/build.sh
OPENSURGE_TEST_HELPERS="$PWD/build/Open Surge.app/Contents/MacOS" swift test
OPEN_SURGE_REFERENCE_CLI="/Applications/Surge.app/Contents/Applications/surge-cli" python3 audit/mac_smoke.py
python3 audit/system_route_bundle.py
python3 audit/check_profiles.py
python3 audit/check_profiles.py --cli 'build/Open Surge.app/Contents/MacOS/OpenSurge'
```

机器可读结果保存模型、配置及对应实现文件的 SHA-256、搜索深度和状态数。97 个负对照各自只改动一个模型临时副本，报告保留改动文本和反例动作序列。脚本要求 TLC 穷尽各正向模型，并要求每个负对照违反它指定的性质。[机器可读结果](results.json) · [检查脚本](check.py)

例如，将 UDP 套接字的发布时间提前到拨号成功时，TLC 在 8 个状态内找到反例。第一个包仍在等待队列，第二个包先走直接写入，随后第一个包才写完。另一个 8 状态反例发生在订阅刷新中，两个候选已经捕获，另一发布者更新了其中一个；跳过离线候选的修订校验会使旧版本通过整批提交。

## 实际程序回归

并发回归另外让一次下载暂停，等待另一个发布者更新缓存，再从第一个发布者发起第二次刷新。旧实现把第一次下载的节点写回磁盘，修复后会取得新节点，连续 10 次通过。策略组共用订阅地址的用例覆盖一组关闭刷新、另一组要求立即刷新以及两组均关闭的场景。订阅转换器还检查 JSON 中以两个 UTF-16 转义表示的国旗与 emoji，以及 sing-box 用数组指定的传输协议，覆盖保留密码中的字面反斜杠和拒绝无法落实的 UDP-only 限制。[订阅缓存回归](../Tests/OpenSurgeTests/PolicySubscriptionStoreTests.swift) · [格式回归](../NativeCore/subscription_test.go)

2026-12-07 修复后全量复跑通过了 NativeCore 的 126 个 Go 顶层测试（计入子测试共 323 个，开启竞态检测）和 67 个 Swift 测试，命名用例零跳过。Swift 中的 9 个订阅存储用例覆盖其他发布者抢先提交、共享下载、缓存复用、离线回退和整批拒绝。此次使用本机 Repair Preview 应用的 helper 和原厂 Snell v6.0.0 回环服务端，修复版另通过 9 组端到端冒烟检查和签名校验。[Go 用例](../NativeCore/advanced_test.go) · [Swift 用例](../Tests/OpenSurgeTests/PolicySubscriptionStoreTests.swift) · [修复前的成品审计记录](../audit/code-audit-2026-12-07.md)

后续 Review Preview 全量复验通过 78 个 Swift 测试和 355 个 Go 命名用例（原生核心 331、调试代理 20、Snell 适配器 4，含子用例），均无跳过。新包的 CLI 在 8 个独立进程同时编辑时保留全部新增规则；真实回环订阅用例验证了活动规则的提交、内核拒绝后的回滚与原选中节点继续转发。[本轮审计及实测范围](../audit/code-audit-2026-12-07.md)

VLESS 配置一致性另外枚举 46 组参数，每组分别以分享 URI 和 Clash YAML 导入，共 92 个输入。用例逐字段比对预期的 Xray 出站，包括 gRPC 服务名、authority、多路模式、TLS 证书固定、REALITY 公钥和 Vision flow。设置下列应用目录后，用例还会将全部 92 行交给打包的 Swift 解析器和核心校验，再核对最终配置。Xray 回环测试另外运行了七种传输组合，包括 VLESS gRPC、gRPC + REALITY 和 REALITY + Vision，七种均完成转发。Swift 另有四个端到端订阅用例，覆盖 Base64 VLESS/gRPC 转发、Clash 刷新与离线重启、重定向和外部策略订阅。[一致性测试](../NativeCore/subscription_conformance_test.go) · [回环互通测试](../NativeCore/xray_peer_test.go) · [订阅端到端测试](../Tests/OpenSurgeTests/LiveSubscriptionTests.swift)

```sh
helpers="$PWD/build/Open Surge.app/Contents/MacOS"
(cd NativeCore && OPENSURGE_TEST_HELPERS="$helpers" OPEN_SURGE_XRAY="$helpers/xray" \
  OPEN_SURGE_TEST_CORE="$helpers/open-surge-core" go test -race -count=1 \
  -run '^(TestSubscriptionVLESSConformance|TestXrayPeerInterop)$' .)
OPENSURGE_TEST_HELPERS="$helpers" swift test --filter LiveSubscriptionTests
```

系统路由的 TCP/UDP 和回滚交错通过临时测试端点验证。本轮没有执行管理员路由安装、激活 Apple Network Extension 或连接一台真实的远端 Ponte 设备。[系统部署范围](../NETWORK-DEPLOYMENT.md) · [Ponte 原厂与回环测试范围](../audit/snell-device-interop.md)

## 成品性能与运行状态

在 macOS 回环下通过隔离的成品内核、规则 `MATCH,DIRECT` 和独立 HTTP 源站，6 个并发客户端分 4 批完成 4,000 个新连接请求。每次校验 200 状态和完整正文，每批结束后等待 250 毫秒再通过控制 API 取数。4 次采样的活动连接均为 0，历史记录均为上限 500 条。内核 RSS 从首次启动的 18.55 MiB 到第 1,000 次后的 26.38 MiB，第 4,000 次后的 27.59 MiB，再空闲 2 秒为 27.70 MiB。该短测覆盖连接回收；长期内存和整机增强模式仍待测量。[回环延迟与吞吐](../audit/loopback-performance.md)

对一个包含 10,000 条交替使用 DOMAIN / DOMAIN-SUFFIX 的独立配置，成品源码中的完整规则决策微基准在优化前后各测 3 轮。中位数如下，单位为微秒，均不包含网络 I/O。

| 查找位置 | 原先逐条扫描 | 本次规则索引 |
| --- | ---: | ---: |
| 第一条 | 0.205 | 0.205 |
| 最后一条后缀 | 349.38 | 0.337 |
| 未命中，进入最后的兜底规则 | 335.00 | 0.274 |

连续至少 16 个精确域名或后缀时启用索引，首条仍按原路径检查。跨非域名规则时保持原执行顺序。测试还逐例比较了原始规则号、策略、决策链和原始匹配内容，[回归和微基准](../NativeCore/domain_run_test.go) 可用 `go test -run TestDomainRunMatchesLinearOrder -bench BenchmarkDomainRuleDecision` 在 NativeCore 下复跑。[macOS 进程识别实测](../audit/process-lookup.md)

### 早期专用上游路径的 HTTP 短请求尾延迟

这组历史测量针对每个普通 HTTP 代理请求独占上游传输对象的版本，响应复制使用可回收的 32 KiB 缓冲区。双客户端回归以不同 User-Agent 同时请求相同目标，断开其中一个时仅其尚未完成的拨号收到取消。当前版本允许部分 DIRECT 请求在同一入站连接上复用上游，仍为每个请求求值路由。[实现](../NativeCore/transport.go) · [回归](../NativeCore/transport_test.go)

每轮 200 个新连接、三轮采样的 Go 基准中，每个短请求的分配量中位数从 78,286 B 降至 46,835 B。该指标包括同一测试进程中的客户端、源站和代理。独立进程成品的尾延迟由长压测单独测量。[成品数据与测试条件](../audit/loopback-performance.md)

## 结论适用条件

TLC 的结果针对上述有限模型与列出的性质。内核排空依赖调度器最终让可运行的 goroutine 执行、底层 Close 最终唤醒 I/O，以及拨号响应取消。ProfileSwitch 假定单个本地应用写入活动配置。SubscriptionPublish 允许多个订阅发布者竞争，假设它们遵守目录锁且索引替换具有原子可见性。磁盘断电持久性、多个进程同时编辑同一活动配置、第三方协议实现的全部行为、OS 网络栈和任意规模并发均超出模型覆盖。真实竞态测试覆盖运行到的代码路径。启用 macOS 系统扩展后的真实流量、物理 LAN、原厂 Ponte 云服务与 UI 像素一致性仍须在对应环境验收。
