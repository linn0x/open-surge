# macOS 网络接入与验证

## UDP 保护

在 Profiles → Modules → UDP protection 选择本机策略。运行中可以直接切换，无需关闭内核或增强模式。内核会关闭新策略禁止的 UDP 连接，保留 TCP 和其他允许的 UDP 连接。切换时仍在拨号的连接也会在接入前复核。界面确认后保存选择，订阅刷新和配置重载会保留选择。若仍使用旧版系统扩展，切换防回退模式时可能需要先更新扩展。独立运行内核时可传入 `-udp-protection rules|strict|guarded`。

| 选项 | 已接管流量的行为 |
| --- | --- |
| Follow rules（默认） | 保留配置分流。在规则模式下，启用 Block QUIC 模块可按规则顺序拒绝识别到的 QUIC。 |
| Block UDP/443 | 在普通分流前拒绝所有发往 443 的 UDP，包括非 QUIC、代理出口和明确直连。其他端口按规则处理。 |
| Prevent direct fallback | UDP 只有命中明确指定 DIRECT 的非 FINAL 规则才可直连。FINAL、策略组选中 DIRECT 和全局直连模式下的隐式直连都会被拒绝。代理连接失败不会改用直连。 |

后两项互斥。防回退模式允许代理转发 UDP/443，也允许订阅中的显式直连规则，需检查宽泛的直连例外。TCP 沿用现有分流。域名缺失时，这些机制无法推断网站归属。若需保护特定网站的 TCP 流量，请另外配置域名代理规则并检查代理组选择。

防回退模式下，若内核异常退出，应用保留已连接的透明代理扩展。扩展仍在接管时，无法建立核心连接的 TCP 和 UDP 流会被关闭。关闭再开启 Enhanced Mode 可恢复连接，关闭期间保护暂停。主动停止、系统扩展自身退出、系统排除流量及独立 DNS 解析不在此保证内。

SOCKS 和 IP Gateway 会检查后续 QUIC 长包头。对已观察到的至少 8 字节连接 ID，内核也会在来源范围内匹配迁移后的短包头，对新端点重新选路。每个跟踪表最多保存 1024 条记录，空闲两分钟过期。未知或轮换的 ID 可能无法识别。验证见 [UDP 路由测试](NativeCore/udp_egress_test.go)、[迁移测试](NativeCore/quic_tracking_test.go) 和 [Z3 有限模型](verification/UDPEgress.smt2)。

## 增强模式

Overview 的 Enhanced Mode 通过 Apple 的透明代理系统扩展接收本机应用的出站 TCP 和 UDP 流，再经回环 SOCKS5 接入当前核心策略。TCP 支持半关闭，UDP 保留每个数据报的目标地址。系统扩展排除回环目的地、容器应用和随包核心进程。Apple 对系统扩展的部署要求见 [TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)，对透明流代理的建议见 [TN3120](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers)。

启用 **Overview → Enhanced Mode → Virtual DNS** 后，系统 DNS 代理向 macOS 为该连接指定的解析器查询。对于可改写的公网应答，它按查询域名和真实地址分配虚拟地址。应用用这个地址建立 TCP 或 UDP 连接时，内核恢复域名供普通域名规则和规则集匹配，IP 规则和代理拨号使用真实地址。共享同一 CDN IP 的两个域名有各自的映射。macOS 同一时间只启用一个 DNS 代理，首次启用时会显示确认。关闭增强模式后，已批准的 DNS 代理转发原始应答。虚拟地址的应答 TTL 最长为 30 秒，应用手上的旧地址可能要等它重新解析后才能连接。可单独关闭 Virtual DNS 以停用该 DNS 配置。[Apple DNS proxy](https://developer.apple.com/documentation/networkextension/nednsproxyprovider) · [Surge 虚拟 DNS 机制](https://manual.nssurge.com/dns/advanced.html)

虚拟 DNS 依赖上游返回可用的公网地址。解析失败、私网地址、DNSSEC 应答和 `always-real-ip` 例外会保留原答复。本机显式 SOCKS5 客户端可将域名交给代理解析（如 `socks5h`），以免先取到仅由增强模式接管的虚拟地址。硬编码 IP、外部加密 DNS 或已有真实地址缓存可以绕过虚拟地址映射。对于这样的 TCP 流，如果 macOS 提供域名，普通域名规则仍可命中。带 `extended-matching` 的域名规则或规则集还可读取 TCP 443 的可见 TLS SNI。[macOS 连接域名](https://developer.apple.com/documentation/networkextension/neappproxyflow/remotehostname)

默认本地构建使用 ad hoc 签名，开关会显示需要 Developer ID 签名。部署方可使用自己的 Developer ID Application 身份以及与下列标识匹配的 Developer ID provisioning profile。

| 项目 | 要求 |
| --- | --- |
| Host | `net.opensurge.mac`，包含 `com.apple.developer.system-extension.install` 及 `app-proxy-provider-systemextension`、`dns-proxy-systemextension` |
| 扩展 | `net.opensurge.mac.proxy-extension`，包含 `app-proxy-provider-systemextension`、`dns-proxy-systemextension`、App Sandbox 及对应 App Group |
| App Group | `<TEAM_ID>.net.opensurge.mac.shared` |

扩展从每个流的 macOS audit token 解析原应用的可执行路径，并读取系统提供的代码签名标识。它通过经会话认证的回环连接把这些字段交给核心。TCP 和 UDP 均支持按路径、文件名或签名标识匹配 `PROCESS-NAME`。路径无法取得时仍可匹配签名标识。会话凭据在核心重启时轮换。普通显式代理连接继续按本机连接进程识别。[扩展实现](Sources/OpenSurgeProxyExtension/main.swift) · [跨进程 TCP/UDP 回归](Tests/OpenSurgeTests/EnhancedFlowTests.swift)

设置 `OPEN_SURGE_SIGN_IDENTITY`、`OPEN_SURGE_TEAM_ID`、`OPEN_SURGE_APP_PROFILE`、`OPEN_SURGE_EXTENSION_PROFILE` 后运行 `scripts/build.sh`。脚本验证 profile 有效期、标识与授权，签署随包 helper、扩展及宿主。通过 Developer ID 发布增强模式时，宿主与嵌套扩展都需要通过 Apple 公证。对最终签名的 DMG 提交公证，等待 Apple 返回 `Accepted`，再用 `xcrun stapler staple` 装订镜像票据。发布前挂载最终 DMG，对镜像中的应用运行以下检查。它验证随包 helper、核心身份、宿主与扩展的团队及公证状态。[Apple 系统扩展发布要求](https://developer.apple.com/videos/play/wwdc2019/702/) · [Apple 公证流程](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)

```sh
# 在构建机上使用已配置的 notarytool 钥匙串配置，DMG 指向最终签名镜像。
xcrun notarytool submit "$DMG" --keychain-profile OpenSurge-Notary --wait
# Apple 返回 Accepted 后再装订并验证。同一份已装订的 DMG 可分发给其他 Mac。
xcrun stapler staple "$DMG"
xcrun stapler validate "$DMG"
spctl --assess --type open --context context:primary-signature --verbose=2 "$DMG"
# 挂载镜像后验证宿主和嵌套系统扩展。
python3 audit/system_route_bundle.py --distribution "/Volumes/Open Surge/Open Surge.app"
```

目标 Mac 应把应用安装到 Applications 目录，并由用户或受管设备策略批准扩展。项目的回环测试覆盖 TCP、UDP 与停止竞态。激活后还需在目标 Mac 核对实际分流和重启恢复。当前接入范围为应用 TCP/UDP 流。原始 ICMP 仍在此范围之外。

## 虚拟 IPv4 网关

从 Overview → Gateway Mode → Manage Gateway → Start Gateway 打开一个私有 Unix 流套接字。将页面显示的路径交给本机虚拟网络前端。套接字位于当前用户独占的临时目录，关闭网关会断开其所有客户端和出站连接。每个方向的帧均为 2 字节大端长度加完整 IPv4 包。链路 MTU 为 1500，每个网关最多四个客户端，每个客户端最多 128 条并行流。

客户端可以在这条链路使用标准 DHCPv4。虚拟路由器是 `192.0.2.1/24`，地址池为 `192.0.2.10–192.0.2.199`。网关保存租约并在 DHCP 应答中提供默认路由器，客户端可另行指定 DNS。数据由 gVisor 衍生的用户态 TCP/IP 栈和 Open Surge 核心承载，规则、策略、流量统计与连接历史均在核心内执行，连接类型显示为 `IP Gateway`。私有链路的报文不会自动来自任何物理接口。[netstack 源码](https://github.com/noisysockets/netstack)

已有经管理员配置的 Darwin utun 可以通过 `open-surge-core packet-bridge -socket <页面中的路径> -utun-fd <继承的描述符>` 接入。调用方须创建并配置接口，传入专用的可读写非标准输入输出描述符。桥接器在 utun 的 4 字节地址族前缀和上述 Unix 帧之间双向转换，支持 IPv4。测试以 datagram socket pair 验证双向帧与取消。本项目未在宿主启用 utun 或设置路由。

## DHCPv4

独立的 DHCP Server 有两个入口。默认的 Isolated Loopback 在 `127.0.0.1` 随机高端口处理真实 DHCP 报文，可在 Test Client 菜单申请、续约和释放。该入口使用独立租约库。LAN Interface 适用于指定本机为 DHCP 服务端的网络，需明确填写物理接口、其现有 IPv4/prefix 和地址池，可选填既有网关、DNS 及应保留的静态地址。后端将 UDP 67 绑定到指定接口，服务启动需要执行账号具备相应权限。其他物理客户端由所发布的路由器实际转发 IP。虚拟网关与 LAN DHCP 仅在显式接好用户拥有的路由接口时构成同一部署。

配置文件的 `[DHCP]` 接受 `min-lease-time`、`default-lease-time`、`max-lease-time`，单位为秒。租约以客户端标识或 MAC 区分，支持续约、释放、过期和 DECLINE 隔离。应答前写入租约文件。物理 DHCP 配置支持直接连接的 Ethernet DHCPv4 客户端。DHCP relay、DHCPv6、自动 ICMP 地址探测与自动配置系统路由仍未实现。

独立运行时可传入如下部署文件。以下地址用于展示字段，部署时需替换为接口已经拥有的地址和指定给本服务的地址池。

```json
{
  "interface": "enX",
  "server": "192.0.2.2/24",
  "first": "192.0.2.20",
  "last": "192.0.2.49",
  "router": "192.0.2.1",
  "dns": ["192.0.2.53"],
  "reserved": ["192.0.2.42"],
  "lease": {"min-lease-time": 600, "default-lease-time": 3600, "max-lease-time": 86400}
}
```

`open-surge-core dhcp-serve -config plan.json -check` 离线校验参数。用于已授权的目标设备时，`open-surge-core dhcp-serve -config plan.json -state-dir <已有私有目录>` 在前台运行，收到终止信号后关闭。本项目的验证范围包括虚拟客户端两端的数据包、回环 UDP、持久化/恢复、错误报文、接口地址计划和回包目的地址。真实 DHCP 广播、实际接口绑定与真实路由部署仍需在专用设备上确认。

## 当前 Mac 上的选定主机分流

在 Overview → Enhanced Mode → Selected Hosts 中启动核心，填写 1 至 32 个 IPv4 主机地址，选择活动的 Wi-Fi/以太网接口及固定出口后点 **Authorize and Start**。macOS 的管理员授权窗口会列出目的地址、接口和出口。当前构建使用 ad hoc 签名即可提供这个入口，每次启动由管理员明确授权。**Stop** 结束会话，核心退出、配置重载、helper 中断或控制连接断开也会触发清理。

该入口只为选定地址添加新的 IPv4 `/32` 主机路由。若已有相冲突的路由，整批设置会失败并撤销。每个会话拥有临时 utun，点对点源地址从无冲突的 `198.18.0.0/16` 范围选取。关闭描述符后由 Darwin 分离对应接口、清理该接口的路由，helper 会等待系统确认接口已消失。宿主默认路由、系统代理、DHCP 和 DNS 的配置仍由现有网络服务管理。[Apple utun 实现](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/net/if_utun.c) · [Apple IPv4 路由清理](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/in_rmx.c)

选择 DIRECT 时，用户态核心通过 `IP_BOUND_IF` 将 TCP/UDP 出口套接字固定到所选物理接口。也可选择现有配置中以数字 IPv4 为服务器地址、没有代理链的 HTTP、HTTPS 或 SOCKS5 节点。HTTP 系列支持 TCP，SOCKS5 的 UDP 依赖节点启用 UDP relay 并返回数字 IPv4 中继。路由器自身、回环地址与本机地址不能作为接管目标。节点的连接地址及 UDP 中继不能落入目标集合。物理接口失效时连接失败。每个方向均核对受管主机和 utun 源地址，只传递没有 IPv4 options、没有分片的 TCP/UDP 包。依赖大 UDP 分片、IPv6、ICMP 或全局默认路由的应用超出这个入口的范围。本入口使用固定出口，转接路径独立于 HTTP Capture、MITM 和用户脚本。

管理员 helper 是单独的原生程序。运行中的宿主从自己的只读 Mach-O 段读取构建时固定的 helper SHA-256 和两个可执行文件的 CodeDirectory 哈希。授权后由系统工具在 root 独占的目录创建一次性副本，校验摘要和代码签名后才执行。核心核验连接对端的 root UID 与 helper CodeDirectory 哈希。helper 核验核心 UID、PID、进程启动时刻和 CodeDirectory 哈希，再用随机挑战与会话公钥核对目的集合、物理接口、固定出口及会话标识。接口和路由操作发生在握手完成之后。信任前提是用户启动了自己信任的本地构建。身份数据缺失的普通 `swift build` 产物无法发起此项授权。

`python3 audit/system_route_bundle.py` 可离线复核成品签名、宿主内嵌哈希、随包二进制与计划解析。`route-helper -check -hosts 203.0.113.8 -egress en0` 只解析计划。虚拟接口、真实 Unix 对端身份和回环 TCP/UDP 用例已验证安装部分失败、并发启停、旧会话撤销、固定出口及双向数据包范围。系统授权窗口的实际批准、物理接口分流、内核卸载行为及断网恢复仍需在获准的专用 Mac 上实测。
