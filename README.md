# Open Surge for Mac

Open Surge 0.4.1 是原生 macOS 网络工具，界面以 Surge Mac 6.12.0（12900）为参照。SwiftUI 和 AppKit 提供桌面界面，随包的 open-surge-core 从本仓库 Go 源码编译，独立负责代理入口、规则求值、策略选择、连接管理和控制 API。加密协议复用各自的协议库。显式代理和自管网络功能可独立运行。使用原厂 Ponte 云端身份时需要本机运行已配对的原版 Surge。

## 许可证

Open Surge 的自有代码（包括 v0.4.1）按 [GNU GPL 第 3 版或任何后续版本](LICENSE)（`GPL-3.0-or-later`）授权，不提供担保。第三方组件和数据保留各自的许可证与版权声明，详见 [NOTICE](NOTICE)。可在 [Releases](https://github.com/linn0x/open-surge/releases) 下载对应版本的源码及构建脚本。

## 打开与试用

在 [GitHub Releases](https://github.com/linn0x/open-surge/releases/latest) 下载 Apple Silicon 版 DMG，要求 macOS 14 或更高版本。将 Open Surge 拖入「应用程序」后再打开。Open Surge 是独立项目，与 Surge 官方无隶属关系。

从 0.4.1 起，官方签名发行版使用 Sparkle 自动检查和下载更新。可在菜单栏使用 **Check for Updates…** 手动检查，或用 **Automatic Updates** 切换自动更新。旧版本请先手动安装一次。更新重启会中断当前连接。

自行运行 `scripts/build.sh` 时默认输出到 `build/Open Surge.app`。在 **Overview → HTTP & SOCKS5 Proxy** 启动本机代理，默认地址为 `127.0.0.1:16152`。在 **More** 可以修改停止状态的监听端口。在 **Rule** 添加、编辑、排序、启停规则和查看命中次数。在 **Policy** 切换出站模式或手选策略。在 **Dashboard** 查看活动连接，在 **Capture → Connections** 查看最近的路由决定。

**System Proxy** 的 Developer ID 发行版使用 macOS 管理的后台辅助程序。首次使用时如系统要求，在「系统设置 → 通用 → 登录项与扩展」中允许 Open Surge。获准后，辅助程序负责开关本地代理和恢复原设置。旧版本已开启的系统代理首次恢复时仍可能需要管理员授权。

## HTTP 调试

在 **Capture → HTTP Capture** 打开 **HTTP Debug Proxy**，把需要调试的客户端指向页面显示的地址，默认是 `127.0.0.1:16153`。调试端口经主代理转发请求。抓取表格显示方法、URL、状态、部分响应头和文本响应前 8 KiB，最多保存最近 250 条，数据保存在应用进程内存中。

**Decrypt** 可导出此安装独有的公共 CA 证书。`[MITM]` 的 `hostname` 接受精确域名，HTTPS 解密需要调试客户端信任该证书。其他域名使用 CONNECT 透传。更改 HTTP 调试配置时先停止调试监听器，保存配置后重新启动。

**Rewrite** 支持 URL 透明改写、302、307、拒绝；请求及响应头的增删、替换、正则替换；未压缩 UTF-8 请求或响应正文的正则替换；Map Local 的 text/base64 静态响应。正则由 Go RE2 执行。下面的本地映射可直接用于试验。

```ini
[Map Local]
^http://fixture\.example/test data-type=text data="hello from Open Surge" status-code=200
```

在现有配置后加入这一段并启动调试监听器，再执行 `curl --noproxy '' -x http://127.0.0.1:16153 http://fixture.example/test`。映射在本地返回响应，无需访问远端站点。

## 配置与控制

默认配置保存在当前用户的 Application Support/Open Surge 目录。**More → Edit Profile** 支持导入、编辑、导出和保存。保存时检查路由引擎及调试规则；路由规则可热更新。**Profiles** 可创建、复制、导入、切换多份配置，也可从订阅 URL 导入和刷新。刷新失败保留当前有效配置。本地分段配置支持 `#!include`、嵌套相对路径和子文件错误行号。导入为独立副本时，界面会说明将把分段展开成快照。原有链接配置按来源图加载。带 CRLF 的文本在编辑时转换为 LF。

### 导入订阅

在 **Profiles → ＋ → Import Subscription URL…** 粘贴服务商的 HTTP 或 HTTPS 链接，然后点 **Download & Use**。**Import from File…** 和 **Import from Clipboard…** 接受本地文件或粘贴的节点列表。远程订阅保留来源，可在 Profiles 中使用 **Refresh Now** 手动更新。

- Surge 完整配置保留规则与策略组。支持分段配置、裸节点列表，以及策略组中引用本地文件或远程地址的 `policy-path`。远程资源按 `update-interval` 更新，默认 86400 秒。已验证的节点缓存可在离线时继续使用。
- Clash/Mihomo YAML、sing-box 和 Xray/V2Ray JSON、SIP008、明文或 Base64 节点分享链接会转换为原生节点，并放入供选择的策略组。第三方完整配置导入其节点，原客户端的 DNS、路由和监听设置不随节点迁移。
- VMess 节点可用 `vmess-aead=true` 选择 AEAD 握手，用 `vmess-aead=false` 选择传统握手。Xray 扩展传输只支持 AEAD。为兼容旧版保存的节点，Open Surge 在省略此字段且 alter ID 为零时使用 AEAD，alter ID 为正数时使用传统握手。Surge 的原生缺省值为 `false`。跨客户端共享配置时可显式填写该字段。[Surge VMess 参数](https://manual.nssurge.com/policies/vmess.html)
- `tfo=true` 在 macOS 上为到代理服务器的 TCP 连接请求 TCP Fast Open。是否能在握手时发送首包取决于系统和对端。多个候选地址需要竞速建连时使用普通 TCP。使用代理链时，可在本机直接连接的节点上配置此项。
- VLESS 支持 TCP + REALITY，可启用 XTLS Vision。VLESS、VMess、Trojan 支持 gRPC，VLESS 也支持 gRPC + REALITY、HTTPUpgrade 和基本 XHTTP（含 REALITY）。XHTTP 支持 path、host、headers 和 mode；HTTP/3、拆分下载与高级扩展参数会被拒绝。订阅中的服务名、authority、multiMode、TLS 指纹、REALITY 公钥和 short ID 会传递给随包的 Xray-core。选择相应节点时按需启动，无需另行安装。常规 TLS 使用系统信任或订阅指定的叶证书 SHA-256 指纹。Xray 路径会拒绝要求跳过证书验证的配置。
- 在 Profiles 的 **Import and configuration notices** 查看跳过的项目。只含不受支持节点的订阅会报错，更新失败保留原配置。协议和传输支持范围见下表。

| 功能 | 当前范围 |
| --- | --- |
| 流量入口 | 本机 HTTP、CONNECT 和 SOCKS5，含 TCP 半关闭与 UDP ASSOCIATE。Port Forwarding 可按配置转发到指定地址，并选择出口策略。 |
| 路由 | 域名、通配、HTTP URL 和 User-Agent、IP/CIDR、GEOIP 国家、IP-ASN、进程、监听及源/目标端口、协议、逻辑组合、内联及外部规则集、域名集和 FINAL。规则脚本可读取请求字段、按需解析 DNS 并用 `$done({matched:true})` 返回决策。 |
| 策略 | DIRECT、REJECT、手选、测速、回退、负载均衡与 Smart Group。Smart 按站点记录延迟与失败，并在故障后重选。支持嵌套、策略链、持久化手选、实时命中计数。 |
| 协议 | HTTP(S)、H2 CONNECT、SOCKS5/TLS、SS、Trojan、VMess、VLESS、AnyTLS、Hysteria 2、TUIC v4/v5、Snell v1–v6 和 SSH。Hysteria 2 支持用 `port-hopping` 指定多个端口或范围，用 `port-hopping-interval` 指定切换间隔（秒）。Snell v4–v6 使用随包的独立 GPL 适配器。每种协议的传输组合、复用和扩展参数支持程度不同。SSH 支持密码或 Keystore 私钥，并检查显式主机公钥或本机 known_hosts。 |
| DNS | 系统、UDP、TCP、DoT、DoH、DoH3、DoQ，以及域名映射。加密 DNS 可用单独的明文上游引导解析。 |
| Activity 和 Dashboard | 真实活动连接与最近连接、进程路径、命中规则、流量、速率、延迟测试和连接终止。按小时记录本地总流量，在应用运行时采样。Dashboard 也可使用对端 HTTP API 查看和终止远程连接。 |
| 自动化 | 菜单栏、CLI 和 stdio MCP，支持只读 MCP 配置、连接筛选分页和完整控制。回环 HTTP API 实现 outbound、global、policies、policy_groups/select、requests/active、recent、kill 路径。 |

应用随包提供 DB-IP Lite 2026-12 国家和 ASN 数据库。断网首次启动即可按 IPv4、IPv6 地址匹配，例如 `GEOIP,US,DIRECT`、`IP-ASN,13335,DIRECT,no-resolve`。两类规则均可用 `UNKNOWN` 匹配已取得 IP、但库中没有记录的请求。目的域名解析失败时，可用 `FINAL,策略,dns-failed` 选择兜底出口。国家库默认按月检查新版，也可在 **More → Update GeoIP** 手动刷新。在 `[General]` 中设置 `geoip-maxmind-url` 可指定自己的国家库，支持原始 MMDB、gzip 和含 `GeoLite2-Country.mmdb` 的 tar.gz。自定义源每七天检查一次，`disable-geoip-db-auto-update = true` 可关闭自动更新。新的国家库通过验证后单独热切换，保留已有连接与规则命中计数，更新失败仍可离线使用先前版本。ASN 使用随包版本。两份数据由 DB-IP 按 CC BY 4.0 发布。[数据来源与许可](Resources/GeoIP/NOTICE.txt)

要使用固定控制地址，可在 `[General]` 设置 `http-api = 本地密钥@127.0.0.1:6171`，通过 `X-Key` 或 Bearer 鉴权。没有这项时，App 每次启动分配本机临时控制端口和随机密钥。[原版 API 参考](https://manual.nssurge.com/tools/http-api.html)

CLI 示例：

```sh
"build/Open Surge.app/Contents/MacOS/OpenSurge" --control status
"build/Open Surge.app/Contents/MacOS/OpenSurge" --check MyProfile.conf
```

`--check` 运行当前实现的配置解析器。打包版会同时校验原生内核和 HTTP 调试规则。Surge 配置、CLI 和 HTTP API 的兼容范围仍在扩展。WireGuard、Tailscale、MASQUE、Trust Tunnel、完整的远程管理与逐页 UI 像素对照仍有缺口。[完整目标清单](SURGE-PARITY.md)

## 系统接管、网关与设备

| 入口 | 可执行的操作与验收范围 |
| --- | --- |
| Overview → Enhanced Mode | 宿主可请求激活 Network Extension，TCP 和 UDP 流经本机 SOCKS5 交给当前内核，PROCESS-NAME 可按原应用的可执行路径、文件名或签名标识选路。默认本地签名包可运行显式代理。系统级接管需要具有相应 entitlement 的 Developer ID、宿主和扩展描述文件，以及 macOS 对扩展的批准。[网络部署与测试](NETWORK-DEPLOYMENT.md) |
| Overview → Enhanced Mode → Selected Hosts… | 本地签名包可经管理员授权为指定 IPv4 目标建立临时 utun 主机路由，支持 TCP 和 UDP。从设置页选择出口和策略。退出、停止及配置代更替会关闭会话。已验证回环数据面、撤销交错和打包身份，尚待管理员授权的实机路由验收。[部署范围](NETWORK-DEPLOYMENT.md) |
| Overview → Manage Gateway | 检查 DHCPv4 的租约、续租、释放和地址冲突。默认在回环端口运行测试客户端；专用 Mac 可显式指定物理接口、地址池、网关和 DNS。原始 IPv4 网关经本地 Unix socket 接收数据包，由用户态 TCP/IP 栈把 TCP 和 UDP 流交给本应用。已授权的 utun 可以通过 packet-bridge 接入。物理 LAN 仍待验收；IPv6 路由通告尚未实现。 |
| Overview → Manage devices | 查看设备名、证书配置及监听状态。自身 .sgponte 走本机。远端 .sgponte 可经显式选择的原版 Surge 回环 HTTP/SOCKS5 入口访问，由原版管理 iCloud 身份和穿透。原版专用监听配合 IN-PORT 可承载指定 DEVICE 策略。自管异地 TCP 可使用双向 TLS 和 .opensurge-device 名称。原厂跨设备传输仍待双机验收。[双端设置与实测](audit/snell-device-interop.md) |
| Snell | 出站 v4、v5、v6 已分别用原厂 Linux 或 macOS 服务端验证；v5 QUIC 与 v6 各模式见实测表。还提供 v1 和 v6 入站监听。v4–v6 的适配器随附源码及相关依赖的离线重建归档。[协议验收](audit/snell-device-interop.md) |

## 脚本、面板与模块

在菜单栏或者 More 打开 **Scripts & Panels**。Scripts 页可运行 generic、cron 和 event，Editor 用样例输入运行脚本，Panels 页支持静态内容、按钮刷新、打开时按间隔刷新及本地结果缓存。可以在配置文件中添加下面的例子，并把脚本保存到同一目录。

```ini
[Script]
dashboard = type=generic, script-path=dashboard.js, argument="Ready"
[Panel]
Status = title="Status", script-name=dashboard, update-interval=60
[Rule]
FINAL,DIRECT
```

```js
$done({ title: $input.panelName, content: $argument, style: "good" })
```

- 支持 generic、cron、event、rule、dns、http-request 和 http-response 声明。cron 接受五或六个字段；启动、配置重载、网络变化与通知有各自的事件入口。DNS 脚本可从 Host 映射返回带 TTL 的地址、委托上游或者回退。规则脚本参与实际连接决策。[脚本类型](https://manual.nssurge.com/scripting/overview.html)
- HTTP 请求与响应脚本作用于 Scripts 页指定的回环 HTTP 服务。支持同源路径、状态码、头、Uint8Array 正文、模拟响应及主动中止。响应脚本可以读取 gzip、deflate 或 Brotli 解码后的正文与 HTTP trailers。只修改头时保留原始编码字节。热重载会清除所选端口。通用站点及 HTTPS 解密后的脚本仍待实现。
- 默认 Goja 引擎提供持久化、自动组复测、部分内置 HTTP API、通知和脚本资源缓存。通用、cron、event 和 DNS 脚本的 HTTP 客户端支持读取 HTTP(S)，处理重定向、单次脚本内的 Cookie、二进制响应、重复头和 trailers。POST、PUT、PATCH、DELETE、OPTIONS 可对选定的回环开发服务或 **Scripts → Script HTTP writes** 中填写的 HTTPS 源使用。跨源写入重定向会被阻止。HTTP 客户端支持通过策略名选择出站。客户端的请求与响应正文各限 4 MiB。[原版 API](https://manual.nssurge.com/scripting/api.html)
- 配置 `engine=jsc` 或 `engine=webview` 可使用系统 JavaScriptCore 或 WebKit Worker 执行离线脚本。编辑器可以选择引擎。原生引擎会在 `$done` 时按键检测冲突并提交持久化修改。宿主对象与默认引擎有差异，详见[验证说明](verification/NativeScript.md)。
- 在菜单栏打开 **Profile → Modules**，可以安装本地或 HTTPS 模块、查看来源、更改参数、调整顺序和启停模块。引擎在应用前验证合并后的配置，校验失败保留上一个有效版本。可使用随包 surge-cli 的 module list、show、enable、disable、update 命令查询和提交模块变更。支持范围受模块内使用的规则、脚本与配置节限制。[策略组与模块验证](verification/SmartAndModules.md)

## 为 Agent 配置 CLI 与 MCP

在 **CLI & MCP** 页面选择 **Read Only** 或 **Full Control**，点击 **Copy MCP Config**。将配置粘贴到支持 `mcpServers` 的客户端后重新连接。新复制的配置默认只读，已有客户端保持原有权限。直接使用 stdio 的客户端可以把随包的 `surge-cli` 作为命令，参数依次为 `mcp` 和 `--read-only`。

安装 CLI 后，可以先离线检查配置与工具清单。

```sh
surge-cli mcp config --read-only
surge-cli mcp tools --read-only --json
```

- 只读会话提供 `status`、`traffic`、`connections`、`recent_connections`、`policies`、`rules`、`dns`、`profiles`、`explain_route`。这些工具能读取域名、进程和路由记录，只向可信客户端开放。
- 不带 `--read-only` 的 `surge-cli mcp` 或 `OpenSurge --mcp` 保持完整权限，还允许切换模式、选择策略、测速、清理 DNS 和关闭连接。
- 启动本地代理后可查询实时状态。CLI 的 `--json` 模式将正常结果写到 stdout，错误写到 stderr 并返回非零退出码。MCP 服务通过 stdio 收发 JSON-RPC，每行一条消息。

```sh
surge-cli status --json
surge-cli conn list --filter example.com --limit 20 --offset 0 --json
```

MCP 的两个连接工具接受 `filter`、`limit` 和 `offset`。例如查询某个域名实际命中的规则与代理链，可以调用以下工具。

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"connections","arguments":{"filter":"example.com","limit":20,"offset":0}}}
```

筛选匹配域名、IP、进程、连接 ID、规则、策略和状态。带参数时 MCP 默认每页 50 条，`limit` 范围为 1 到 500。结果中的 `total` 为匹配总数，`nextOffset` 存在时可用于下一次请求。实时连接随时会增减，连续翻页可能出现重复或遗漏。为了兼容旧客户端，无参数 MCP 调用仍返回完整快照。筛选和分页在本机 CLI/MCP 进程内完成。

### 路由、配置与日志

Dashboard 的下载和上传图显示最近 60 个速率样本。点速率进入统计，点活动连接数会恢复实时更新并清除筛选。选中连接后点 **Check Route** 可带入目标主机。也可以从 Policy 页面打开。界面预览按 TCP 或 UDP 的 443 端口计算，其他端口及进程条件用 CLI 指定。

```sh
surge-cli rule explain chatgpt.com --json
surge-cli rule explain 192.0.2.8 --hostname example.com --network tcp --port 443 --process Safari
surge-cli proxy test "Proxy" --group --timeout 3000 --json
surge-cli logs --follow --filter example.com --limit 20 --json
```

`explain_route` 使用当前模式、规则和策略选择。预览不拨号、不执行脚本、不主动查 DNS，也不更新命中计数或 Smart 站点偏好。遇到必须解析 IP 或执行脚本的规则时返回 `incomplete`。未提供的进程、HTTP 请求、源地址等条件按空值处理。预览使用零起始规则索引。若能找到同主机或 SNI、同端口、同传输协议的实际连接，`observed` 会单独列出最近一条记录，可能对应旧配置、不同进程或故障切换后的出口。探测结果为毫秒延迟，失败为 -1。Smart 连续失败时对新站点降权 30、60、120、240、300 秒，成功探测会清除全局冷却，站点失败记录独立保留。

完整控制允许访问原始配置和日志，其中可能含订阅密钥。仅连接可信客户端。通过应用中运行的本地引擎执行以下命令，配置文件和订阅 URL 可以用 `-` 从标准输入读取。

```sh
surge-cli profile create Lab ./lab.conf
surge-cli profile update Lab ./edited.conf
surge-cli profile show Lab
surge-cli profile import Remote - < subscription-url.txt
surge-cli profile refresh Remote
surge-cli profile use Default
surge-cli profile delete Lab
```

MCP 的 `manage_profile` 接收 `action` 和 `name`，创建和更新传入 `text`，订阅导入传入 `url`。创建和导入会切换当前配置。更新限当前独立本地配置，删除会将非活动、非默认配置移到废纸篓。`check` 只检查文本语法，完整校验可执行 `surge-cli profile check <path>`。

`logs` 按时间从早到晚返回最近的引擎事件。首次默认 50 条，每次最多 200 条，单条最多 4096 个字符。后续传入上次的 `cursor`，`more` 为真时继续取下一页。应用保留 600 条，过期或清空后 `gap` 为真。CLI 跟随模式每秒检查一次，JSON 模式每个非空批次输出一行。MCP 可通过 `resources/subscribe` 订阅 `opensurge://logs`，收到 `notifications/resources/updated` 时用 `resources/read` 取最新快照，或用 `logs` 游标增量拉取，最后调用 `resources/unsubscribe`。

## 发布更新

发行构建使用原有 Developer ID 签名环境，另设 `OPEN_SURGE_UPDATES=1` 运行 `bash scripts/build.sh`。脚本校验固定版本的 Sparkle 归档，再签名嵌入框架。普通开发构建不加载更新框架。维护者同步递增应用和扩展的版本与构建号，签名、公证并装订最终 DMG 后运行 `python3 scripts/prepare-update.py <DMG路径>`。该脚本使用本机钥匙串内的更新密钥，检查签名与版本，生成 appcast.xml 和 SHA256SUMS。

在 GitHub 创建标签为 v 加版本号的草稿 Release，上传原名 DMG、appcast.xml 和 SHA256SUMS，核对后发布为 Latest。客户端从最新稳定版获取签名更新清单。派生项目请更换清单地址、发布地址和更新公钥，并保管自己的签名私钥。

## 构建与验证

在 macOS 14 或以上使用 Xcode 工具链、Go 1.24.2 或以上及网络连接构建。脚本针对当前处理器生成本地签名应用。构建会按锁定版本获取 Go 依赖，并核验所下载的官方 Xray-core 26.3.27 归档的 SHA-256。离线使用已下载的 Xray 归档时可设置 `OPEN_SURGE_XRAY_ARCHIVE`。当前在 Apple Silicon、macOS 26.5.2 上完成验证。

```sh
bash scripts/build.sh
python3 audit/mac_smoke.py
swift test
helpers="$PWD/build/Open Surge.app/Contents/MacOS"
(cd NativeCore && OPEN_SURGE_XRAY="$helpers/xray" go test -race ./...)
python3 verification/check.py
```

回归脚本使用临时目录、独立回环端口和测试证书，覆盖 HTTP、SOCKS5、CONNECT、拒绝规则、HTTP 改写、Map Local、指定主机 TLS 解密、其他主机的原始证书透传，以及 MCP 工具发现。原版 Surge 的离线基准另见 `audit/check_profiles.py`。

本机 Surge 6.12.0 与本项目的功能差异、回环短请求延迟、并发吞吐及 1 MiB 传输对照均可复跑。[Mac 兼容性复核](SURGE-PARITY.md) · [成品性能实测](audit/loopback-performance.md)

性能预览版另测了与无代理直连的差距，覆盖 HTTPS 直出、VLESS gRPC 和 REALITY + Vision 的短请求、大文件上传下载及千兆限速下载。[直连对照与复跑方法](audit/direct-performance.md)

后续审计复核了订阅刷新、UDP 顺序、共享代理会话与系统扩展，并对比了两个成品在 4,096 节点订阅和仪表盘轮询下的开销。[代码审计与优化实测](audit/code-audit-2026-12-07.md)

形式化验证包含 22 个有限状态模型。近期新增了订阅批量发布、HTTP/1 上游复用、SOCKS5 UDP 顺序与取消、共享代理会话退役四项。其他模型覆盖内核生命周期、HTTP/2 连接池、规则、脚本、设备认证和网关等。运行需要 Java 和 TLC，可指定 `TLA2TOOLS_JAR`。状态边界、反例和实现回归见[验证报告](verification/README.md)。协议依赖及版本见[内核模块清单](NativeCore/go.mod)和[调试代理模块清单](DebugProxy/go.mod)。


### 可见窗口滚动测试

在已解锁的 Mac 桌面运行以下命令。测试会短暂显示置顶的模拟 Dashboard，使用 1,500 条连接滚动 8 秒，每 0.75 秒换一批数据。输出目录中的 scroll.json 包含主线程显示回调速率、回调间隔、测试进程 CPU 和采样驻留内存峰值。该数据不能直接代表 GPU 呈现帧率、独立应用占用或与其他产品的性能差距。

    mkdir -p .build/scroll
    GUI_VISIBLE=1 GUI_CHURN=1 GUI_OUT="$PWD/.build/scroll" swift test -c release --filter GUIBenchTests.testLayoutUnderLoad
