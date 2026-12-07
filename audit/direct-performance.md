# Open Surge 与纯直连的速度对照

2026-12-07 在一台 Apple M3 Pro Mac 上测量。把下载、上传分别限为 1,000 Mbit/s，在四种代理通路上分别实收 **990–997 Mbit/s 下载、957–997 Mbit/s 上传**，达到同场纯直连的 **95.9%–99.9%**。去掉限速后，较长负载中，HTTPS CONNECT 的 16 MiB 下载和上传达到纯直连的 **68.1% / 85.6%**。三个 VLESS 场景的下载约为纯直连的三成，上传约为三至四成。这里的纯直连指压测客户端直接连接同一回环源站。要判断与商业版 Surge 的速度差距，仍需加入 Surge 同机同条件测试。

## 不限速的 HTTPS 与 VLESS

主表取较长负载。每种场景、每条路径都跑六轮，每轮含 120 次串行短请求、960 次并发短请求、12 次 1 MiB 下载，以及各 8 次 16 MiB 下载和上传。下表后三列均为有效载荷吞吐量，单位 MiB/s。

| 场景 | 路径 | 串行 p95（ms） | 并发 8（请求/秒） | 1 MiB 下载 | 16 MiB 下载 | 16 MiB 上传 |
| --- | --- | --- | --- | --- | --- | --- |
| HTTPS CONNECT / DIRECT | 纯直连 | 0.115 | 31,583 | 623.9 | 685.6 | 514.0 |
|  | 旧版 | 0.213 | 17,647 | 429.0 | 467.3 | 205.2 |
|  | 新版 | 0.205 | 17,123 | 429.0 | 467.0 | 440.2 |
| VLESS gRPC / h2c | 纯直连 | 0.162 | 31,028 | 578.0 | 633.5 | 510.8 |
|  | 旧版 | 0.586 | 7,465 | 168.4 | 205.1 | 195.8 |
|  | 新版 | 0.574 | 7,833 | 173.4 | 202.4 | 206.7 |
| VLESS gRPC / TLS | 纯直连 | 0.181 | 31,422 | 591.8 | 671.2 | 538.4 |
|  | 旧版 | 0.698 | 7,810 | 161.5 | 198.8 | 170.0 |
|  | 新版 | 0.651 | 7,843 | 155.9 | 206.1 | 178.3 |
| VLESS REALITY / Vision | 纯直连 | 0.131 | 29,740 | 463.6 | 646.6 | 517.2 |
|  | 旧版 | 0.502 | 7,835 | 193.0 | 181.7 | 221.0 |
|  | 新版 | 0.556 | 7,878 | 197.6 | 192.6 | 203.0 |

HTTPS CONNECT 上传从 205.2 提升至 440.2 MiB/s。三个 VLESS 场景按表中顺序，新版 16 MiB 下载 / 上传相对各自纯直连分别为 31.9% / 40.5%、30.7% / 33.1%、29.8% / 39.2%。REALITY 下载相对旧版提高 6.0%，上传下降 8.2%。

### 首轮测试的短负载

首轮也交错运行六轮，每轮各测 72 次串行、144 次并发、8 次 1 MiB 下载和各 4 次 16 MiB 下载与上传。百分比为新版相对旧版的变化。

| 首轮场景 | 新版 p95（ms） | 新版并发 8（请求/秒） | 新版 16 MiB 下载 / 上传（MiB/s） | 并发吞吐较旧版 | 16 MiB 下载 / 上传较旧版 |
| --- | --- | --- | --- | --- | --- |
| HTTPS CONNECT / DIRECT | 0.249 | 7,919 | 468.4 / 449.1 | -42.2% | +3.2% / +131.0% |
| VLESS gRPC / h2c | 0.690 | 7,162 | 190.0 / 212.8 | -2.3% | -12.6% / +31.0% |
| VLESS gRPC / TLS | 0.697 | 7,095 | 197.6 / 186.3 | -2.6% | -1.0% / +4.1% |
| VLESS REALITY / Vision | 0.642 | 6,077 | 182.6 / 220.1 | +5.6% | +0.8% / -5.5% |

HTTPS CONNECT 的并发吞吐在首轮下降 42.2%，在较长负载中下降 3.0%。h2c gRPC 下载的两次变化分别为 -12.6% 和 -1.3%。各指标应连同请求量、方向和逐轮波动解读。

## 明文 HTTP 的冷连接与持久连接

两组均采用首轮短负载的请求数。冷连接的每次请求新建客户端 TCP 连接。持久连接组允许重用，后三列单位为 MiB/s。

| 场景 | 路径 | 串行 p95（ms） | 并发 8（请求/秒） | 1 MiB 下载 | 16 MiB 下载 | 16 MiB 上传 |
| --- | --- | --- | --- | --- | --- | --- |
| 每请求新建连接 | 纯直连 | 0.349 | 5,582 | 759.3 | 1105.1 | 888.2 |
|  | 旧版 | 0.863 | 2,727 | 336.7 | 633.9 | 630.5 |
|  | 新版 | 1.032 | 3,491 | 403.4 | 679.1 | 688.8 |
| 持久连接 | 纯直连 | 0.172 | 27,926 | 1127.8 | 1339.9 | 884.2 |
|  | 旧版 | 0.735 | 5,264 | 468.5 | 742.1 | 668.1 |
|  | 新版 | 0.493 | 13,857 | 678.4 | 814.0 | 693.3 |

持久连接组的 432 次正式串行短请求中，旧版新建 432 次源站 TCP 连接，新版沿用预热连接，新增 0 次。冷连接的新版并发吞吐比旧版提高 28.0%，串行 p95 从 0.863 增至 1.032 ms。

## 千兆限速下的下载和上传

源站对每个 16 MiB 下载按发送进度节流，每轮串行下载 3 次。名义 1,000 Mbit/s 相当于 119.21 MiB/s，每个客户端计时和校验完整正文。这组限速只作用于下载有效载荷。

| 千兆下载场景 | 纯直连（MiB/s） | 旧版（MiB/s） | 新版（MiB/s） | 新版 / 纯直连 | 新版（Mbit/s） | 新版 / 名义千兆 |
| --- | --- | --- | --- | --- | --- | --- |
| HTTPS CONNECT / DIRECT | 118.84 | 118.71 | 118.67 | 99.9% | 995.5 | 99.6% |
| VLESS gRPC / h2c | 118.87 | 118.39 | 117.70 | 99.0% | 987.4 | 98.7% |
| VLESS gRPC / TLS | 118.90 | 116.17 | 118.29 | 99.5% | 992.3 | 99.2% |
| VLESS REALITY / Vision | 118.91 | 118.44 | 118.58 | 99.7% | 994.7 | 99.5% |

追加四组在两个方向都设置 1,000 Mbit/s 的发送上限。每轮先测 3 次独立的 16 MiB 下载，再测 3 次独立的 16 MiB 上传。下载由源站节流，上传由客户端节流。每格按“下载 / 上传”排列，两个方向分别计时。

| 四组追加测试 | 纯直连（Mbit/s） | 旧版（Mbit/s） | 新版（Mbit/s） | 新版 / 纯直连 | 新版 / 名义千兆 |
| --- | --- | --- | --- | --- | --- |
| HTTPS CONNECT / DIRECT | 997.5 / 997.9 | 996.5 / 988.2 | 996.9 / 997.4 | 99.9% / 99.9% | 99.7% / 99.7% |
| VLESS gRPC / h2c | 997.5 / 996.0 | 985.8 / 989.0 | 994.2 / 991.9 | 99.7% / 99.6% | 99.4% / 99.2% |
| VLESS gRPC / TLS | 997.2 / 997.3 | 991.6 / 974.4 | 990.1 / 986.2 | 99.3% / 98.9% | 99.0% / 98.6% |
| VLESS REALITY / Vision | 997.6 / 997.9 | 993.8 / 974.5 | 993.7 / 957.1 | 99.6% / 95.9% | 99.4% / 95.7% |

REALITY 上传的六轮分别为 890、995、995、992、891、995 Mbit/s。两轮低于 900 Mbit/s，合计为 957.1 Mbit/s，同组纯直连为 997.9 Mbit/s。

## 方法和复跑

- 环境为 macOS 26.5.2、arm64、Go 1.24.2。客户端、代理和源站都在本机回环，两份应用使用同一 Xray 26.3.27。HTTPS 源站使用 TLS 1.3 和 HTTP/1.1。CONNECT / DIRECT 在本机代理结束后直连源站。VLESS 组另经过独立回环 Xray 对端。h2c 组的 gRPC 承载使用明文 HTTP/2，TLS 组固定对端证书，REALITY 组启用 Vision。
- 每个场景先对三条路径各预热 3 次。正式阶段轮换三条路径的全部六种顺序。串行短请求逐请求交错，其他阶段逐块交错。短响应为 96 字节。p95 按串行请求耗时汇总，吞吐量按成功有效载荷及实测耗时计算。下载校验正文和 SHA-256，上传由源站校验长度和 SHA-256 并返回摘要。
- 以上 18 组每条路径共 35,880 次正式请求，三条共 107,640 次，全部成功且源站计数一致。另有 162 次预热请求。在 VLESS 场景中，49,716 次应经过节点的请求（含预热）均经对端抵达源站，绕过对端直达守卫端口的尝试为 0。客户端校验正文与两端加解密共同使用本机 CPU。公网 RTT、丢包和远端节点拥塞仍需异地测量。[逐轮数据与连接计数](direct-performance-2026-12-07.json)
- 旧版订阅预览的核心 SHA-256 为 `e4576a9db81303bba9eedd3bad4d49a8d279fe2a42d18021458006fb7788d0c2`。新版性能预览为 `d2049b19f110c25b7b7a31b9ed56c653e813522c65b1fbedf965b2a685136c7b`。JSON 中它们分别对应 `baseline` 和 `candidate`。

在仓库根目录使用 Bash 运行下列命令。各场景独立启动临时回环核心和源站，逐个执行可避免场景之间竞争 CPU。[基准程序](loopback_bench.go)

```bash
old="$PWD/build/Subscription Preview/Open Surge.app/Contents/MacOS"
new="$PWD/build/Performance Preview/Open Surge.app/Contents/MacOS"
out=$(mktemp -d)
go build -o "$out/bench" audit/loopback_bench.go

run_case() {
  local name=$1 traffic=$2 peer=$3
  shift 3
  local -a extra=()
  if [[ -n "$peer" ]]; then
    extra=(-peer "$peer" -xray "$new/xray")
  fi
  "$out/bench" -core "$old/open-surge-core" -compare-core "$new/open-surge-core" \
    -open-only -direct-baseline -interleave-serial -workers 8 -stream-mib 16 \
    -label "$name" -traffic "$traffic" "${extra[@]}" "$@" >"$out/$name.json"
}

short=(-short 72 -concurrent 144 -bulk 8 -stream 4 -upload 4)
long=(-short 120 -concurrent 960 -bulk 12 -stream 8 -upload 8)
paced=(-short 6 -concurrent 8 -bulk 1 -stream 3 -origin-mbps 1000)
run_case fresh fresh-http '' "${short[@]}"
run_case http-warm keepalive-http '' "${short[@]}"
for path in https grpc grpc-tls reality; do
  peer=$path
  name=$path
  if [[ $path == https ]]; then peer=''; name=https-warm; fi
  if [[ $path == reality ]]; then peer=reality-vision; fi
  run_case "$name" keepalive-https "$peer" "${short[@]}"
  run_case "$path-long" keepalive-https "$peer" "${long[@]}"
  run_case "$path-1g" keepalive-https "$peer" "${paced[@]}"
  run_case "$path-bidir-1g" keepalive-https "$peer" "${paced[@]}" -upload 3 -upload-mbps 1000
done
```
