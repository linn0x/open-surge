# 构建、验证与发布

[返回首页](../README.md)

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

本机 Surge 6.12.0 与本项目的功能差异、回环短请求延迟、并发吞吐及 1 MiB 传输对照均可复跑。[Mac 兼容性复核](../SURGE-PARITY.md) · [成品性能实测](../audit/loopback-performance.md)

性能预览版另测了与无代理直连的差距，覆盖 HTTPS 直出、VLESS gRPC 和 REALITY + Vision 的短请求、大文件上传下载及千兆限速下载。[直连对照与复跑方法](../audit/direct-performance.md)

后续审计复核了订阅刷新、UDP 顺序、共享代理会话与系统扩展，并对比了两个成品在 4,096 节点订阅和仪表盘轮询下的开销。[代码审计与优化实测](../audit/code-audit-2026-12-07.md)

形式化验证覆盖订阅批量发布、HTTP/1 上游复用、SOCKS5 UDP 顺序与取消、共享代理会话退役。其他模型覆盖内核生命周期、HTTP/2 连接池、规则、脚本、设备认证和网关等。运行需要 Java 和 TLC，可指定 `TLA2TOOLS_JAR`。状态边界、反例和实现回归见[验证报告](../verification/README.md)。协议依赖及版本见[内核模块清单](../NativeCore/go.mod)和[调试代理模块清单](../DebugProxy/go.mod)。


### 可见窗口滚动测试

在已解锁的 Mac 桌面运行以下命令。测试会短暂显示置顶的模拟 Dashboard，使用 1,500 条连接滚动 8 秒，每 0.75 秒换一批数据。输出目录中的 scroll.json 包含主线程显示回调速率、回调间隔、测试进程 CPU 和采样驻留内存峰值。该数据不能直接代表 GPU 呈现帧率、独立应用占用或与其他产品的性能差距。

    mkdir -p .build/scroll
    GUI_VISIBLE=1 GUI_CHURN=1 GUI_OUT="$PWD/.build/scroll" swift test -c release --filter GUIBenchTests.testLayoutUnderLoad

## 发布更新

发行构建使用原有 Developer ID 签名环境，另设 `OPEN_SURGE_UPDATES=1` 运行 `bash scripts/build.sh`。脚本校验固定版本的 Sparkle 归档，再签名嵌入框架。普通开发构建不加载更新框架。维护者同步递增应用和扩展的版本与构建号，签名、公证并装订最终 DMG 后运行 `python3 scripts/prepare-update.py <DMG路径>`。该脚本使用本机钥匙串内的更新密钥，检查签名与版本，生成 appcast.xml 和 SHA256SUMS。

在 GitHub 创建标签为 v 加版本号的草稿 Release，上传原名 DMG、appcast.xml 和 SHA256SUMS，核对后发布为 Latest。客户端从最新稳定版获取签名更新清单。派生项目请更换清单地址、发布地址和更新公钥，并保管自己的签名私钥。
