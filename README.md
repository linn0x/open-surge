# Open Surge for Mac

在 macOS 菜单栏切换代理，在 Dashboard 查看每条连接命中的规则和实际出口。支持订阅导入、增强模式、HTTP 调试，也支持 Agent 通过 [CLI 和 MCP](#agent-友好) 排查网络问题。

**[下载最新版 DMG](https://github.com/linn0x/open-surge/releases/latest)** · Apple Silicon · macOS 14+ · Developer ID 签名与 Apple 公证

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/Activity-dark.jpg">
  <img src="docs/images/Activity-light.jpg" alt="Activity 显示网络延迟、实时上下行速率、活动连接和应用流量排行">
</picture>

## 快速开始

1. 将 Open Surge 拖入「应用程序」并打开。在 **Profiles → ＋ → Import Subscription URL…** 粘贴订阅链接，点击 **Download & Use**。
2. 在 **Overview** 启动本地代理。使用系统代理设置的应用可开启 **System Proxy**。需要接管更多应用的 TCP 和 UDP 流量时，开启 **Enhanced Mode** 并按 macOS 提示批准扩展。
3. 在菜单栏的 **Proxy Groups** 切换节点。勾选 **Menu Bar Only** 可隐藏 Dock 图标。

支持 Surge 配置，也可从 Clash/Mihomo、sing-box、Xray 和常见分享链接导入节点。第三方配置的路由和 DNS 设置不会一并迁移。[查看导入说明](docs/guide.md#导入订阅)

## 选节点，查路由

**Policy** · 点击 **Test Group** 比较组内节点延迟，或使用 Smart 策略自动选择节点。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/Policy-dark.jpg">
  <img src="docs/images/Policy-light.jpg" alt="Policy 左侧列出策略组，右侧显示候选节点、延迟和当前选择">
</picture>

**Dashboard** · 选中连接后点击 **Check Route**，对照当前规则的预览结果和最近一次匹配的实际连接。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/Dashboard-dark.jpg">
  <img src="docs/images/Dashboard-light.jpg" alt="Dashboard 按域名筛选活动连接，展示进程、命中规则、策略链和流量">
</picture>

所有截图均使用模拟配置与流量。分享自己的截图或日志前，请隐藏订阅链接、密钥和访问记录。

## Agent 友好

> “帮我查一下 example.com 为什么走了直连，先别改配置。”

Agent 可以通过 MCP 对照当前规则与最近一次匹配的连接，列出命中的规则、策略组和实际出口。缺少 IP 或需要执行脚本时，路由预览会返回 `incomplete`，提示 Agent 还需要哪些信息。

在 **CLI & MCP → Read Only → Copy MCP Config** 复制配置，粘贴到支持 MCP 的客户端并重新连接。只读工具可查看域名、进程和路由记录。切换节点、测速、读取日志或修改配置需要 **Full Control**，仅向可信客户端开放。

安装 CLI 并启动代理后，Agent 也可以运行以下命令，直接读取 JSON 结果。

```sh
surge-cli rule explain example.com --json
surge-cli conn list --recent --filter example.com --limit 5 --json
```

## 文档

[使用指南](docs/guide.md) · [CLI 与 MCP](docs/automation.md) · [兼容性说明](SURGE-PARITY.md) · [网络部署](NETWORK-DEPLOYMENT.md) · [构建与验证](docs/development.md)

Open Surge 是独立项目，与 Surge 官方无隶属关系。自有代码（含 v0.4.1）按 [GPL-3.0-or-later](LICENSE) 授权，不提供担保。[第三方声明](NOTICE)
