# CLI 与 MCP

[返回首页](../README.md)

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
