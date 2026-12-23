import Foundation

enum LocalControl {
  typealias Object = [String: Any]
  struct ConnectionRefused: LocalizedError {
    var errorDescription: String? { "The local engine is unavailable." }
  }
  static let actions: [(String, String, String)] = [
    ("status", "Read the running engine version and traffic totals.", "/version"),
    ("connections", "List active connections and matched rules.", "/connections"),
    ("rules", "Read the routing rules in evaluation order.", "/rules"),
    ("policies", "Read policy types and the selected members.", "/proxies"),
  ]

  static func store(directory: URL? = nil) -> ProfileStore {
    let base = directory ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
      .appendingPathComponent("Open Surge", isDirectory: true)
    return ProfileStore(directory: base)
  }

  typealias EngineInfo = (port: Int, secret: String, config: Object)

  static func runningEngineInfo(directory: URL? = nil) -> EngineInfo? {
    let file = store(directory: directory).directory.appendingPathComponent("engine.json")
    guard let data = try? Data(contentsOf: file),
      let config = try? JSONSerialization.jsonObject(with: data) as? Object,
      let address = config["external-controller"] as? String,
      address.hasPrefix("127.0.0.1:"),
      let port = Int(address.dropFirst("127.0.0.1:".count)),
      let secret = config["secret"] as? String, !secret.isEmpty
    else { return nil }
    return (port, secret, config)
  }

  static func request(
    _ path: String,
    method: String? = nil,
    body: Object? = nil,
    directory: URL? = nil,
    timeout: TimeInterval? = nil,
    engine: EngineInfo? = nil
  ) throws -> Object {
    guard let engineInfo = engine ?? runningEngineInfo(directory: directory) else {
      throw AppError("Start the local Open Surge proxy first.")
    }
    var urlRequest = URLRequest(url: URL(string: "http://127.0.0.1:\(engineInfo.port)" + path)!)
    urlRequest.setValue("Bearer " + engineInfo.secret, forHTTPHeaderField: "Authorization")
    if let method { urlRequest.httpMethod = method }
    if let body {
      if method == nil { urlRequest.httpMethod = "POST" }
      urlRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
      urlRequest.httpBody = try JSONSerialization.data(withJSONObject: body)
    }
    if method == "POST", let body, path == "/v1/policy_groups/test" || path == "/v1/policies/test" {
      let group = body["group_name"] as? String
      let groups = engineInfo.config["proxy-groups"] as? [Object] ?? []
      let members = group.flatMap { name in groups.first { $0["name"] as? String == name }?["proxies"] as? [String] }
      let budget = Profile.probeRequestBudget(members: members ?? [body["policy_name"] as? String ?? ""],
        policies: engineInfo.config["proxies"] as? [Object] ?? [], global: engineInfo.config["test-timeout"] as? Double ?? 0,
        explicit: Double(body["timeout"] as? Int ?? 0) / 1000, group: group != nil)
      urlRequest.timeoutInterval = max(timeout ?? 0, budget)
    } else {
      urlRequest.timeoutInterval = timeout ?? (path.contains("modules") ? 125 : 4)
    }
    let cfg = URLSessionConfiguration.ephemeral
    cfg.connectionProxyDictionary = ["HTTPEnable": 0, "HTTPSEnable": 0, "SOCKSEnable": 0]
    let session = URLSession(configuration: cfg)
    defer { session.finishTasksAndInvalidate() }
    let sem = DispatchSemaphore(value: 0)
    final class Response: @unchecked Sendable { var data: Data?; var status: Int?; var refused = false }
    let response = Response()
    session.dataTask(with: urlRequest) { data, result, error in
      response.status = (result as? HTTPURLResponse)?.statusCode
      response.data = data
      response.refused = (error as? URLError)?.code == .cannotConnectToHost
      sem.signal()
    }.resume()
    sem.wait()
    guard let data = response.data, let status = response.status else {
      if response.refused { throw ConnectionRefused() }
      throw AppError("The local engine is unavailable.")
    }
    let object: Object
    if data.isEmpty {
      object = [:]
    } else if let parsed = try? JSONSerialization.jsonObject(with: data) as? Object {
      object = parsed
    } else {
      throw AppError("The local engine returned an unexpected response.")
    }
    guard (200..<300).contains(status) else {
      throw AppError(object["message"] as? String ?? "Engine rejected request (HTTP \(status)).")
    }
    return object
  }

  static func prettyJSON(_ object: Any) throws -> String {
    String(
      decoding: try JSONSerialization.data(
        withJSONObject: object, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]),
      as: UTF8.self)
  }

  static func moduleCommand(_ arguments: [String], directory: URL? = nil) throws -> String {
    var args = arguments
    let raw = args.contains("--raw")
    args.removeAll { $0 == "--raw" }
    let usage = "Use module list, show <name>, enable <names>, disable <names>, or update [names]."
    guard let action = args.first else { throw AppError(usage) }
    let names = Array(args.dropFirst())
    let result: Object
    switch action {
    case "list" where names.isEmpty:
      result = try request("/v1/modules", directory: directory)
    case "show" where names.count == 1:
      guard let name = names[0].addingPercentEncoding(withAllowedCharacters: .alphanumerics) else {
        throw AppError("Invalid module name.")
      }
      result = try request("/v1/modules/detail?name=" + name, directory: directory)
    case "enable", "disable":
      guard !names.isEmpty else { throw AppError(usage) }
      var flags = Object()
      for name in names { flags[name] = (action == "enable") }
      result = try request("/v1/modules", body: flags, directory: directory)
    case "update":
      result = try request("/modules/update", body: ["names": names], directory: directory)
    default: throw AppError(usage)
    }
    if raw { return try json(result) }
    if let modules = result["modules"] as? [Object] {
      return modules.map { item in
        let flag = item["enabled"] as? Bool == true ? "enabled" : "disabled"
        let header = item["header"] as? [String: String]
        let parts = [item["name"] as? String, flag, item["type"] as? String, header?["version"], item["load-error"] as? String]
        return parts.compactMap { $0 }.joined(separator: "  ")
      }.joined(separator: "\n")
    }
    let data = try JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
    return String(decoding: data, as: UTF8.self)
  }

  static func controlCommand(_ arguments: [String], directory: URL? = nil) throws -> Object {
    let usage = "Use --control <status|connections|policies|rules|mode <direct|global|rule>|dns-flush>."
    guard let action = arguments.first else { throw AppError(usage) }
    switch action {
    case "mode":
      guard arguments.count == 2, ["direct", "global", "rule"].contains(arguments[1]) else {
        throw AppError("Use --control mode <direct|global|rule>.")
      }
      return try request("/configs", method: "PATCH", body: ["mode": arguments[1]], directory: directory)
    case "dns-flush":
      guard arguments.count == 1 else { throw AppError("Use --control dns-flush.") }
      return try request("/v1/dns/flush", method: "POST", body: Object(), directory: directory)
    default:
      guard arguments.count == 1 else { throw AppError(usage) }
      return try call(action, directory: directory)
    }
  }

  // Keep the same controller identity for the entire status read. Avoid loading
  // the complete flow list, rule counters and selections to get three numbers.
  static func statusSnapshot(directory: URL?) throws -> (version: Object, configs: Object, traffic: Object) {
    guard let engine = runningEngineInfo(directory: directory) else {
      throw AppError("Start the local Open Surge proxy first.")
    }
    return try (request("/version", engine: engine), request("/configs", engine: engine),
                request("/v1/traffic", engine: engine))
  }

  static func call(_ action: String, arguments: Object = [:], directory: URL? = nil) throws -> Object {
    switch action {
    case "explain_route":
      return try request("/v1/rules/explain", body: arguments, directory: directory)
    case "profiles":
      let library = store(directory: directory)
      return ["active": library.selected(), "profiles": library.names()]
    case "manage_profile":
      return try request("/v1/profile/manage", body: arguments, directory: directory, timeout: 125)
    case "logs":
      return try request("/v1/events", body: arguments, directory: directory)
    case "status":
      let (version, configs, counters) = try statusSnapshot(directory: directory)
      return [
        "version": version["version"] ?? "",
        "mode": configs["mode"] ?? "rule",
        "port": configs["mixed-port"] ?? 0,
        "upload": counters["uploadTotal"] ?? 0,
        "download": counters["downloadTotal"] ?? 0,
        "active": counters["activeConnections"] ?? 0,
      ]
    case "connections", "recent_connections":
      guard Set(arguments.keys).isSubset(of: ["filter", "limit", "offset"]),
        arguments["filter"] == nil || arguments["filter"] is String else {
        throw AppError("Use filter (text), limit (1–500) and offset (0 or greater).")
      }
      func integer(_ key: String, range: ClosedRange<Int>) throws -> Int? {
        guard let value = arguments[key] else { return nil }
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
          let n = value as? Int, range.contains(n) else { throw AppError("Invalid " + key + ".") }
        return n
      }
      let limit = try integer("limit", range: 1...500)
      let offset = try integer("offset", range: 0...Int.max) ?? 0
      let response = try request(action == "connections" ? "/connections" : "/history", directory: directory)
      guard !arguments.isEmpty else { return response }
      return connectionPage(response, filter: arguments["filter"] as? String ?? "",
                            limit: limit ?? 50, offset: offset)
    case "dns":
      return try request("/v1/dns", directory: directory)
    case "traffic":
      return try request("/v1/traffic", directory: directory)
    case "set_mode":
      guard let mode = arguments["mode"] as? String, ["direct", "global", "rule"].contains(mode) else {
        throw AppError("Expected mode: direct, global, or rule.")
      }
      _ = try request("/configs", method: "PATCH", body: ["mode": mode], directory: directory)
      return ["mode": mode]
    case "select_policy":
      guard let group = arguments["group"] as? String, let policy = arguments["policy"] as? String else {
        throw AppError("Expected group and policy strings.")
      }
      let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
      let encoded = group.addingPercentEncoding(withAllowedCharacters: allowed) ?? group
      _ = try request("/proxies/" + encoded, method: "PUT", body: ["name": policy], directory: directory)
      return ["group": group, "policy": policy]
    case "test_policy":
      guard let name = arguments["name"] as? String, !name.isEmpty else {
        throw AppError("Expected policy or group name.")
      }
      let isGroup = arguments["is_group"] as? Bool ?? false
      var body: Object = [isGroup ? "group_name" : "policy_name": name]
      if let url = arguments["url"] as? String { body["url"] = url }
      if let timeout = arguments["timeout"] as? Int { body["timeout"] = timeout }
      return try request(
        isGroup ? "/v1/policy_groups/test" : "/v1/policies/test", method: "POST", body: body, directory: directory, timeout: 20)
    case "dns_flush":
      return try request("/v1/dns/flush", method: "POST", body: Object(), directory: directory)
    case "kill_connection":
      guard let id = arguments["id"] as? String, !id.isEmpty else {
        throw AppError("Expected connection id.")
      }
      let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
      let encoded = id.addingPercentEncoding(withAllowedCharacters: allowed) ?? id
      _ = try request("/connections/" + encoded, method: "DELETE", directory: directory)
      return ["killed": id]
    default:
      guard let tool = actions.first(where: { $0.0 == action }) else {
        throw AppError("Unknown command.")
      }
      let raw = try request(tool.2, directory: directory)
      switch action {
      case "policies":
        let proxies = raw["proxies"] as? [String: Object] ?? [:]
        return proxies.mapValues {
          $0.filter { ["name", "type", "now", "all", "alive"].contains($0.key) }
        }
      default: return raw
      }
    }
  }

  static func json(_ object: Any) throws -> String {
    String(
      decoding: try JSONSerialization.data(
        withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes]), as: UTF8.self)
  }

  static func connectionPage(_ response: Object, filter: String, limit: Int?, offset: Int = 0)
    -> Object
  {
    let rows = response["connections"] as? [Object] ?? []
    let matches = filter.isEmpty ? rows : rows.filter { conn in
      let meta = conn["metadata"] as? Object ?? [:]
      let fields = [meta["host"], meta["destinationIP"], meta["process"], conn["rule"],
                    conn["rulePayload"], conn["status"], conn["id"],
                    (conn["chains"] as? [String])?.joined(separator: " ")]
      return fields.contains { ($0 as? String)?.localizedCaseInsensitiveContains(filter) == true }
    }
    let page = offset == 0 && limit == nil ? matches
      : Array(matches.dropFirst(offset).prefix(limit ?? matches.count))
    var result: Object = ["connections": page, "count": page.count, "total": matches.count, "offset": offset]
    if offset < matches.count - page.count { result["nextOffset"] = offset + page.count }
    return result
  }

  private static let connectionSchema: Object = [
    "type": "object", "additionalProperties": false,
    "properties": [
      "filter": ["type": "string", "description": "Match host, IP, process, ID, rule, policy or status."],
      "limit": ["type": "integer", "minimum": 1, "maximum": 500,
                "description": "Page size. Defaults to 50 with filters or offset. No arguments returns the full snapshot."],
      "offset": ["type": "integer", "minimum": 0, "description": "Use nextOffset from a previous page. Live rows may change."],
    ] as Object,
  ]

  private static func tool(_ name: String, _ description: String, _ properties: Object,
                           required: [String] = [], readOnly: Bool = true) -> Object {
    ["name": name, "description": description, "annotations": ["readOnlyHint": readOnly],
     "inputSchema": ["type": "object", "properties": properties, "required": required, "additionalProperties": false] as Object]
  }

  static let mcpToolDefinitions: [Object] = [
    tool("explain_route", "Preview a route without connecting. Check incomplete before using the chain. Pass host=IP and hostname=domain for known DNS answers.", [
      "host": ["type": "string"], "port": ["type": "integer", "minimum": 1, "maximum": 65535] as Object,
      "network": ["type": "string", "enum": ["tcp","udp"]] as Object, "process": ["type": "string"],
      "hostname": ["type": "string"], "sni": ["type": "string"], "signingID": ["type": "string"]
    ], required: ["host"]),
    tool("profiles", "List local profile names and active selection.", [:]),
    tool("manage_profile", "show returns sensitive raw text. create/import activate a new profile. check parses text. update replaces active text. use switches. refresh downloads again. delete trashes an inactive profile.", [
      "name": ["type": "string"], "action": ["type": "string", "enum": ["show","create","check","update","import","use","refresh","delete"]] as Object,
      "text": ["type": "string"], "url": ["type": "string"]
    ], required: ["action","name"], readOnly: false),
    tool("logs", "Read recent engine events, oldest first. Reuse cursor for newer events. gap means the cursor expired.", [
      "cursor": ["type": "string"], "filter": ["type": "string"],
      "limit": ["type": "integer", "minimum": 1, "maximum": 200] as Object
    ], readOnly: false),
    [
      "name": "status",
      "description": "Read the running engine version, outbound mode, port, and traffic totals.",
      "inputSchema": ["type": "object", "properties": Object(), "additionalProperties": false],
      "annotations": ["readOnlyHint": true],
    ],
    [
      "name": "connections",
      "description": "List active connections and matched rules.",
      "inputSchema": connectionSchema,
      "annotations": ["readOnlyHint": true],
    ],
    [
      "name": "recent_connections",
      "description": "List recently closed connections.",
      "inputSchema": connectionSchema,
      "annotations": ["readOnlyHint": true],
    ],
    [
      "name": "policies",
      "description": "Read policy groups, types, and currently selected members.",
      "inputSchema": ["type": "object", "properties": Object(), "additionalProperties": false],
      "annotations": ["readOnlyHint": true],
    ],
    [
      "name": "rules",
      "description": "Read the routing rules in evaluation order.",
      "inputSchema": ["type": "object", "properties": Object(), "additionalProperties": false],
      "annotations": ["readOnlyHint": true],
    ],
    [
      "name": "dns",
      "description": "Read configured DNS servers and cached resolution records.",
      "inputSchema": ["type": "object", "properties": Object(), "additionalProperties": false],
      "annotations": ["readOnlyHint": true],
    ],
    [
      "name": "traffic",
      "description": "Read active connection count and cumulative byte totals.",
      "inputSchema": ["type": "object", "properties": Object(), "additionalProperties": false],
      "annotations": ["readOnlyHint": true],
    ],
    [
      "name": "set_mode",
      "description": "Switch the outbound routing mode.",
      "inputSchema": [
        "type": "object",
        "properties": ["mode": ["type": "string", "enum": ["direct", "global", "rule"]]],
        "required": ["mode"],
        "additionalProperties": false,
      ],
      "annotations": ["readOnlyHint": false],
    ],
    [
      "name": "select_policy",
      "description": "Select a policy member within a policy group (empty string resumes auto).",
      "inputSchema": [
        "type": "object",
        "properties": [
          "group": ["type": "string"],
          "policy": ["type": "string"],
        ],
        "required": ["group", "policy"],
        "additionalProperties": false,
      ],
      "annotations": ["readOnlyHint": false],
    ],
    [
      "name": "test_policy",
      "description": "Benchmark latency for a policy or policy group.",
      "inputSchema": [
        "type": "object",
        "properties": [
          "name": ["type": "string"],
          "is_group": ["type": "boolean"],
          "url": ["type": "string"],
          "timeout": ["type": "integer"],
        ],
        "required": ["name"],
        "additionalProperties": false,
      ],
      "annotations": ["readOnlyHint": false],
    ],
    [
      "name": "dns_flush",
      "description": "Flush all cached DNS records in the running core.",
      "inputSchema": ["type": "object", "properties": Object(), "additionalProperties": false],
      "annotations": ["readOnlyHint": false],
    ],
    [
      "name": "kill_connection",
      "description": "Close an active connection by its ID.",
      "inputSchema": [
        "type": "object",
        "properties": ["id": ["type": "string"]],
        "required": ["id"],
        "additionalProperties": false,
      ],
      "annotations": ["readOnlyHint": false],
    ],
  ]

  static func tools(readOnly: Bool) -> [Object] {
    mcpToolDefinitions.filter { tool in
      !readOnly || (tool["annotations"] as? [String: Bool])?["readOnlyHint"] == true
    }
  }

  static func serve(directory: URL? = nil, readOnly: Bool = false) {
    let available = tools(readOnly: readOnly)
    let names = Set(available.compactMap { $0["name"] as? String })
    let uri = "opensurge://logs"
    let output = NSLock()
    var subscription: DispatchSourceTimer?
    defer { subscription?.cancel() }
    @Sendable func send(_ reply: Object) {
      output.lock()
      defer { output.unlock() }
      if let encoded = try? json(reply) {
        FileHandle.standardOutput.write(Data((encoded + "\n").utf8))
      }
    }
    while let line = readLine() {
      guard let value = try? JSONSerialization.jsonObject(with: Data(line.utf8), options: .fragmentsAllowed) else {
        send(["jsonrpc": "2.0", "id": NSNull(), "error": ["code": -32700, "message": "Parse error"]])
        continue
      }
      guard let req = value as? Object, let method = req["method"] as? String else {
        send(["jsonrpc": "2.0", "id": NSNull(), "error": ["code": -32600, "message": "Invalid request"]])
        continue
      }
      guard let id = req["id"] else { continue }
      var reply: Object = ["jsonrpc": "2.0", "id": id]
      switch method {
      case "initialize":
        var capabilities: Object = ["tools": Object()]
        if !readOnly { capabilities["resources"] = ["subscribe": true] }
        reply["result"] = [
          "protocolVersion": "2025-03-26", "capabilities": capabilities,
          "serverInfo": ["name": "Open Surge", "version": (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.4")],
        ]
      case "ping": reply["result"] = Object()
      case "resources/list" where !readOnly:
        reply["result"] = ["resources": [["uri": uri, "name": "Engine events", "mimeType": "application/json"]]]
      case "resources/read", "resources/subscribe", "resources/unsubscribe":
        guard !readOnly, (req["params"] as? Object)?["uri"] as? String == uri else {
          reply["error"] = ["code": -32002, "message": "Unknown resource"]
          break
        }
        do {
          if method == "resources/read" {
            let events = try call("logs", directory: directory)
            reply["result"] = ["contents": [["uri": uri, "mimeType": "application/json", "text": try json(events)]]]
          } else {
            if method == "resources/subscribe", subscription == nil {
              let first = try call("logs", arguments: ["limit": 1], directory: directory)
              let timer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "OpenSurge.logUpdates"))
              var cursor = first["cursor"] as? String
              timer.schedule(deadline: .now() + 1, repeating: 1)
              timer.setEventHandler {
                guard let page = try? call("logs", arguments: ["limit": 1], directory: directory),
                  let next = page["cursor"] as? String, next != cursor else { return }
                cursor = next
                send(["jsonrpc": "2.0", "method": "notifications/resources/updated", "params": ["uri": uri]])
              }
              subscription = timer
              timer.resume()
            } else if method == "resources/unsubscribe" {
              subscription?.cancel()
              subscription = nil
            }
            reply["result"] = Object()
          }
        } catch {
          reply["error"] = ["code": -32603, "message": error.localizedDescription]
        }
      case "tools/list":
        reply["result"] = ["tools": available]
      case "tools/call":
        do {
          guard let params = req["params"] as? Object, let name = params["name"] as? String else {
            throw AppError("Missing tool name.")
          }
          guard names.contains(name) else {
            throw AppError(readOnly ? "Tool unavailable in read-only mode." : "Unknown tool.")
          }
          guard params["arguments"] == nil || params["arguments"] is Object else {
            throw AppError("Tool arguments must be an object.")
          }
          let toolArgs = params["arguments"] as? Object ?? [:]
          reply["result"] = [
            "content": [["type": "text", "text": try json(call(name, arguments: toolArgs, directory: directory))]]
          ]
        } catch {
          reply["result"] = [
            "isError": true, "content": [["type": "text", "text": error.localizedDescription]],
          ]
        }
      default: reply["error"] = ["code": -32601, "message": "Method not found"]
      }
      send(reply)
    }
  }

  static func clientConfig(readOnly: Bool) -> String {
    let config: Object = [
      "mcpServers": [
        "open-surge": [
          "command": Bundle.main.executableURL?.path ?? "OpenSurge", "args": readOnly ? ["--mcp", "--read-only"] : ["--mcp"],
        ]
      ]
    ]
    return
      (try? String(
        decoding: JSONSerialization.data(
          withJSONObject: config, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]),
        as: UTF8.self)) ?? ""
  }
}

@main struct Launcher {
  static func main() {
    let invokedName = URL(fileURLWithPath: CommandLine.arguments.first ?? "").lastPathComponent
    let args = Array(CommandLine.arguments.dropFirst())
    let isCLIBinary = ["surge-cli", "open-surge"].contains(invokedName)

    if args == ["help", "module"] || args == ["module", "--help"] {
      print("Open Surge CLI\n  module list | show <name> | enable <names> | disable <names> | update [names] [--raw]")
      return
    }

    let positional = args.filter { $0 != "--json" && $0 != "--raw" }
    let jsonOutput = positional.count != args.count
    func fail(_ error: Error) -> Never {
      let message = error.localizedDescription
      let output = jsonOutput ? (try? LocalControl.json(["error": ["message": message]])) ?? message : message
      FileHandle.standardError.write(Data((output + "\n").utf8))
      exit(1)
    }
    let checkProfile = positional.first == "--check" || positional.first == "-c"
    if checkProfile || positional.first == "--control" {
      let args = positional
      do {
        if checkProfile {
          guard args.count == 2 else {
            throw AppError("Use --check <profile> or --control <status|connections|policies|rules|mode <direct|global|rule>|dns-flush>.")
          }
          let source = URL(fileURLWithPath: args[1])
          _ = try ConfigValidator.checkProfile(at: source, applicationDirectory: LocalControl.store().directory)
          print(jsonOutput ? try LocalControl.json(["valid": true]) : "OK")
        } else {
          guard args.count >= 2 else {
            throw AppError("Use --check <profile> or --control <status|connections|policies|rules|mode <direct|global|rule>|dns-flush>.")
          }
          print(try LocalControl.json(LocalControl.controlCommand(Array(args.dropFirst()))))
        }
      } catch {
        fail(error)
      }
      return
    }
    let firstCommand = positional.first
    if isCLIBinary || jsonOutput || firstCommand == "--mcp" || firstCommand.map({ OpenSurgeCLI.subcommands.contains($0) }) == true {
      do {
        var command = args
        if firstCommand == "--mcp", let index = command.firstIndex(of: "--mcp") { command[index] = "mcp" }
        let output = try OpenSurgeCLI.run(command)
        if !output.isEmpty { print(output) }
      } catch {
        fail(error)
      }
      return
    }
    OpenSurgeApp.main()
  }
}

extension LocalControl {
  static func routeSummary(_ result: Object) -> String {
    func string(_ key: String) -> String { result[key] as? String ?? "" }
    let first = "\(string("host")) · \(string("source")) · \(string("mode"))"
    var observed = ""
    if let row = result["observed"] as? Object {
      let chain = (row["chain"] as? [String] ?? []).joined(separator: " → ")
      let reason = ["status", "source", "rule", "payload"].compactMap { row[$0] as? String }
        .filter { !$0.isEmpty }.joined(separator: " · ")
      observed = "\n\nLast observed · " + reason + "\n" + chain
    }
    if let incomplete = result["incomplete"] as? String { return first + "\n" + incomplete + observed }
    let rule = [string("rule"), string("payload")].filter { !$0.isEmpty }.joined(separator: " ")
    let chain = (result["chain"] as? [String] ?? []).joined(separator: " → ")
    return [first, rule, chain].joined(separator: "\n") + observed
  }
}
