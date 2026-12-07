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

  static func runningEngineInfo(directory: URL? = nil) -> (port: Int, secret: String, config: Object)? {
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
    timeout: TimeInterval? = nil
  ) throws -> Object {
    guard let engineInfo = runningEngineInfo(directory: directory) else {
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

  static func call(_ action: String, arguments: Object = [:], directory: URL? = nil) throws -> Object {
    switch action {
    case "recent_connections":
      return try request("/history", directory: directory)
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
      if isGroup {
        return try request(
          "/v1/policy_groups/test", method: "POST", body: ["group_name": name],
          directory: directory, timeout: 20)
      }
      var body: Object = ["policy_name": name]
      if let url = arguments["url"] as? String { body["url"] = url }
      if let timeout = arguments["timeout"] as? Int { body["timeout"] = timeout }
      return try request(
        "/v1/policies/test", method: "POST", body: body, directory: directory, timeout: 20)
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
      case "status":
        let counters = try request("/connections", directory: directory)
        let configs = try request("/configs", directory: directory)
        return [
          "version": raw["version"] ?? "",
          "mode": configs["mode"] ?? "rule",
          "port": configs["mixed-port"] ?? 0,
          "upload": counters["uploadTotal"] ?? 0,
          "download": counters["downloadTotal"] ?? 0,
          "active": (counters["connections"] as? [Object])?.count ?? 0,
        ]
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

  static let mcpToolDefinitions: [Object] = [
    [
      "name": "status",
      "description": "Read the running engine version, outbound mode, port, and traffic totals.",
      "inputSchema": ["type": "object", "properties": Object(), "additionalProperties": false],
      "annotations": ["readOnlyHint": true],
    ],
    [
      "name": "connections",
      "description": "List active connections and matched rules.",
      "inputSchema": ["type": "object", "properties": Object(), "additionalProperties": false],
      "annotations": ["readOnlyHint": true],
    ],
    [
      "name": "recent_connections",
      "description": "List recently closed connections.",
      "inputSchema": ["type": "object", "properties": Object(), "additionalProperties": false],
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

  static func serve(directory: URL? = nil) {
    while let line = readLine() {
      guard let req = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? Object,
        let method = req["method"] as? String, let id = req["id"]
      else { continue }
      var reply: Object = ["jsonrpc": "2.0", "id": id]
      switch method {
      case "initialize":
        reply["result"] = [
          "protocolVersion": "2025-03-26", "capabilities": ["tools": [:]],
          "serverInfo": ["name": "Open Surge", "version": (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.4")],
        ]
      case "ping": reply["result"] = Object()
      case "tools/list":
        reply["result"] = ["tools": mcpToolDefinitions]
      case "tools/call":
        do {
          guard let params = req["params"] as? Object, let name = params["name"] as? String else {
            throw AppError("Missing tool name.")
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
      if let encoded = try? json(reply) {
        FileHandle.standardOutput.write(Data((encoded + "\n").utf8))
      }
    }
  }
  static var clientConfig: String {
    let config: Object = [
      "mcpServers": [
        "open-surge": [
          "command": Bundle.main.executableURL?.path ?? "OpenSurge", "args": ["--mcp"],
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
    if args.first == "--mcp" {
      LocalControl.serve()
      return
    }
    let checkProfile = args.first == "--check" || args.first == "-c"
    if checkProfile || args.first == "--control" {
      do {
        if checkProfile {
          guard args.count == 2 else {
            throw AppError("Use --check <profile> or --control <status|connections|policies|rules|mode <direct|global|rule>|dns-flush>.")
          }
          let source = URL(fileURLWithPath: args[1])
          _ = try ConfigValidator.checkProfile(at: source, applicationDirectory: LocalControl.store().directory)
          print("OK")
        } else {
          guard args.count >= 2 else {
            throw AppError("Use --check <profile> or --control <status|connections|policies|rules|mode <direct|global|rule>|dns-flush>.")
          }
          print(try LocalControl.json(LocalControl.controlCommand(Array(args.dropFirst()))))
        }
      } catch {
        FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
        exit(1)
      }
      return
    }
    let firstCommand = args.first(where: { $0 != "--json" && $0 != "--raw" })
    if isCLIBinary || firstCommand.map({ OpenSurgeCLI.subcommands.contains($0) }) == true {
      do {
        let output = try OpenSurgeCLI.run(args)
        if !output.isEmpty { print(output) }
      } catch {
        FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
        exit(1)
      }
      return
    }
    OpenSurgeApp.main()
  }
}
