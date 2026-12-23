import Foundation

enum CLIInstaller {
  static var bundledCLIURL: URL {
    let appCLI = Bundle.main.bundleURL.appendingPathComponent("Contents/Applications/surge-cli")
    if FileManager.default.fileExists(atPath: appCLI.path) {
      return appCLI
    }
    if let exe = Bundle.main.executableURL {
      return exe
    }
    return URL(fileURLWithPath: "/Applications/Open Surge.app/Contents/Applications/surge-cli")
  }

  static var userBinDirectory: URL {
    FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent(".local", isDirectory: true)
      .appendingPathComponent("bin", isDirectory: true)
  }

  static var installedNames: [String] { ["surge-cli", "open-surge"] }

  static func isInstalled() -> Bool {
    let target = bundledCLIURL.resolvingSymlinksInPath().path
    return installedNames.allSatisfy { name in
      let link = userBinDirectory.appendingPathComponent(name)
      guard FileManager.default.fileExists(atPath: link.path) else { return false }
      return link.resolvingSymlinksInPath().path == target
    }
  }

  static func installToUserBin(source: URL = bundledCLIURL, directory: URL = userBinDirectory) throws -> [URL] {
    let fm = FileManager.default
    try fm.createDirectory(at: directory, withIntermediateDirectories: true)
    let links = installedNames.map { directory.appendingPathComponent($0) }
    let target = source.resolvingSymlinksInPath().standardizedFileURL.path
    func pointsToSource(_ link: URL) -> Bool {
      (try? fm.destinationOfSymbolicLink(atPath: link.path)) != nil
        && link.resolvingSymlinksInPath().standardizedFileURL.path == target
    }
    let missing = links.filter { !pointsToSource($0) }
    for link in missing {
      if fm.fileExists(atPath: link.path) || (try? fm.destinationOfSymbolicLink(atPath: link.path)) != nil {
        throw AppError("A different entry already exists at " + link.path)
      }
    }
    for link in missing {
      do { try fm.createSymbolicLink(at: link, withDestinationURL: source) }
      catch { if !pointsToSource(link) { throw error } }
    }
    return links
  }

  static var systemInstallCommand: String {
    let directory = bundledCLIURL.deletingLastPathComponent()
    let sources = installedNames.map { name in
      let path = directory.appendingPathComponent(name).path
      return "'" + path.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }.joined(separator: " ")
    return "sudo mkdir -p /usr/local/bin && sudo ln -s " + sources + " /usr/local/bin/"
  }
}

enum OpenSurgeCLI {
  typealias Object = [String: Any]

  static let subcommands: Set<String> = [
    "status", "mode", "proxy", "conn", "rule", "dns", "traffic", "profile",
    "logs", "module", "mcp", "help", "version", "-h", "--help", "-v", "--version",
  ]

  static var versionString: String {
    let ver = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.4"
    return "Open Surge \(ver)"
  }

  static let helpText = """
    Open Surge CLI (surge-cli / open-surge)

    USAGE:
      surge-cli <command> [subcommand] [options]

    COMMANDS:
      status                         Show core version, mode, active profile, and traffic totals
      mode [direct|global|rule]      Get or switch the outbound mode
      proxy list                     List policy groups and proxies
      proxy select <group> <policy>  Select a policy in a group (use --auto to resume automatic)
      proxy test <name> [--group]    Measure latency for a proxy or policy group
      conn list [--active|--recent]  List connections (--filter <text>, --limit <n>, --offset <n>)
      conn kill <id>                 Close an active connection
      rule explain <host>            Preview (--port N --network tcp|udp --process path --hostname domain --sni name)
      logs [--follow]                Read events (--filter text --limit 1..200 --cursor id)
      profile show|use|refresh|delete <name>
      profile create|update <name> <file|->   Create and activate, or replace active text
      profile import <name> <url|->           Import and activate a subscription
      rule list [--filter <text>]    List rules with hit counters
      rule add <line> [--profile p]  Insert a rule before FINAL and reload if core is running
      rule reset                     Reset rule hit counters
      dns list [--filter <text>]     Show configured DNS servers and cached records
      dns flush                      Flush the DNS cache
      traffic                        Show active connection count and byte totals
      profile list                   List profiles (* marks active)
      profile current                Show the active profile name and path
      profile check <path>           Validate a .conf profile with core & debug-proxy
      module <action> [...]          Manage modules (list, show, enable, disable, update)
      mcp [--read-only]              Start the MCP server on stdio
      mcp tools [--read-only]        Discover tools and schemas offline (use --json)
      mcp config [--read-only]       Print MCP client configuration as JSON
      help | version                 Show help or version

    GLOBAL OPTIONS:
      -c, --check <path>             Validate a .conf profile
      --json, --raw                  Output structured JSON for scripts and agents
      -h, --help                     Show help
      -v, --version                  Show version
    """

  static func run(_ arguments: [String], directory: URL? = nil, helperDirectory: URL? = nil) throws -> String {
    var jsonOutput = false
    var cleaned: [String] = []
    for arg in arguments {
      if arg == "--json" || arg == "--raw" {
        jsonOutput = true
      } else {
        cleaned.append(arg)
      }
    }

    let command = cleaned.first ?? "help"
    let rest = Array(cleaned.dropFirst())

    switch command {
    case "help", "-h", "--help":
      if jsonOutput {
        return try LocalControl.prettyJSON(["help": helpText, "version": versionString])
      }
      return helpText
    case "version", "-v", "--version":
      if jsonOutput {
        return try LocalControl.prettyJSON(["version": versionString])
      }
      return versionString
    case "status":
      return try handleStatus(rest, directory: directory, jsonOutput: jsonOutput)
    case "mode":
      return try handleMode(rest, directory: directory, jsonOutput: jsonOutput)
    case "proxy":
      return try handleProxy(rest, directory: directory, jsonOutput: jsonOutput)
    case "conn":
      return try handleConn(rest, directory: directory, jsonOutput: jsonOutput)
    case "rule":
      return try handleRule(rest, directory: directory, helperDirectory: helperDirectory, jsonOutput: jsonOutput)
    case "dns":
      return try handleDNS(rest, directory: directory, jsonOutput: jsonOutput)
    case "traffic":
      return try handleTraffic(rest, directory: directory, jsonOutput: jsonOutput)
    case "logs":
      let follow = rest.contains("--follow")
      var query = try options(rest.filter { $0 != "--follow" }, allowed: ["limit","filter","cursor"])
      while true {
        let result = try LocalControl.call("logs", arguments: query, directory: directory)
        let events = result["events"] as? [Object] ?? []
        let lines = events.compactMap { $0["text"] as? String }.joined(separator: "\n")
        if !follow { return try jsonOutput ? LocalControl.prettyJSON(result) : lines }
        if result["gap"] as? Bool == true { FileHandle.standardError.write(Data("Log cursor expired.\n".utf8)) }
        if !events.isEmpty {
          let output = try jsonOutput ? LocalControl.json(result) : lines
          try FileHandle.standardOutput.write(contentsOf: Data((output + "\n").utf8))
        }
        query["cursor"] = result["cursor"]
        if result["more"] as? Bool != true { Thread.sleep(forTimeInterval: 1) }
      }
    case "profile":
      return try handleProfile(rest, directory: directory, helperDirectory: helperDirectory, jsonOutput: jsonOutput)
    case "module":
      return try LocalControl.moduleCommand(
        jsonOutput ? (rest + ["--raw"]) : rest, directory: directory)
    case "mcp":
      let readOnly = rest.contains("--read-only")
      let action = rest.filter { $0 != "--read-only" }
      if action == ["config"] { return LocalControl.clientConfig(readOnly: readOnly) }
      if action == ["tools"] {
        let tools = LocalControl.tools(readOnly: readOnly)
        if jsonOutput { return try LocalControl.prettyJSON(["tools": tools]) }
        return tools.map { tool in
          (tool["name"] as? String ?? "") + "  " + (tool["description"] as? String ?? "")
        }.joined(separator: "\n")
      }
      guard action.isEmpty else { throw AppError("Usage: surge-cli mcp [tools|config] [--read-only]") }
      LocalControl.serve(directory: directory, readOnly: readOnly)
      return ""
    default:
      throw AppError("Unknown command '\(command)'. Run 'surge-cli --help' for usage.")
    }
  }

  private static func options(_ args: [String], allowed: Set<String>) throws -> Object {
    var result: Object = [:]
    for i in stride(from: 0, to: args.count, by: 2) {
      let key = String(args[i].dropFirst(2))
      guard args[i].hasPrefix("--"), allowed.contains(key), result[key] == nil, i+1 < args.count else {
        throw AppError("Invalid option " + args[i])
      }
      if key == "port" || key == "limit" {
        guard let number = Int(args[i+1]), (1...(key == "port" ? 65535 : 200)).contains(number) else {
          throw AppError("Invalid " + key)
        }
        result[key] = number
      } else { result[key] = args[i+1] }
    }
    return result
  }

  // MARK: - Command Handlers

  private static func handleStatus(_ args: [String], directory: URL?, jsonOutput: Bool) throws
    -> String
  {
    guard args.isEmpty else { throw AppError("Usage: surge-cli status [--json]") }
    let store = LocalControl.store(directory: directory)
    let (version, configs, conns) = try LocalControl.statusSnapshot(directory: directory)
    let activeCount = (conns["activeConnections"] as? NSNumber)?.intValue ?? 0
    let up = (conns["uploadTotal"] as? NSNumber)?.int64Value ?? 0
    let down = (conns["downloadTotal"] as? NSNumber)?.int64Value ?? 0
    let mode = configs["mode"] as? String ?? "rule"
    let port = (configs["mixed-port"] as? NSNumber)?.intValue ?? 0

    let payload: Object = [
      "engine": version["engine"] ?? "Open Surge",
      "version": version["version"] ?? "",
      "profile": store.selected(),
      "mode": mode,
      "port": port,
      "activeConnections": activeCount,
      "uploadTotal": up,
      "downloadTotal": down,
    ]
    if jsonOutput { return try LocalControl.prettyJSON(payload) }

    return [
      "Engine:    \(payload["engine"] ?? "Open Surge") (\(payload["version"] ?? ""))",
      "Profile:   \(payload["profile"] ?? "Default")",
      "Mode:      \(mode)",
      "Port:      \(port > 0 ? String(port) : "—")",
      "Active:    \(activeCount) connection(s)",
      "Traffic:   ↑ \(sizeText(up))  ↓ \(sizeText(down))",
    ].joined(separator: "\n")
  }

  private static func handleMode(_ args: [String], directory: URL?, jsonOutput: Bool) throws
    -> String
  {
    if args.isEmpty {
      let configs = try LocalControl.request("/configs", directory: directory)
      let mode = configs["mode"] as? String ?? "rule"
      if jsonOutput { return try LocalControl.prettyJSON(["mode": mode]) }
      return mode
    }
    guard args.count == 1 else {
      throw AppError("Usage: surge-cli mode [direct|global|rule]")
    }
    let normalized = args[0] == "proxy" ? "global" : args[0]
    guard ["direct", "global", "rule"].contains(normalized) else {
      throw AppError("Invalid mode '\(args[0])'. Expected direct, global, or rule.")
    }
    _ = try LocalControl.request(
      "/configs", method: "PATCH", body: ["mode": normalized], directory: directory)
    if jsonOutput { return try LocalControl.prettyJSON(["mode": normalized]) }
    return "Outbound mode set to \(normalized)."
  }

  private static func handleProxy(_ args: [String], directory: URL?, jsonOutput: Bool) throws
    -> String
  {
    guard let sub = args.first else {
      throw AppError("Usage: surge-cli proxy <list|select|test> ...")
    }
    let rest = Array(args.dropFirst())
    switch sub {
    case "list":
      guard rest.isEmpty else { throw AppError("Usage: surge-cli proxy list [--json]") }
      let groups = try LocalControl.request("/v1/policy_groups", directory: directory)
      let proxies =
        (try LocalControl.request("/proxies", directory: directory)["proxies"] as? [String: Object])
        ?? [:]
      if jsonOutput {
        return try LocalControl.prettyJSON(["groups": groups, "proxies": proxies])
      }
      var rows: [[String]] = []
      for name in groups.keys.sorted() {
        let info = groups[name] as? Object ?? [:]
        let kind = info["type"] as? String ?? "group"
        let now = info["now"] as? String ?? "—"
        let members = (info["proxies"] as? [String] ?? []).joined(separator: ", ")
        rows.append([name, kind, now, members])
      }
      for name in proxies.keys.sorted() where groups[name] == nil {
        let info = proxies[name] ?? [:]
        let kind = info["type"] as? String ?? "proxy"
        let now = info["now"] as? String ?? (info["alive"] as? Bool == false ? "dead" : "ready")
        rows.append([name, kind, now, ""])
      }
      if rows.isEmpty { return "No policies configured." }
      return formatTable(headers: ["NAME", "TYPE", "CURRENT", "MEMBERS"], rows: rows)

    case "select":
      let auto = rest.contains("--auto")
      let positional = rest.filter { $0 != "--auto" }
      let group: String
      let policy: String
      if auto && positional.count == 1 {
        group = positional[0]
        policy = ""
      } else if !auto && positional.count == 2 {
        group = positional[0]
        policy = positional[1]
      } else {
        throw AppError("Usage: surge-cli proxy select <group> <policy|--auto>")
      }
      let encoded = encodePathComponent(group)
      _ = try LocalControl.request(
        "/proxies/" + encoded, method: "PUT", body: ["name": policy], directory: directory)
      if jsonOutput {
        return try LocalControl.prettyJSON([
          "group": group, "policy": policy.isEmpty ? "auto" : policy,
        ])
      }
      return policy.isEmpty
        ? "Resumed automatic selection for \(group)."
        : "Selected \(policy) for \(group)."

    case "test":
      var target: String?
      var forceGroup = false
      var testURL: String?
      var timeout: Int?
      var idx = 0
      while idx < rest.count {
        switch rest[idx] {
        case "--group":
          forceGroup = true
        case "--url":
          idx += 1
          guard idx < rest.count else { throw AppError("Missing value for --url.") }
          testURL = rest[idx]
        case "--timeout":
          idx += 1
          guard idx < rest.count, let ms = Int(rest[idx]) else {
            throw AppError("Expected integer milliseconds for --timeout.")
          }
          timeout = ms
        default:
          guard !rest[idx].hasPrefix("-"), target == nil else {
            throw AppError("Usage: surge-cli proxy test <name> [--group] [--url <url>] [--timeout <ms>]")
          }
          target = rest[idx]
        }
        idx += 1
      }
      guard let name = target else {
        throw AppError("Usage: surge-cli proxy test <name> [--group] [--url <url>] [--timeout <ms>]")
      }
      let groups = try LocalControl.request("/v1/policy_groups", directory: directory)
      let isGroup = forceGroup || groups[name] != nil
      var body: Object = [isGroup ? "group_name" : "policy_name": name]
      if let testURL { body["url"] = testURL }
      if let timeout { body["timeout"] = timeout }
      if isGroup {
        let result = try LocalControl.request(
          "/v1/policy_groups/test", method: "POST", body: body,
          directory: directory, timeout: 20)
        if jsonOutput { return try LocalControl.prettyJSON(result) }
        if let delays = result["delays"] as? [String: Int] {
          let rows = delays.keys.sorted().map { key in
            [key, (delays[key] ?? -1) >= 0 ? "\(delays[key]!) ms" : "failed"]
          }
          return formatTable(headers: ["POLICY", "DELAY"], rows: rows)
        }
        if let available = result["available"] as? [String] {
          return "Available in \(name): " + (available.isEmpty ? "none" : available.joined(separator: ", "))
        }
        return try LocalControl.prettyJSON(result)
      }
      let result = try LocalControl.request(
        "/v1/policies/test", method: "POST", body: body, directory: directory, timeout: 20)
      if jsonOutput { return try LocalControl.prettyJSON(result) }
      if let alive = result["alive"] as? Bool, let delay = result["delay"] {
        return "\(name): \(alive ? "\(delay) ms" : "failed")"
      }
      return try LocalControl.prettyJSON(result)

    default:
      throw AppError("Usage: surge-cli proxy <list|select|test> ...")
    }
  }

  private static func handleConn(_ args: [String], directory: URL?, jsonOutput: Bool) throws
    -> String
  {
    guard let sub = args.first else {
      throw AppError("Usage: surge-cli conn <list|kill> ...")
    }
    let rest = Array(args.dropFirst())
    switch sub {
    case "list":
      var recent = false
      var filter = ""
      var limit: Int?
      var offset = 0
      var idx = 0
      while idx < rest.count {
        switch rest[idx] {
        case "--active":
          recent = false
        case "--recent":
          recent = true
        case "--filter":
          idx += 1
          guard idx < rest.count else { throw AppError("Missing value for --filter.") }
          filter = rest[idx]
        case "--offset":
          idx += 1
          guard idx < rest.count, let n = Int(rest[idx]), n >= 0 else {
            throw AppError("Expected nonnegative integer for --offset.")
          }
          offset = n
        case "--limit":
          idx += 1
          guard idx < rest.count, let n = Int(rest[idx]), n > 0 else {
            throw AppError("Expected positive integer for --limit.")
          }
          limit = n
        default:
          throw AppError("Usage: surge-cli conn list [--active|--recent] [--filter <q>] [--limit <n>] [--offset <n>]")
        }
        idx += 1
      }
      let response = try LocalControl.request(recent ? "/history" : "/connections", directory: directory)
      let page = LocalControl.connectionPage(response, filter: filter, limit: limit, offset: offset)
      if jsonOutput { return try LocalControl.prettyJSON(page) }
      let items = page["connections"] as? [Object] ?? []
      if items.isEmpty {
        return recent ? "No matching recent connections." : "No matching active connections."
      }
      let rows = items.map { conn -> [String] in
        let meta = conn["metadata"] as? Object ?? [:]
        let host = (meta["host"] as? String).flatMap { $0.isEmpty ? nil : $0 }
          ?? (meta["destinationIP"] as? String ?? "")
        let port = meta["destinationPort"] as? String ?? ""
        let dest = port.isEmpty ? host : "\(host):\(port)"
        let procRaw = meta["process"] as? String ?? ""
        let client = procRaw.isEmpty
          ? (meta["sourceIP"] as? String ?? "—")
          : URL(fileURLWithPath: procRaw).lastPathComponent
        let rule = [conn["rule"] as? String ?? "", conn["rulePayload"] as? String ?? ""]
          .filter { !$0.isEmpty }.joined(separator: " ")
        let policy = (conn["chains"] as? [String] ?? []).joined(separator: " <- ")
        let up = (conn["upload"] as? NSNumber)?.int64Value ?? 0
        let down = (conn["download"] as? NSNumber)?.int64Value ?? 0
        let status = conn["status"] as? String ?? (recent ? "Closed" : "Active")
        return [
          conn["id"] as? String ?? "—",
          status,
          policy.isEmpty ? "—" : policy,
          rule.isEmpty ? "—" : rule,
          sizeText(up),
          sizeText(down),
          client,
          dest,
        ]
      }
      return formatTable(
        headers: ["ID", "STATUS", "POLICY", "RULE", "UP", "DOWN", "CLIENT", "DESTINATION"],
        rows: rows)

    case "kill":
      guard rest.count == 1 else { throw AppError("Usage: surge-cli conn kill <id>") }
      let encoded = encodePathComponent(rest[0])
      _ = try LocalControl.request("/connections/" + encoded, method: "DELETE", directory: directory)
      if jsonOutput { return try LocalControl.prettyJSON(["killed": rest[0]]) }
      return "Closed connection \(rest[0])."

    default:
      throw AppError("Usage: surge-cli conn <list|kill> ...")
    }
  }

  private static func handleRule(_ args: [String], directory: URL?, helperDirectory: URL?, jsonOutput: Bool) throws
    -> String
  {
    guard let sub = args.first else {
      throw AppError("Usage: surge-cli rule <list|add|reset> ...")
    }
    let rest = Array(args.dropFirst())
    switch sub {
    case "explain":
      guard let host = rest.first else { throw AppError("Expected a domain or IP.") }
      var query = try options(Array(rest.dropFirst()), allowed: ["port","network","process","hostname","sni","signingID"])
      query["host"] = host
      let response = try LocalControl.call("explain_route", arguments: query, directory: directory)
      return try jsonOutput ? LocalControl.prettyJSON(response) : LocalControl.routeSummary(response)
    case "list":
      var filter = ""
      var idx = 0
      while idx < rest.count {
        if rest[idx] == "--filter" {
          idx += 1
          guard idx < rest.count else { throw AppError("Missing value for --filter.") }
          filter = rest[idx]
        } else {
          throw AppError("Usage: surge-cli rule list [--filter <q>]")
        }
        idx += 1
      }
      let rulesResp = try LocalControl.request("/rules", directory: directory)
      let connsResp = try? LocalControl.request("/connections", directory: directory)
      let hits = (connsResp?["ruleHits"] as? [NSNumber])?.map(\.intValue) ?? []
      var rows: [Object] = (rulesResp["rules"] as? [Object] ?? []).enumerated().map { i, item in
        var enriched = item
        if i < hits.count { enriched["hits"] = hits[i] }
        return enriched
      }
      if !filter.isEmpty {
        rows = rows.filter { ($0["rule"] as? String ?? "").localizedCaseInsensitiveContains(filter) }
      }
      if jsonOutput { return try LocalControl.prettyJSON(["rules": rows]) }
      if rows.isEmpty { return "No matching rules." }
      let tableRows = rows.map { item -> [String] in
        let index = (item["index"] as? NSNumber)?.intValue ?? 0
        let hit = (item["hits"] as? NSNumber)?.intValue ?? 0
        return [String(index), String(hit), item["rule"] as? String ?? ""]
      }
      return formatTable(headers: ["#", "HITS", "RULE"], rows: tableRows)

    case "add":
      var profileOverride: String?
      var ruleParts: [String] = []
      var idx = 0
      while idx < rest.count {
        if rest[idx] == "--profile" {
          idx += 1
          guard idx < rest.count else { throw AppError("Missing value for --profile.") }
          profileOverride = rest[idx]
        } else {
          ruleParts.append(rest[idx])
        }
        idx += 1
      }
      let ruleLine = ruleParts.joined(separator: " ").trimmingCharacters(in: .whitespacesAndNewlines)
      guard !ruleLine.isEmpty, !ruleLine.contains(where: \.isNewline) else {
        throw AppError("Usage: surge-cli rule add \"<RULE-LINE>\" [--profile <name>]")
      }
      let store = LocalControl.store(directory: directory)
      let targetProfile = profileOverride ?? store.selected()
      let engineInfo = targetProfile == store.selected() ? LocalControl.runningEngineInfo(directory: directory) : nil
      var configs: Object?
      if engineInfo != nil {
        do { configs = try LocalControl.request("/configs", directory: directory) }
        catch is LocalControl.ConnectionRefused { /* A stopped engine leaves its discovery file on disk. */ }
      }

      let reloaded = configs != nil
      if configs?["profile-rule-editor"] as? Bool == true {
        _ = try LocalControl.request("/profile/rules", method: "POST",
          body: ["profile": targetProfile, "rule": ruleLine], directory: directory, timeout: 125)
      } else {
        try store.withRuleEditLock {
          let modules = try ModuleCatalog.load(store.directory)
          let edit = try store.addingRule(ruleLine, to: targetProfile, modules: modules)
          let document = try modules.apply(to: store.document(for: targetProfile, contents: edit.text))
          let updated = try document.parsed()
          if let engineInfo, let configs {
            guard updated.policyPaths.isEmpty else {
              throw AppError("Stop the proxy or update the running application to edit rules with active policy subscriptions.")
            }
            func reload(_ profile: Profile) throws {
              let data = try profile.config(port: (configs["mixed-port"] as? NSNumber)?.intValue ?? 16152,
                controller: engineInfo.port, secret: engineInfo.secret, mode: configs["mode"] as? String ?? "rule",
                profileDirectory: store.directory)
              _ = try LocalControl.request("/configs", method: "PUT",
                body: ["Payload": String(decoding: data, as: UTF8.self)], directory: directory)
            }
            try reload(updated)
            do { try store.save(edit.text, named: targetProfile) }
            catch let saveError {
              do { try reload(edit.previous) }
              catch { throw AppError("Saving the profile failed: " + saveError.localizedDescription
                + " Restoring the running configuration also failed: " + error.localizedDescription) }
              throw saveError
            }
          } else {
            try ConfigValidator.checkProfile(updated, document: document, directory: store.directory, helperDirectory: helperDirectory)
            try store.save(edit.text, named: targetProfile)
          }
        }
      }

      if jsonOutput {
        return try LocalControl.prettyJSON([
          "profile": targetProfile, "rule": ruleLine, "reloaded": reloaded,
        ])
      }
      return "Added rule to \(targetProfile): \(ruleLine)" + (reloaded ? " (reloaded live)" : "")

    case "reset":
      guard rest.isEmpty else { throw AppError("Usage: surge-cli rule reset") }
      _ = try LocalControl.request("/rules/reset", method: "POST", body: Object(), directory: directory)
      if jsonOutput { return try LocalControl.prettyJSON(["reset": true]) }
      return "Rule hit counters reset."

    default:
      throw AppError("Usage: surge-cli rule <list|add|reset> ...")
    }
  }

  private static func handleDNS(_ args: [String], directory: URL?, jsonOutput: Bool) throws
    -> String
  {
    guard let sub = args.first else {
      throw AppError("Usage: surge-cli dns <list|flush>")
    }
    let rest = Array(args.dropFirst())
    switch sub {
    case "list":
      var filter = ""
      var idx = 0
      while idx < rest.count {
        if rest[idx] == "--filter" {
          idx += 1
          guard idx < rest.count else { throw AppError("Missing value for --filter.") }
          filter = rest[idx]
        } else {
          throw AppError("Usage: surge-cli dns list [--filter <q>]")
        }
        idx += 1
      }
      let result = try LocalControl.request("/v1/dns", directory: directory)
      let servers = result["servers"] as? [String] ?? []
      var records = result["records"] as? [Object] ?? []
      if !filter.isEmpty {
        records = records.filter { rec in
          let domain = rec["domain"] as? String ?? (rec["host"] as? String ?? "")
          let ips = (rec["data"] as? [String] ?? [rec["ip"] as? String ?? ""]).joined(separator: " ")
          return domain.localizedCaseInsensitiveContains(filter)
            || ips.localizedCaseInsensitiveContains(filter)
        }
      }
      if jsonOutput {
        return try LocalControl.prettyJSON(["servers": servers, "records": records])
      }
      var sections = ["DNS Servers: " + (servers.isEmpty ? "System" : servers.joined(separator: ", "))]
      if records.isEmpty {
        sections.append("Cached Records: none")
      } else {
        let rows = records.map { rec -> [String] in
          let domain = rec["domain"] as? String ?? (rec["host"] as? String ?? "—")
          let ips = (rec["data"] as? [String] ?? [rec["ip"] as? String ?? ""])
            .filter { !$0.isEmpty }.joined(separator: ", ")
          let detail = (rec["ttl"] as? NSNumber).map { "\($0.intValue)s" }
            ?? (rec["source"] as? String ?? "cached")
          return [domain, ips.isEmpty ? "—" : ips, detail]
        }
        sections.append(formatTable(headers: ["DOMAIN", "ADDRESS", "DETAIL"], rows: rows))
      }
      return sections.joined(separator: "\n")

    case "flush":
      guard rest.isEmpty else { throw AppError("Usage: surge-cli dns flush") }
      let result = try LocalControl.request(
        "/v1/dns/flush", method: "POST", body: Object(), directory: directory)
      if jsonOutput { return try LocalControl.prettyJSON(result) }
      let count = (result["flushed"] as? NSNumber)?.intValue ?? 0
      return "Flushed \(count) DNS cache record(s)."

    default:
      throw AppError("Usage: surge-cli dns <list|flush>")
    }
  }

  private static func handleTraffic(_ args: [String], directory: URL?, jsonOutput: Bool) throws
    -> String
  {
    guard args.isEmpty else { throw AppError("Usage: surge-cli traffic [--json]") }
    let result = try LocalControl.request("/v1/traffic", directory: directory)
    if jsonOutput { return try LocalControl.prettyJSON(result) }
    let up = (result["uploadTotal"] as? NSNumber)?.int64Value ?? 0
    let down = (result["downloadTotal"] as? NSNumber)?.int64Value ?? 0
    let active = (result["activeConnections"] as? NSNumber)?.intValue ?? 0
    return "Active: \(active) · Upload: \(sizeText(up)) · Download: \(sizeText(down))"
  }

  private static func handleProfile(_ args: [String], directory: URL?, helperDirectory: URL?, jsonOutput: Bool) throws
    -> String
  {
    guard let sub = args.first else {
      throw AppError("Usage: surge-cli profile <list|current|check <path>>")
    }
    let rest = Array(args.dropFirst())
    let store = LocalControl.store(directory: directory)
    switch sub {
    case "use", "refresh", "delete", "show", "create", "update", "import":
      let hasInput = ["create","update","import"].contains(sub)
      guard rest.count == (hasInput ? 2 : 1) else { throw AppError("Expected profile name and any required input.") }
      var query: Object = ["action": sub, "name": rest[0]]
      if hasInput {
        if rest[1] == "-" {
          let text = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
          if sub == "import" { query["url"] = text.trimmingCharacters(in: .whitespacesAndNewlines) }
          else { query["text"] = text }
        } else if sub == "import" { query["url"] = rest[1] }
        else { query["text"] = try String(contentsOfFile: rest[1], encoding: .utf8) }
      }
      let response = try LocalControl.call("manage_profile", arguments: query, directory: directory)
      if !jsonOutput, let text = response["text"] as? String { return text }
      return try LocalControl.prettyJSON(response)
    case "list":
      guard rest.isEmpty else { throw AppError("Usage: surge-cli profile list [--json]") }
      let active = store.selected()
      let names = store.names()
      if jsonOutput {
        return try LocalControl.prettyJSON(["active": active, "profiles": names])
      }
      return names.map { ($0 == active ? "* " : "  ") + $0 }.joined(separator: "\n")

    case "current":
      guard rest.isEmpty else { throw AppError("Usage: surge-cli profile current [--json]") }
      let active = store.selected()
      let path = (try? store.url(for: active).path) ?? ""
      if jsonOutput {
        return try LocalControl.prettyJSON(["active": active, "path": path])
      }
      return path.isEmpty ? active : "\(active)  (\(path))"

    case "check":
      guard rest.count == 1 else { throw AppError("Usage: surge-cli profile check <path>") }
      let source = URL(fileURLWithPath: rest[0])
      let profile = try ConfigValidator.checkProfile(at: source, applicationDirectory: store.directory, helperDirectory: helperDirectory)
      if jsonOutput {
        return try LocalControl.prettyJSON([
          "ok": true, "path": source.path, "warnings": profile.warnings,
        ])
      }
      return profile.warnings.isEmpty
        ? "OK"
        : "OK (\(profile.warnings.count) warning(s)):\n"
          + profile.warnings.map { "  - " + $0 }.joined(separator: "\n")

    default:
      throw AppError("Usage: surge-cli profile <list|current|check <path>>")
    }
  }

  // MARK: - Formatting Helpers

  private static func encodePathComponent(_ value: String) -> String {
    let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
    return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
  }

  private static func formatTable(headers: [String], rows: [[String]]) -> String {
    let all = [headers] + rows
    let widths = headers.indices.map { col in
      all.map { $0.indices.contains(col) ? $0[col].count : 0 }.max() ?? 0
    }
    func formatRow(_ cols: [String]) -> String {
      headers.indices.map { col in
        let cell = cols.indices.contains(col) ? cols[col] : ""
        if col == headers.count - 1 { return cell }
        return cell.padding(toLength: widths[col], withPad: " ", startingAt: 0)
      }.joined(separator: "  ")
    }
    return ([formatRow(headers)] + rows.map(formatRow)).joined(separator: "\n")
  }
}
