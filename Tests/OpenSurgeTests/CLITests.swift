import Darwin
import Foundation
import XCTest

@testable import OpenSurge

private final class MockCoreController: @unchecked Sendable {
  let port: UInt16
  let secret = "test-cli-secret"
  private let listenFD: Int32
  private var closed = false
  private let lock = NSLock()
  private var thread: Thread?

  private var requests = 0
  var connectionRequests: Int { lock.withLock { requests } }
  var mode = "rule"
  var selectedPolicy = "HK-01"
  var killedIDs: [String] = []
  var flushedCount = 0
  var reloadedPayload: String?
  let rejectReload: Bool
  let configStatus: Int
  var resetHits = false

  init(rejectReload: Bool = false, configStatus: Int = 200) throws {
    self.rejectReload = rejectReload
    self.configStatus = configStatus
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { throw POSIXError(.EIO) }
    var yes: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    addr.sin_port = 0
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    let bound = withUnsafeMutablePointer(to: &addr) { ptr in
      ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
        guard Darwin.bind(fd, sa, len) == 0, Darwin.listen(fd, 16) == 0 else { return -1 as Int32 }
        return Darwin.getsockname(fd, sa, &len)
      }
    }
    guard bound == 0 else {
      Darwin.close(fd)
      throw POSIXError(.EADDRINUSE)
    }
    self.listenFD = fd
    self.port = UInt16(bigEndian: addr.sin_port)
    let worker = Thread { [weak self] in
      self?.serveLoop()
    }
    worker.start()
    self.thread = worker
  }

  func stop() {
    lock.lock()
    if !closed {
      closed = true
      Darwin.close(listenFD)
    }
    lock.unlock()
  }

  func writeEngineConfig(to directory: URL) throws {
    let json: [String: Any] = [
      "mixed-port": 16152,
      "external-controller": "127.0.0.1:\(port)",
      "secret": secret,
      "mode": mode,
    ]
    let data = try JSONSerialization.data(withJSONObject: json)
    try data.write(to: directory.appendingPathComponent("engine.json"))
  }

  private func serveLoop() {
    while true {
      var addr = sockaddr_in()
      var len = socklen_t(MemoryLayout<sockaddr_in>.size)
      let clientFD = withUnsafeMutablePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
          Darwin.accept(listenFD, $0, &len)
        }
      }
      if clientFD < 0 { break }
      handleClient(clientFD)
    }
  }

  private func handleClient(_ fd: Int32) {
    defer { Darwin.close(fd) }
    var buffer = Data()
    var chunk = [UInt8](repeating: 0, count: 8192)
    var headerEnd: Data.Index?
    var expectedLength = 0

    while true {
      let n = Darwin.recv(fd, &chunk, chunk.count, 0)
      if n <= 0 { break }
      buffer.append(contentsOf: chunk[..<n])
      if headerEnd == nil, let range = buffer.range(of: Data("\r\n\r\n".utf8)) {
        headerEnd = range.upperBound
        let headerStr = String(decoding: buffer[..<range.lowerBound], as: UTF8.self)
        for line in headerStr.split(separator: "\r\n") {
          if line.lowercased().hasPrefix("content-length:") {
            expectedLength = Int(line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)) ?? 0
          }
        }
      }
      if let end = headerEnd, buffer.count - end >= expectedLength { break }
    }

    guard let end = headerEnd else { return }
    let headerText = String(decoding: buffer[..<end], as: UTF8.self)
    let firstLine = headerText.split(separator: "\r\n").first ?? ""
    let parts = firstLine.split(separator: " ")
    let method = parts.first.map(String.init) ?? "GET"
    let path = parts.dropFirst().first.map(String.init) ?? "/"
    let bodyData = buffer[end...]
    let bodyObj = (try? JSONSerialization.jsonObject(with: Data(bodyData))) as? [String: Any] ?? [:]

    let (status, payload) = route(method: method, path: path, body: bodyObj)
    let jsonData = (try? JSONSerialization.data(withJSONObject: payload)) ?? Data("{}".utf8)
    let reply =
      "HTTP/1.1 \(status) OK\r\nContent-Type: application/json\r\nContent-Length: \(jsonData.count)\r\nConnection: close\r\n\r\n"
    var out = Data(reply.utf8)
    out.append(jsonData)
    _ = out.withUnsafeBytes { raw in
      Darwin.send(fd, raw.baseAddress!, raw.count, 0)
    }
  }

  private func route(method: String, path: String, body: [String: Any]) -> (Int, [String: Any]) {
    switch (method, path) {
    case ("GET", "/version"):
      return (200, ["version": "open-surge-core/0.4", "engine": "Open Surge"])
    case ("GET", "/configs"):
      if configStatus != 200 { return (configStatus, ["message": "Access denied."]) }
      return (200, ["mixed-port": 16152, "mode": mode])
    case ("PATCH", "/configs"):
      if let next = body["mode"] as? String { mode = next }
      return (200, ["mode": mode])
    case ("PUT", "/configs"):
      if rejectReload { return (400, ["message": "Fixture rejected the rule."]) }
      reloadedPayload = body["Payload"] as? String
      return (200, [:])
    case ("GET", "/connections"):
      lock.withLock { requests += 1 }
      return (
        200,
        [
          "uploadTotal": Int64(2048),
          "downloadTotal": Int64(8192),
          "ruleHits": [3, 10],
          "connections": [
            [
              "id": "101",
              "status": "Active",
              "upload": Int64(1024),
              "download": Int64(4096),
              "rule": "DOMAIN-SUFFIX",
              "rulePayload": "microsoft.com",
              "chains": ["Proxy", selectedPolicy],
              "metadata": [
                "host": "edge.microsoft.com",
                "destinationPort": "443",
                "process": "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
              ],
            ],
            [
              "id": "102",
              "status": "Active",
              "upload": Int64(512),
              "download": Int64(512),
              "rule": "FINAL",
              "rulePayload": "",
              "chains": ["DIRECT"],
              "metadata": [
                "host": "example.com",
                "destinationPort": "443",
                "process": "curl",
              ],
            ],
          ],
        ]
      )
    case ("DELETE", let p) where p.hasPrefix("/connections/"):
      killedIDs.append(String(p.dropFirst("/connections/".count)))
      return (200, [:])
    case ("GET", "/v1/policy_groups"):
      return (
        200,
        [
          "Proxy": ["type": "select", "name": "Proxy", "proxies": ["HK-01", "JP-01"], "now": selectedPolicy]
        ]
      )
    case ("GET", "/proxies"):
      return (
        200,
        [
          "proxies": [
            "Proxy": ["type": "Selector", "name": "Proxy", "now": selectedPolicy, "all": ["HK-01", "JP-01"]],
            "HK-01": ["type": "Trojan", "name": "HK-01", "alive": true],
          ]
        ]
      )
    case ("PUT", "/proxies/Proxy"):
      if let next = body["name"] as? String { selectedPolicy = next }
      return (200, [:])
    case ("POST", "/v1/policy_groups/test"):
      return (200, ["delays": ["HK-01": 28, "JP-01": 45], "received": body])
    case ("GET", "/rules"):
      return (
        200,
        [
          "rules": [
            ["index": 0, "rule": "DOMAIN-SUFFIX,microsoft.com,Proxy"],
            ["index": 1, "rule": "FINAL,DIRECT"],
          ]
        ]
      )
    case ("POST", "/rules/reset"):
      resetHits = true
      return (200, [:])
    case ("GET", "/v1/dns"):
      return (
        200,
        [
          "servers": ["1.1.1.1", "8.8.8.8"],
          "records": [["domain": "github.com", "data": ["140.82.114.4"], "ttl": 120]],
        ]
      )
    case ("POST", "/v1/dns/flush"):
      flushedCount = 12
      return (200, ["flushed": 12])
    case ("GET", "/v1/traffic"):
      return (200, ["uploadTotal": Int64(2048), "downloadTotal": Int64(8192), "activeConnections": 2])
    default:
      return (404, ["message": "unhandled mock route \(method) \(path)"])
    }
  }
}

final class CLITests: XCTestCase {
  private func decodeJSON(_ text: String) throws -> [String: Any] {
    try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
  }

  func testAgentDiscoveryAndLocalConfigWithoutCore() throws {
    let tools = try decodeJSON(OpenSurgeCLI.run(["mcp", "tools", "--read-only", "--json"]))
    let definitions = try XCTUnwrap(tools["tools"] as? [[String: Any]])
    XCTAssertEqual(Set(definitions.compactMap { $0["name"] as? String }),
      ["status", "policies", "traffic", "rules", "dns", "connections", "recent_connections", "profiles", "explain_route"])
    for flag in [true, false] {
      let result = try decodeJSON(OpenSurgeCLI.run(["mcp", "config"] + (flag ? ["--read-only"] : [])))
      let servers = try XCTUnwrap(result["mcpServers"] as? [String: [String: Any]])
      XCTAssertEqual(servers["open-surge"]?["args"] as? [String], flag ? ["--mcp", "--read-only"] : ["--mcp"])
    }
    XCTAssertThrowsError(try OpenSurgeCLI.run(["mcp", "--read-onyl"]))
  }

  func testAgentTrafficAndPaging() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let server = try MockCoreController()
    defer { server.stop() }
    try server.writeEngineConfig(to: dir)
    let status = try LocalControl.call("status", directory: dir)
    XCTAssertEqual(status["active"] as? Int, 2)
    XCTAssertEqual(status["download"] as? Int, 8192)
    _ = try OpenSurgeCLI.run(["status", "--json"], directory: dir)
    XCTAssertEqual(server.connectionRequests, 0)
    let raw = try LocalControl.call("connections", directory: dir)
    XCTAssertNotNil(raw["ruleHits"])
    let first = try LocalControl.call("connections", arguments: ["limit": 1], directory: dir)
    XCTAssertEqual(first["nextOffset"] as? Int, 1)
    XCTAssertEqual(first["total"] as? Int, 2)
    XCTAssertNil(first["ruleHits"])
    let second = try LocalControl.call("connections", arguments: ["offset": 1], directory: dir)
    XCTAssertNil(second["nextOffset"])
    let cli = try decodeJSON(OpenSurgeCLI.run(["conn", "list", "--offset", "1", "--json"], directory: dir))
    XCTAssertEqual(try LocalControl.json(cli), try LocalControl.json(second))
    let match = try LocalControl.call("connections", arguments: ["filter": "MICROSOFT"], directory: dir)
    XCTAssertEqual((match["connections"] as? [[String: Any]])?.first?["id"] as? String, "101")
    let empty = try LocalControl.call("connections", arguments: ["offset": Int.max], directory: dir)
    XCTAssertEqual(empty["count"] as? Int, 0)
    for invalid: [String: Any] in [["limit": true], ["limit": 0], ["limit": 501], ["offset": -1],
      ["filter": 1], ["offset": 1.5], ["typo": 1]] {
      XCTAssertThrowsError(try LocalControl.call("connections", arguments: invalid, directory: dir))
    }
    XCTAssertThrowsError(try OpenSurgeCLI.run(["conn", "list", "--offset", "-1"], directory: dir))
  }

  func testRuleAddUsesRootSourceLineAndPreservesSharedFiles() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let store = ProfileStore(directory: dir)
    defer { try? FileManager.default.removeItem(at: dir) }
    let root = "[Rule]\n#!include shared.conf\nFINAL,DIRECT\n[Host]\n"
    let shared = "[Rule]\nDOMAIN,first.test,DIRECT\nDOMAIN,second.test,DIRECT\n"
    try store.save(root, named: "Default")
    try store.save(shared, named: "shared")
    let rule = "DOMAIN,new.test,REJECT"
    _ = try OpenSurgeCLI.run(["rule", "add", rule], directory: dir, helperDirectory: PackagedCLITests.helpers)
    XCTAssertEqual(try store.text(for: "Default"), root.replacingOccurrences(of: "FINAL", with: rule + "\nFINAL"))
    XCTAssertEqual(try store.text(for: "shared"), shared)

    let inherited = "[Rule]\n#!include shared.conf"
    try store.save(inherited, named: "Default")
    try store.save(shared + "FINAL,DIRECT", named: "shared")
    XCTAssertThrowsError(try OpenSurgeCLI.run(["rule", "add", rule], directory: dir, helperDirectory: PackagedCLITests.helpers)) {
      XCTAssertTrue($0.localizedDescription.contains("shared.conf"))
    }
    XCTAssertEqual(try store.text(for: "Default"), inherited)
    XCTAssertEqual(try store.text(for: "shared"), shared + "FINAL,DIRECT")

    try store.save("[Rule]\n#!include end.conf", named: "shared")
    try store.save("[Rule]\nFINAL,DIRECT", named: "end")
    _ = try OpenSurgeCLI.run(["rule", "add", rule], directory: dir, helperDirectory: PackagedCLITests.helpers)
    XCTAssertEqual(try store.text(for: "Default"), "[Rule]\n" + rule + "\n#!include shared.conf")
    XCTAssertEqual(try store.text(for: "end"), "[Rule]\nFINAL,DIRECT")

    let combined = "[Rule]\n#!include earlier.conf, shared.conf"
    try store.save(combined, named: "Default")
    try store.save("[Rule]\nDOMAIN,earlier.test,DIRECT", named: "earlier")
    XCTAssertThrowsError(try OpenSurgeCLI.run(["rule", "add", rule], directory: dir, helperDirectory: PackagedCLITests.helpers)) {
      XCTAssertTrue($0.localizedDescription.contains("end.conf"))
    }
    XCTAssertEqual(try store.text(for: "Default"), combined)
  }

  func testRuleAddLegacyRejectionLeavesDiskIntactAndSubscriptionCannotBeOverwritten() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let store = ProfileStore(directory: dir)
    defer { try? FileManager.default.removeItem(at: dir) }
    let raw = "[Rule]\nFINAL,DIRECT"
    let rule = ["rule", "add", "DOMAIN,new.test,REJECT"]
    try store.save(raw, named: "Default")
    let rejecting = try MockCoreController(rejectReload: true)
    defer { rejecting.stop() }
    try rejecting.writeEngineConfig(to: dir)
    XCTAssertThrowsError(try OpenSurgeCLI.run(rule, directory: dir))
    XCTAssertEqual(try store.text(for: "Default"), raw)

    let subscription = "[Proxy Group]\nPick = select, policy-path=https://example.invalid/nodes\n[Rule]\nFINAL,Pick"
    try store.save(subscription, named: "Default")
    let legacy = try MockCoreController()
    defer { legacy.stop() }
    try legacy.writeEngineConfig(to: dir)
    XCTAssertThrowsError(try OpenSurgeCLI.run(rule, directory: dir))
    XCTAssertNil(legacy.reloadedPayload)
    XCTAssertEqual(try store.text(for: "Default"), subscription)

    let unauthorized = try MockCoreController(configStatus: 403)
    defer { unauthorized.stop() }
    try unauthorized.writeEngineConfig(to: dir)
    XCTAssertThrowsError(try OpenSurgeCLI.run(rule, directory: dir)) {
      XCTAssertEqual($0.localizedDescription, "Access denied.")
    }
    XCTAssertEqual(try store.text(for: "Default"), subscription)
  }

  func testConcurrentRuleAddsKeepBothRulesOfflineAndOnLegacyCore() async throws {
    actor StartTogether {
      var first: CheckedContinuation<Void, Never>?
      func wait() async {
        if let first { first.resume() }
        else { await withCheckedContinuation { first = $0 } }
      }
    }
    let first = "DOMAIN,one.test,REJECT", second = "DOMAIN,two.test,REJECT"
    for running in [false, true] {
      let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      let store = ProfileStore(directory: dir)
      defer { try? FileManager.default.removeItem(at: dir) }
      let existing = (0..<150).map { "DOMAIN,existing\($0).test,DIRECT" }
      try store.save((["[Rule]"] + existing + ["FINAL,DIRECT"]).joined(separator: "\n"), named: "Default")
      let legacy = running ? try MockCoreController() : nil
      defer { legacy?.stop() }
      try legacy?.writeEngineConfig(to: dir)
      let start = StartTogether()
      let edits = [first, second].map { rule in
        Task.detached {
          await start.wait()
          _ = try OpenSurgeCLI.run(["rule", "add", rule], directory: dir, helperDirectory: PackagedCLITests.helpers)
        }
      }
      for edit in edits { try await edit.value }
      let saved = try store.document(for: "Default").parsed().rules.map(\.engineRule)
      XCTAssertEqual(Array(saved.prefix(existing.count)), existing)
      XCTAssertEqual(Set(saved.dropFirst(existing.count).dropLast()), Set([first, second]))
      XCTAssertEqual(saved.last, "MATCH,DIRECT")
      if let legacy {
        let runtime = try decodeJSON(XCTUnwrap(legacy.reloadedPayload))
        XCTAssertEqual(runtime["rules"] as? [String], saved)
      }
    }
  }

  func testCLISubcommandsJSONAndProfileRuleAdd() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let store = ProfileStore(directory: dir)
    try """
    [Proxy]
    HK-01 = trojan, hk.example.com, 443, password=secret
    JP-01 = trojan, jp.example.com, 443, password=secret
    [Proxy Group]
    Proxy = select, HK-01, JP-01
    [Rule]
    DOMAIN-SUFFIX,microsoft.com,Proxy
    FINAL,DIRECT
    """.write(to: store.url(for: ProfileStore.defaultName), atomically: true, encoding: .utf8)

    let server = try MockCoreController()
    defer { server.stop() }
    try server.writeEngineConfig(to: dir)

    // status
    let statusOut = try OpenSurgeCLI.run(["status", "--json"], directory: dir)
    let statusJSON = try decodeJSON(statusOut)
    XCTAssertEqual(statusJSON["mode"] as? String, "rule")
    XCTAssertEqual(statusJSON["activeConnections"] as? Int, 2)
    XCTAssertEqual(statusJSON["profile"] as? String, "Default")

    // mode get & set
    XCTAssertEqual(try OpenSurgeCLI.run(["mode"], directory: dir), "rule")
    let modeJSON = try decodeJSON(try OpenSurgeCLI.run(["mode", "global", "--json"], directory: dir))
    XCTAssertEqual(modeJSON["mode"] as? String, "global")
    XCTAssertEqual(server.mode, "global")

    // proxy list, select, test
    let proxyListText = try OpenSurgeCLI.run(["proxy", "list"], directory: dir)
    XCTAssertTrue(proxyListText.contains("HK-01"))
    _ = try OpenSurgeCLI.run(["proxy", "select", "Proxy", "JP-01"], directory: dir)
    XCTAssertEqual(server.selectedPolicy, "JP-01")
    let testJSON = try decodeJSON(
      try OpenSurgeCLI.run(["proxy", "test", "Proxy", "--group", "--json"], directory: dir))
    let delays = try XCTUnwrap(testJSON["delays"] as? [String: Int])
    XCTAssertEqual(delays["HK-01"], 28)
    let probe = try LocalControl.call("test_policy", arguments: [
      "name": "Proxy", "is_group": true, "timeout": 2750, "url": "https://probe.test/"
    ], directory: dir)
    let received = try XCTUnwrap(probe["received"] as? [String: Any])
    XCTAssertEqual(received["group_name"] as? String, "Proxy")
    XCTAssertEqual(received["timeout"] as? Int, 2750)
    XCTAssertEqual(received["url"] as? String, "https://probe.test/")

    // conn list & kill
    let connJSON = try decodeJSON(
      try OpenSurgeCLI.run(["conn", "list", "--filter", "microsoft", "--json"], directory: dir))
    XCTAssertEqual(connJSON["count"] as? Int, 1)
    _ = try OpenSurgeCLI.run(["conn", "kill", "101"], directory: dir)
    XCTAssertEqual(server.killedIDs, ["101"])

    // rule list, reset, add (inserts before FINAL & reloads running core)
    let rulesJSON = try decodeJSON(try OpenSurgeCLI.run(["rule", "list", "--json"], directory: dir))
    XCTAssertEqual((rulesJSON["rules"] as? [[String: Any]])?.count, 2)
    _ = try OpenSurgeCLI.run(["rule", "reset"], directory: dir)
    XCTAssertTrue(server.resetHits)

    let addJSON = try decodeJSON(
      try OpenSurgeCLI.run(["rule", "add", "DOMAIN-SUFFIX,github.com,Proxy", "--json"], directory: dir))
    XCTAssertEqual(addJSON["reloaded"] as? Bool, true)
    XCTAssertNotNil(server.reloadedPayload)
    let savedRules = try Profile(try store.text(for: "Default")).rules.map {
      "\($0.type),\($0.value.isEmpty ? $0.policy : "\($0.value),\($0.policy)")"
    }
    XCTAssertEqual(savedRules, [
      "DOMAIN-SUFFIX,microsoft.com,Proxy",
      "DOMAIN-SUFFIX,github.com,Proxy",
      "FINAL,DIRECT",
    ])

    // dns list & flush, traffic, profile
    let dnsOut = try OpenSurgeCLI.run(["dns", "list"], directory: dir)
    XCTAssertTrue(dnsOut.contains("github.com"))
    let flushJSON = try decodeJSON(try OpenSurgeCLI.run(["dns", "flush", "--json"], directory: dir))
    XCTAssertEqual(flushJSON["flushed"] as? Int, 12)
    XCTAssertEqual(server.flushedCount, 12)

    let trafficJSON = try decodeJSON(try OpenSurgeCLI.run(["traffic", "--json"], directory: dir))
    XCTAssertEqual(trafficJSON["activeConnections"] as? Int, 2)

    let profileListJSON = try decodeJSON(try OpenSurgeCLI.run(["profile", "list", "--json"], directory: dir))
    XCTAssertEqual(profileListJSON["active"] as? String, "Default")

    // help & legacy --control compatibility
    XCTAssertTrue(try OpenSurgeCLI.run(["--help"], directory: dir).contains("surge-cli"))
    _ = try LocalControl.controlCommand(["mode", "rule"], directory: dir)
    XCTAssertEqual(server.mode, "rule")
  }
}
