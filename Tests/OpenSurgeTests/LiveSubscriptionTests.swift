import Foundation
import XCTest

@testable import OpenSurge

private final class SubscriptionPeers {
  let folder: URL
  let origin, first, second, port: Int
  private let process = Process()
  private let lifetime = Pipe()

  init(folder: URL, xray: URL? = nil) throws {
    self.folder = folder
    let script = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
      .deletingLastPathComponent().appendingPathComponent("Fixtures/subscription_peers.py")
    let output = Pipe()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
    process.arguments = ["-I", "-u", script.path, folder.path] + (xray.map { [$0.path] } ?? [])
    process.standardOutput = output
    process.standardInput = lifetime
    try process.run()
    do {
      let ports = try JSONDecoder().decode([Int].self, from: output.fileHandleForReading.availableData)
      guard ports.count == 4 else { throw AppError("Missing loopback fixture ports.") }
      (origin, first, second, port) = (ports[0], ports[1], ports[2], ports[3])
    } catch {
      try? lifetime.fileHandleForWriting.close()
      process.waitUntilExit()
      throw error
    }
  }

  deinit {
    try? lifetime.fileHandleForWriting.close()
    process.waitUntilExit()
  }

  func serve(_ file: String, _ body: String) throws {
    try body.write(to: folder.appendingPathComponent(file), atomically: true, encoding: .utf8)
  }

  var feedURL: URL { URL(string: "http://127.0.0.1:\(origin)/feed/main")! }
  var general: String { "[General]\ninternet-test-url = http://127.0.0.1:\(origin)/probe\n" }
  func clash(_ nodes: [(String, Int)]) -> String {
    "proxies:\n" + nodes.map { "  - {name: \($0.0), type: http, server: 127.0.0.1, port: \($0.1)}" }.joined(separator: "\n")
  }

  /// The origin itself echoes the selected peer's header. A DIRECT connection
  /// to the same URL returns "direct" and cannot satisfy this assertion.
  func checkRoute(_ peer: String, destinationPort: Int? = nil, file: StaticString = #filePath, line: UInt = #line) throws {
    let nonce = UUID().uuidString
    let curl = Process(), output = Pipe()
    curl.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
    curl.arguments = ["--silent", "--show-error", "--fail", "--max-time", "5", "--noproxy", "",
                      "--proxy", "http://127.0.0.1:\(port)", "http://127.0.0.1:\(destinationPort ?? origin)/\(nonce)"]
    curl.standardOutput = output
    try curl.run()
    let data = output.fileHandleForReading.readDataToEndOfFile()
    curl.waitUntilExit()
    XCTAssertEqual(curl.terminationStatus, 0, file: file, line: line)
    XCTAssertEqual(String(decoding: data, as: UTF8.self), "\(peer) /\(nonce)", file: file, line: line)
  }
}

@MainActor final class LiveSubscriptionTests: XCTestCase {
  private var temp: URL!
  private var defaultsID: String!
  private var defaults: UserDefaults!
  private var helpers: URL!
  private var peers: SubscriptionPeers!
  private var engine: Engine!

  private func setupEngine(withXray: Bool = false) throws {
    let workspace = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
      .deletingLastPathComponent().deletingLastPathComponent()
    helpers = ProcessInfo.processInfo.environment["OPENSURGE_TEST_HELPERS"].map { URL(fileURLWithPath: $0) }
      ?? workspace.appendingPathComponent("build/Open Surge.app/Contents/MacOS")
    guard ["open-surge-core", "debug-proxy"].allSatisfy({
      FileManager.default.isExecutableFile(atPath: helpers.appendingPathComponent($0).path)
    }) else { throw XCTSkip("Build the application helpers to exercise subscription forwarding.") }
    defaultsID = UUID().uuidString
    temp = FileManager.default.temporaryDirectory.appendingPathComponent(defaultsID)
    try FileManager.default.createDirectory(at: temp, withIntermediateDirectories: true)
    defaults = try XCTUnwrap(UserDefaults(suiteName: defaultsID))
    let xray = helpers.appendingPathComponent("xray")
    if withXray && !FileManager.default.isExecutableFile(atPath: xray.path) {
      throw XCTSkip("Build the bundled Xray helper to exercise the gRPC subscription.")
    }
    peers = try SubscriptionPeers(folder: temp, xray: withXray ? xray : nil)
    defaults.set(peers.port, forKey: "proxyPort")
    engine = freshEngine()
  }

  private func freshEngine(
    download: @escaping (URL) async throws -> String = RemoteProfile.downloadSubscription
  ) -> Engine {
    Engine(profileDirectory: temp.appendingPathComponent("profile"), helperDirectory: helpers,
           defaults: defaults, subscriptionDownload: download)
  }

  private func close() {
    engine?.stop()
    engine = nil
    peers = nil
    if let defaultsID { defaults?.removePersistentDomain(forName: defaultsID) }
    if let temp { try? FileManager.default.removeItem(at: temp) }
  }

  private func start() async throws {
    await engine.start()
    guard engine.running else { throw AppError(engine.error ?? engine.status) }
  }

  func testGeoIPUpdateChangesLiveRouteAndKeepsOfflineCopyOnFailure() async throws {
    defer { close() }
    try setupEngine()
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    let fixture = try Data(contentsOf: root.appendingPathComponent("NativeCore/testdata/geoip/Country.mmdb"))
    let served = temp.appendingPathComponent("country.mmdb")
    try fixture.write(to: served)
    let url = URL(string: "http://127.0.0.1:\(peers.origin)/geo/Country.mmdb")!
    let source = peers.general + """
      geoip-maxmind-url = \(url.absoluteString)
      disable-geoip-db-auto-update = true
      [Rule]
      GEOIP,US,REJECT,no-resolve
      IP-CIDR,192.0.2.42/32,REJECT-DROP,no-resolve
      FINAL,REJECT-DROP
      """
    try await engine.applyBaseProfile(source)
    let database = GeoIPCountryDatabase(folder: engine.folder, source: url)
    func expectRoute(_ policy: String) async throws {
      let request = Process()
      request.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
      request.arguments = ["-s", "--max-time", "3", "--noproxy", "", "-x", "http://127.0.0.1:\(peers.port)", "http://192.0.2.42/"]
      request.standardOutput = FileHandle.nullDevice
      try request.run()
      request.waitUntilExit()
      let history = try await engine.api("/history")
      let entries = try XCTUnwrap(history["connections"] as? [[String: Any]])
      let row = entries.first {
        let metadata = $0["metadata"] as? [String: Any]
        return metadata?["destinationIP"] as? String == "192.0.2.42" || metadata?["host"] as? String == "192.0.2.42"
      }
      XCTAssertEqual((row?["chains"] as? [String])?.last, policy)
    }
    try await start()
    XCTAssertNil(database.current)
    try await expectRoute("REJECT-DROP")
    // The asynchronous external IP lookup can hit FINAL during the update.
    // Compare only the country rule and the fixture IP's own fallback rule.
    func fixtureRuleHits() async throws -> ArraySlice<Int> {
      let response = try await engine.api("/connections")
      let hits = try XCTUnwrap(response["ruleHits"] as? [Int])
      XCTAssertEqual(hits.count, 3)
      return hits.prefix(2)
    }
    let oldCounters = try await fixtureRuleHits()
    try await engine.updateGeoIP()
    let newCounters = try await fixtureRuleHits()
    XCTAssertGreaterThanOrEqual(try XCTUnwrap(oldCounters.last), 1)
    XCTAssertEqual(newCounters, oldCounters)
    let cached = try XCTUnwrap(database.current)
    XCTAssertEqual(try Data(contentsOf: cached), fixture)
    try await expectRoute("REJECT")
    try Data("Provider maintenance".utf8).write(to: served, options: .atomic)
    do { try await engine.updateGeoIP(); XCTFail("Invalid country refresh succeeded") }
    catch { XCTAssertEqual(database.current, cached) }
    try await expectRoute("REJECT")
    engine.stop()
    try await start()
    try await expectRoute("REJECT")

    // A different provider gets its own cache and can refresh automatically.
    try fixture.write(to: served, options: .atomic)
    let alternate = URL(string: url.absoluteString + "?provider=2")!
    try await engine.applyBaseProfile(source.replacingOccurrences(of: url.absoluteString, with: alternate.absoluteString)
      .replacingOccurrences(of: "update = true", with: "update = false"))
    let automatic = GeoIPCountryDatabase(folder: engine.folder, source: alternate)
    for _ in 0..<100 where automatic.current == nil {
      try await Task.sleep(nanoseconds: 100_000_000)
    }
    XCTAssertNotNil(automatic.current)
    try await expectRoute("REJECT")
  }

  func testBase64VLESSSubscriptionForwardsThroughBundledGRPCPeer() async throws {
    defer { close() }
    try setupEngine(withXray: true)
    try await engine.importRemoteProfile(name: "gRPC", source: peers.feedURL)
    try await engine.apply(peers.general + engine.source)
    try await start()
    try await engine.select(group: "Subscription", policy: "Market")
    // Only the reference peer can forward port 1 to the fixture origin.
    try peers.checkRoute("direct", destinationPort: 1)
  }

  func testClashFeedSelectionLiveReplacementOfflineAndRestart() async throws {
    defer { close() }
    try setupEngine()
    try peers.serve("main", peers.clash([("First", peers.first), ("Second", peers.second)]))
    try await engine.importRemoteProfile(name: "Provider", source: peers.feedURL)
    XCTAssertEqual(engine.profileName, "Provider")
    // Keep the engine's start-up DIRECT connectivity check on the fixture origin.
    try await engine.apply(peers.general + engine.source)
    try await start()
    try await engine.select(group: "Subscription", policy: "Second")
    try peers.checkRoute("second")
    try await engine.select(group: "Subscription", policy: "First")
    try peers.checkRoute("first")

    try peers.serve("main", peers.clash([("Replacement", peers.second)]))
    try await engine.refreshRemoteProfile("Provider")
    XCTAssertEqual(engine.profile.policies.compactMap { $0["name"] as? String }, ["Replacement"])
    try peers.checkRoute("second")
    let saved = try engine.profiles.text(for: "Provider")
    try peers.serve("main", "<html>login</html>")
    for load: (URL) async throws -> String in [
      RemoteProfile.downloadSubscription, { _ in throw URLError(.notConnectedToInternet) },
    ] {
      do {
        try await engine.refreshRemoteProfile("Provider", download: load)
        XCTFail("An unusable top-level subscription should fail to refresh")
      } catch {}
      XCTAssertEqual(try engine.profiles.text(for: "Provider"), saved)
      try peers.checkRoute("second")
    }
    engine.stop()
    engine = freshEngine()
    XCTAssertEqual(engine.profileName, "Provider")
    XCTAssertEqual(engine.source, saved)
    try await engine.apply(peers.general + engine.source)
    try await start()
    try peers.checkRoute("second")
  }

  func testCLIRuleAddPublishesWithLiveSubscriptionAndRollsBackRejectedRule() async throws {
    defer { close() }
    try setupEngine()
    try peers.serve("main", peers.clash([("First", peers.first), ("Second", peers.second)]))
    let base = peers.general + "[Proxy Group]\nPick = select, policy-path=\(peers.feedURL.absoluteString)\n[Rule]\nFINAL,Pick"
    try await engine.applyBaseProfile(base)
    try await start()
    try await engine.select(group: "Pick", policy: "Second")
    try peers.checkRoute("second")
    let directory = engine.profiles.directory, helperDirectory = try XCTUnwrap(helpers)
    func add(_ rule: String) async throws -> String {
      try await Task.detached {
        try OpenSurgeCLI.run(["rule", "add", rule, "--json"], directory: directory, helperDirectory: helperDirectory)
      }.value
    }
    let rule = "DOMAIN,fixture.invalid,REJECT"
    let result = try await add(rule)
    let json = try JSONSerialization.jsonObject(with: Data(result.utf8)) as? [String: Any]
    XCTAssertEqual(json?["reloaded"] as? Bool, true)
    let saved = base.replacingOccurrences(of: "FINAL,Pick", with: rule + "\nFINAL,Pick")
    XCTAssertEqual(try engine.profiles.text(for: "Default"), saved)
    XCTAssertEqual(engine.source, saved)
    XCTAssertEqual(engine.profile.rules.first?.engineRule, rule)
    let configs = try await engine.api("/configs")
    XCTAssertEqual(configs["profile-rule-editor"] as? Bool, true)
    do {
      _ = try await add("IP-CIDR,invalid-network,DIRECT")
      XCTFail("The core should reject the invalid CIDR")
    } catch {
      XCTAssertTrue(error.localizedDescription.contains("CIDR"), error.localizedDescription)
    }
    XCTAssertEqual(try engine.profiles.text(for: "Default"), saved)
    XCTAssertEqual(engine.source, saved)
    let live = try await engine.api("/rules")
    XCTAssertEqual((live["rules"] as? [[String: Any]])?.compactMap { $0["rule"] as? String }, [rule, "MATCH,Pick"])
    try peers.checkRoute("second")

    engine.stop()
    XCTAssertNotNil(LocalControl.runningEngineInfo(directory: directory))
    let offline = try await add("DOMAIN,offline.invalid,DIRECT")
    let offlineJSON = try JSONSerialization.jsonObject(with: Data(offline.utf8)) as? [String: Any]
    XCTAssertEqual(offlineJSON?["reloaded"] as? Bool, false)
    XCTAssertTrue(try engine.profiles.text(for: "Default").contains("DOMAIN,offline.invalid,DIRECT\nFINAL,Pick"))
  }

  func testRedirectedProfilesResolveRootAndNestedResourcesAndKeepRefreshAddress() async throws {
    defer { close() }
    try setupEngine()
    let entry = URL(string: "http://127.0.0.1:\(peers.origin)/entry/config")!
    let root = peers.general + "[Proxy Group]\nPick = select, policy-path=nodes\n[Rule]\nFINAL,Pick"
    try peers.serve("main", root)
    try peers.serve("root-nodes", peers.clash([("AtRoot", peers.first)]))
    try await engine.importRemoteProfile(name: "Redirected", source: entry)
    XCTAssertEqual(engine.profiles.remoteSource(for: "Redirected"), entry)
    XCTAssertEqual(engine.profile.policies.first?["name"] as? String, "AtRoot")

    try peers.serve("main", root.replacingOccurrences(of: "Pick = select, policy-path=nodes", with: "#!include groups"))
    try peers.serve("groups", "[Proxy Group]\nPick = select, policy-path=nodes")
    try peers.serve("child-nodes", peers.clash([("AtChild", peers.second)]))
    try await engine.refreshRemoteProfile("Redirected")
    XCTAssertEqual(engine.profiles.remoteSource(for: "Redirected"), entry)
    XCTAssertEqual(engine.profile.policies.first?["name"] as? String, "AtChild")
    try await start()
    try peers.checkRoute("second")
  }

  func testExternalPolicyPathRelativeToRemoteProfileAndDurableFallback() async throws {
    defer { close() }
    try setupEngine()
    let profile = peers.general + "[Proxy Group]\nPick = select, policy-path=nodes, update-interval=0\n[Rule]\nFINAL,Pick"
    try peers.serve("main", profile)
    try peers.serve("nodes", peers.clash([("External", peers.first)]))
    try await engine.importRemoteProfile(name: "External", source: peers.feedURL)
    try await start()
    try await engine.select(group: "Pick", policy: "External")
    try peers.checkRoute("first")

    try peers.serve("nodes", peers.clash([("Updated", peers.second)]))
    try await engine.refreshSubscriptions()
    XCTAssertEqual(engine.profile.policies.compactMap { $0["name"] as? String }, ["Updated"])
    try peers.checkRoute("second")
    try peers.serve("nodes", "<html>not a policy subscription</html>")
    try await engine.refreshSubscriptions()
    XCTAssertTrue(engine.profileWarnings.contains { $0.contains("last saved") })
    try peers.checkRoute("second")

    // The line parses, but the native Trojan adapter requires a password.
    // Even a cold start must retain the previously verified combination.
    try peers.serve("nodes", "Broken = trojan, 127.0.0.1, 443")
    engine.stop()
    engine = freshEngine()
    try await start()
    XCTAssertEqual(engine.profile.policies.compactMap { $0["name"] as? String }, ["Updated"])
    try peers.checkRoute("second")

    engine.stop()
    engine = freshEngine(download: { _ in throw URLError(.notConnectedToInternet) })
    XCTAssertEqual(engine.profile.policies.compactMap { $0["name"] as? String }, ["Updated"])
    try await start()
    try await engine.refreshSubscriptions()
    XCTAssertTrue(engine.profileWarnings.contains { $0.contains("last saved") })
    try peers.checkRoute("second")
  }
}
