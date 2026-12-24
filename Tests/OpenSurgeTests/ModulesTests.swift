import Foundation
import XCTest

@testable import OpenSurge

final class ModulesTests: XCTestCase {
  private let baseText = """
    [General]
    dns-server = 192.0.2.10
    [Host]
    home.test = 192.0.2.1
    [Rule]
    DOMAIN,base.test,DIRECT
    FINAL,DIRECT
    """
  private let moduleText = """
    #!name=Office
    #!system=mac
    #!arguments=server:192.0.2.11,action:REJECT
    [General]
    dns-server = %APPEND% {{{server}}}
    [Host]
    home.test = 198.51.100.1
    [Rule]
    DOMAIN,office.test,{{{action}}}
    DOMAIN,second.test,REJECT
    [Ruleset Office]
    DOMAIN,office.test
    """
  func testParametersOrderAndBaseEdit() throws {
    let file = URL(fileURLWithPath: "/tmp/base.conf")
    let base = try ProfileSource(file: file, contents: baseText)
    let office = ModuleInstance(
      id: "office", source: URL(string: "https://example.test/office.sgmodule"), text: moduleText,
      enabled: true, arguments: ["server": "127.0.0.1"])
    let network = ModuleInstance(
      id: "network", source: nil,
      text: "[General]\ndns-server = %INSERT% 198.51.100.9\n[Rule]\nDOMAIN,net.test,REJECT",
      enabled: true)
    let catalog = ModuleCatalog(entries: [network, office])
    let doc = try catalog.apply(to: base)
    let profile = try doc.parsed()
    XCTAssertEqual(profile.dns, ["198.51.100.9", "192.0.2.10", "127.0.0.1"])
    XCTAssertEqual(
      profile.rules.map(\.value), ["net.test", "office.test", "second.test", "base.test", ""])
    XCTAssertEqual(profile.hosts["home.test"], "198.51.100.1")
    XCTAssertEqual(profile.inlineRuleSets["Office"], ["DOMAIN,office.test"])
    XCTAssertEqual(
      try catalog.baseEdit(
        doc.text.replacingOccurrences(of: "base.test", with: "renamed.test"), base: base,
        effective: doc, file: file),
      baseText.replacingOccurrences(of: "base.test", with: "renamed.test"))
    XCTAssertThrowsError(
      try catalog.baseEdit(
        doc.text.replacingOccurrences(of: "second.test", with: "changed.test"), base: base,
        effective: doc, file: file))
    XCTAssertThrowsError(try SurgeModule("[Proxy]\nX = http,127.0.0.1,80"))
    XCTAssertThrowsError(try SurgeModule("#!arguments=x:1,x:2\n[Rule]\nDOMAIN,x,DIRECT"))
    XCTAssertThrowsError(
      try SurgeModule("[Rule]\nDOMAIN,{{{unknown}}},DIRECT").apply(
        to: base, source: file, overrides: [:]))
  }

  func testPanelScriptOriginAndCLIValidationCatalog() throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: root) }
    let profileFile = root.appendingPathComponent("main.conf")
    try baseText.write(to: profileFile, atomically: true, encoding: .utf8)
    let base = try ProfileSource(file: profileFile)
    let raw = """
      #!name=Report
      [Script]
      report = type=generic, script-path=assets/report.js
      [Panel]
      office = title=Office, script-name=report
      """
    let remote = try XCTUnwrap(URL(string: "https://example.test/modules/office.sgmodule"))
    let local = root.appendingPathComponent("reports/office.sgmodule")
    for origin in [remote, local] {
      let catalog = ModuleCatalog(entries: [
        ModuleInstance(id: "report", source: origin, text: raw, enabled: true)
      ])
      let result = try catalog.apply(to: base).parsed()
      XCTAssertEqual(
        result.ruleScripts["report"]?["path"] as? String,
        origin.isFileURL
          ? root.appendingPathComponent("reports/assets/report.js").path
          : "https://example.test/modules/assets/report.js")
      XCTAssertEqual(result.panels["office"]?["script-name"], "report")
      try catalog.save(root)
      XCTAssertEqual(
        try ModuleCatalog.validationDocument(file: profileFile, applicationDirectory: root).text,
        try catalog.apply(to: base).text)
    }
  }

  func testRequirementsSourceResolutionAndUpdates() async throws {
    let conditioned = """
      [Rule]
      DOMAIN,omitted.test,REJECT #!IOS-ONLY
      DOMAIN,visible.test,REJECT //!REQUIREMENT SYSTEM=='macOS'
      #!REQUIREMENT "SYSTEM=='iOS' OR CORE_VERSION<20" DOMAIN,unavailable.test,REJECT
      #!REQUIREMENT CORE_VERSION>=6008000 DOMAIN,available.test,REJECT
      """
    XCTAssertEqual(try SurgeModule(conditioned).sectionCounts(overrides: [:]), ["Rule": 2])
    XCTAssertEqual(try Profile(conditioned + "\nFINAL,DIRECT").rules.map(\.value), ["visible.test","available.test",""])

    let values: [String: ModuleRequirement.Value] = [
      "CORE_VERSION": .number(6_012_000), "SYSTEM": .text("macOS"),
      "DEVICE_NAME": .text("Office Mac"),
    ]
    for (expression, expected) in [
      ("CORE_VERSION>=6008000 AND (SYSTEM='macOS' || SYSTEM='iOS')", true),
      ("NOT DEVICE_NAME LIKE 'Office*'", false),
      ("DEVICE_NAME MATCHES 'Office M.c' && CORE_VERSION <> 20", true),
      ("CORE_VERSION < 22", false),
    ] {
      var req = try ModuleRequirement(expression, variables: values)
      XCTAssertEqual(try req.evaluate(), expected)
    }
    var unknown = try ModuleRequirement("UNSET = 42", variables: values)
    XCTAssertThrowsError(try unknown.evaluate())
    let remote = try XCTUnwrap(URL(string: "https://example.test/g/office.sgmodule"))
    let item = ModuleInstance(
      id: "office", source: remote, text: "#!name=Office\n[Rule]\nRULE-SET,ads.list,REJECT",
      enabled: true)
    let original = ModuleCatalog(entries: [item])
    let base = try ProfileSource(file: URL(fileURLWithPath: "/tmp/source.conf"), contents: baseText)
    XCTAssertEqual(
      try original.apply(to: base).parsed().rules.first?.value, "https://example.test/g/ads.list")
    let raw = "#!requirement=SYSTEM='iOS'\n[Rule]\nDOMAIN,office.example,REJECT"
    let checked = await original.checkUpdates { _ in raw }
    XCTAssertEqual(checked.changed, ["Office"])
    XCTAssertNotEqual(checked.candidate, original)
    XCTAssertThrowsError(try checked.candidate.apply(to: base))
    let bad = await original.checkUpdates { _ in "[Proxy]\nfoo=invalid" }
    XCTAssertEqual(bad.candidate, original)
    XCTAssertEqual(bad.errors.count, 1)
  }

  @MainActor func testModuleActivationAndInvalidChangeRollBack() async throws {
    let workspace = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
      .deletingLastPathComponent().deletingLastPathComponent()
    let helpers =
      ProcessInfo.processInfo.environment["OPENSURGE_TEST_HELPERS"].map { URL(fileURLWithPath: $0) }
      ?? workspace.appendingPathComponent("build/Open Surge.app/Contents/MacOS")
    guard
      FileManager.default.isExecutableFile(
        atPath: helpers.appendingPathComponent("open-surge-core").path)
    else { throw XCTSkip("Build macOS helpers first.") }
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let store = ProfileStore(directory: dir)
    try store.save(baseText, named: ProfileStore.defaultName)
    defer { try? FileManager.default.removeItem(at: dir) }
    let suite = UUID().uuidString
    let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
    let engine = Engine(profileDirectory: dir, helperDirectory: helpers, defaults: defaults)
    defer {
      engine.stop()
      defaults.removePersistentDomain(forName: suite)
    }
    var bound = false
    for _ in 0..<20 {
      if (try? engine.setPort(Int.random(in: 25000...55000))) != nil {
        bound = true
        break
      }
    }
    XCTAssertTrue(bound)
    await engine.start()
    _ = try XCTUnwrap(engine.running ? true : nil, engine.error ?? "core failed to start")
    let original = engine.modules
    var next = original
    next.entries.append(ModuleInstance(id: "office", source: nil, text: moduleText, enabled: true))
    try await engine.changeModules(next, from: original)
    XCTAssertEqual(engine.profile.rules.first?.value, "office.test")
    XCTAssertEqual(try ModuleCatalog.load(dir), next)
    let live = try await engine.api("/rules")
    XCTAssertTrue(String(describing: live).contains("office.test"))
    XCTAssertEqual(try store.text(for: ProfileStore.defaultName), baseText)
    var invalid = next
    invalid.entries[1].arguments = ["action": "missing-policy"]
    do {
      try await engine.changeModules(invalid, from: next)
      XCTFail("invalid policy committed")
    } catch {}
    XCTAssertEqual(engine.modules, next)
    XCTAssertEqual(try ModuleCatalog.load(dir), next)
    do {
      try await engine.changeModules(original, from: original)
      XCTFail("stale change committed")
    } catch {}
    try await engine.changeModules(original, from: next)
    XCTAssertEqual(engine.profile.rules.first?.value, "base.test")
  }

  @MainActor func testRunningModuleCLIAndHTTPTransactions() async throws {
    let workspace = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    let helpers = ProcessInfo.processInfo.environment["OPENSURGE_TEST_HELPERS"].map { URL(fileURLWithPath: $0) }
      ?? workspace.appendingPathComponent("build/Open Surge.app/Contents/MacOS")
    let cli = workspace.appendingPathComponent(".build/debug/OpenSurge")
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    let dir = root.appendingPathComponent("Library/Application Support/Open Surge")
    let store = ProfileStore(directory: dir)
    try store.save(baseText, named: ProfileStore.defaultName)
    let file = dir.appendingPathComponent("office.sgmodule")
    try moduleText.write(to: file, atomically: true, encoding: .utf8)
    let suite = UUID().uuidString
    let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
    let engine = Engine(profileDirectory: dir, helperDirectory: helpers, defaults: defaults)
    defer {
      engine.stop()
      defaults.removePersistentDomain(forName: suite)
      try? FileManager.default.removeItem(at: root)
    }
    for _ in 0..<20 {
      if (try? engine.setPort(Int.random(in: 25000...55000))) != nil { break }
    }
    await engine.start()
    _ = try XCTUnwrap(engine.running ? true : nil, engine.error ?? "Engine failed")
    func run(_ arguments: [String], command: String = "module") async throws -> [String: Any] {
      let data = try await Task.detached {
        let process = Process(), output = Pipe()
        process.executableURL = cli
        process.arguments = ["--raw", command] + arguments
        process.environment = ProcessInfo.processInfo.environment.merging(["CFFIXED_USER_HOME": root.path]) { _, new in new }
        process.standardOutput = output
        process.standardError = output
        try process.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw AppError(String(decoding: data, as: UTF8.self)) }
        return data
      }.value
      return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }
    let copy = root.appendingPathComponent("sample.conf")
    try baseText.write(to: copy, atomically: true, encoding: .utf8)
    _ = try await run(["create","Lab",copy.path], command: "profile")
    XCTAssertEqual(engine.profileName, "Lab")
    let preview = try await run(["explain","base.test"], command: "rule")
    XCTAssertEqual(preview["leaf"] as? String, "DIRECT")
    XCTAssertEqual(preview["index"] as? Int, 0)
    try baseText.replacingOccurrences(of: "base.test", with: "changed.test")
      .write(to: copy, atomically: true, encoding: .utf8)
    _ = try await run(["update","Lab",copy.path], command: "profile")
    XCTAssertEqual(engine.profile.rules.first?.value, "changed.test")
    do {
      _ = try await run(["delete","lab"], command: "profile")
      XCTFail("Deleted a case variant of the active profile")
    } catch {}
    _ = try await run(["use",ProfileStore.defaultName], command: "profile")
    let raw = try await run(["show","Lab"], command: "profile")
    XCTAssertTrue((raw["text"] as? String)?.contains("changed.test") == true)
    _ = try await run(["delete","Lab"], command: "profile")
    XCTAssertFalse(store.names().contains("Lab"))
    engine.live.entries = [Entry(text: "fixture one")]
    let events = try await run(["--limit","1","--filter","fixture"], command: "logs")
    let cursor = try XCTUnwrap(events["cursor"] as? String)
    engine.live.entries.insert(contentsOf: [Entry(text: "fixture three"), Entry(text: "fixture two")], at: 0)
    let page = try await run(["--limit","1","--cursor",cursor,"--filter","fixture"], command: "logs")
    XCTAssertEqual(page["more"] as? Bool, true)
    XCTAssertEqual((page["events"] as? [[String: Any]])?.first?["text"] as? String, "fixture two")
    let listing = try await run(["list"])
    XCTAssertEqual(listing["enabled"] as? [String], [])
    let detail = try await run(["show", "Office"])
    XCTAssertEqual(detail["type"] as? String, "local")
    XCTAssertEqual(detail["text"] as? String, moduleText)
    XCTAssertEqual(detail["arguments"] as? [String], ["action", "server"])
    XCTAssertEqual((detail["sections"] as? [String: Int])?["Rule"], 2)
    _ = try await run(["enable", "Office"])
    XCTAssertEqual(engine.profile.rules.first?.value, "office.test")
    XCTAssertTrue(try ModuleCatalog.load(dir).entries.contains { $0.title == "Office" && $0.enabled })
    let replacement = moduleText.replacingOccurrences(of: "office.test", with: "replaced.test")
    try replacement.write(to: file, atomically: true, encoding: .utf8)
    _ = try await run(["update", "Office"])
    let live = try await engine.api("/rules")
    XCTAssertTrue(String(describing: live).contains("replaced.test"))
    do {
      _ = try await engine.api("/v1/modules", method: "POST", body: ["Office": false, "missing": true])
      XCTFail("partial module update committed")
    } catch {}
    XCTAssertEqual(engine.profile.rules.first?.value, "replaced.test")
    _ = try await run(["disable", "Office"])
    XCTAssertEqual(engine.profile.rules.first?.value, "base.test")
    XCTAssertEqual(try store.text(for: ProfileStore.defaultName), baseText)
  }
}

extension ModulesTests {
  @MainActor func testLocalUDPProtectionSurvivesReload() async throws {
    let helpers = PackagedCLITests.helpers
    guard FileManager.default.isExecutableFile(atPath: helpers.appendingPathComponent("open-surge-core").path)
    else { throw XCTSkip("Build macOS helpers first.") }
    let suite = UUID().uuidString
    let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(suite)
    try ProfileStore(directory: dir).save("[Rule]\nFINAL,DIRECT", named: ProfileStore.defaultName)
    let engine = Engine(profileDirectory: dir, helperDirectory: helpers, defaults: defaults)
    defer {
      engine.stop()
      defaults.removePersistentDomain(forName: suite)
      try? FileManager.default.removeItem(at: dir)
    }
    for _ in 0..<20 {
      if (try? engine.setPort(Int.random(in: 25000...55000))) != nil { break }
    }
    XCTAssertEqual(engine.udpProtection, .rules)
    try await engine.setUDPProtection(.strict)
    await engine.start()
    guard engine.running else { return XCTFail(engine.error ?? engine.status) }
    let originalSession = try XCTUnwrap(engine.enhancedFlowToken)
    for policy in [UDPProtection.guarded, .strict, .rules] {
      try await engine.setUDPProtection(policy)
      XCTAssertTrue(engine.running)
      XCTAssertEqual(engine.enhancedFlowToken, originalSession)
      XCTAssertEqual(defaults.string(forKey: "udpProtection"), policy.rawValue)
      XCTAssertEqual(engine.udpProtection, policy)
      try await engine.applyBaseProfile("[Rule]\nDOMAIN,allow.test,DIRECT\nFINAL,DIRECT")
      for (host, port, expected) in [
        ("allow.test", 443, policy == .strict ? "REJECT" : "DIRECT"),
        ("192.0.2.1", 8443, policy == .guarded ? "REJECT" : "DIRECT"),
      ] {
        let result = try await engine.api("/v1/rules/explain", method: "POST",
          body: ["network": "udp", "host": host, "port": port])
        XCTAssertEqual(result["leaf"] as? String, expected)
      }
    }
  }
}
