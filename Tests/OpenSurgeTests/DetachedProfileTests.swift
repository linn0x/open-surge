import Foundation
import XCTest

@testable import OpenSurge

final class DetachedProfileTests: XCTestCase {
  private var directory: URL!
  override func setUpWithError() throws {
    directory = FileManager.default.temporaryDirectory.appendingPathComponent(
      UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
  }
  override func tearDownWithError() throws { try FileManager.default.removeItem(at: directory) }
  @discardableResult private func save(_ path: String, _ text: String) throws -> URL {
    let url = directory.appendingPathComponent(path)
    try FileManager.default.createDirectory(
      at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    try text.write(to: url, atomically: true, encoding: .utf8)
    return url
  }

  func testMixedSectionsAndRelativeNestedIncludesPreserveOrderAndSources() throws {
    let root = try save(
      "case.conf",
      "[Proxy]\n#!include parts/shared\n[Rule]\nDOMAIN,first,DIRECT\n#!include parts/shared, \"other rules.dconf\"\nFINAL,DIRECT"
    )
    try save(
      "parts/shared",
      "[Ignored]\n#!include missing\n[Proxy]\nEdge = http, localhost, 8080\n[Rule]\n#!include nested/leaf\nDOMAIN,middle,Edge"
    )
    try save("parts/nested/leaf", "[Rule]\n# a\nDOMAIN,nested,Edge")
    try save("other rules.dconf", "[Rule]\nDOMAIN,last,REJECT")
    let document = try ProfileSource(file: root)
    let profile = try document.parsed()
    XCTAssertEqual(profile.rules.map(\.value), ["first", "nested", "middle", "last", ""])
    XCTAssertEqual(profile.policies.first?["name"] as? String, "Edge")
    let line = document.lines[profile.rules[1].id]
    XCTAssertEqual(line.file.lastPathComponent, "leaf")
    XCTAssertEqual(line.number, 3)
    XCTAssertFalse(ProfileSource.containsInclude(document.text))
    XCTAssertEqual(document.includedFiles.count, 3)
    XCTAssertEqual(try Profile(document.text).rules.map(\.value), profile.rules.map(\.value))
  }

  func testChildErrorsMissingSectionsAndSymlinkCycle() throws {
    let root = try save("case.conf", "[Rule]\n#!include part\nFINAL,DIRECT")
    try save("part", "[Rule]\n# comment\nDOMAIN,test,Absent\n")
    XCTAssertThrowsError(try ProfileSource(file: root).parsed()) {
      XCTAssertTrue($0.localizedDescription.contains("part at #3"))
    }
    try save("part", "[Host]\nexample.org = 127.0.0.1")
    XCTAssertThrowsError(try ProfileSource(file: root)) {
      XCTAssertTrue($0.localizedDescription.contains("Section [Rule]"))
    }
    try save("part", "DOMAIN,test,DIRECT")
    XCTAssertThrowsError(try ProfileSource(file: root)) {
      XCTAssertTrue($0.localizedDescription.contains("Not a valid Surge profile"))
    }
    try FileManager.default.createSymbolicLink(
      at: directory.appendingPathComponent("alias"), withDestinationURL: root)
    try save("part", "[Rule]\n#!include alias")
    XCTAssertThrowsError(try ProfileSource(file: root)) {
      XCTAssertTrue($0.localizedDescription.contains("Cyclic #!include"))
    }
  }

  func testWildcardRulesetsAndRemoteIncludeIsolation() throws {
    let root = try save(
      "case.conf", "[Ruleset *]\n#!include sets\n[Rule]\nRULE-SET,Group,DIRECT\nFINAL,REJECT")
    try save(
      "sets",
      "[Other]\nskip\n[Ruleset Group]\nDOMAIN,example.org\n[Ruleset Second]\nDOMAIN,example.net")
    let document = try ProfileSource(file: root)
    XCTAssertEqual(try document.parsed().inlineRuleSets["Group"], ["DOMAIN,example.org"])
    XCTAssertEqual(try document.parsed().inlineRuleSets["Second"], ["DOMAIN,example.net"])
    let store = ProfileStore(directory: directory)
    try store.setRemoteSource(URL(string: "https://example.test/config")!, for: "case")
    XCTAssertThrowsError(try store.document(for: "case")) {
      XCTAssertTrue(
        $0.localizedDescription.contains("downloaded profile cannot include local files"))
    }
  }

  func testPortableSnapshotKeepsPolicySourceAndLineRequirements() throws {
    let root = try save("work.conf", "[Proxy Group]\n#!include nested/groups.conf\n[Rule]\nFINAL,Group")
    let child = try save("nested/groups.conf", "[Proxy Group]\n  Group = select, policy-path=nodes.txt   #!MACOS-ONLY")
    let nodes = child.deletingLastPathComponent().appendingPathComponent("nodes.txt")
    let text = try ProfileSource(file: root).importSnapshot()
    XCTAssertTrue(text.contains("   #!MACOS-ONLY"))
    let moved = try ProfileSource(file: save("exported/copy.conf", text))
    XCTAssertEqual(try moved.parsed().policyPaths.map(\.path), [nodes.absoluteString])

    let origin = URL(string: "https://provider.test/work/main.conf")!
    let quoted = "#!REQUIREMENT CORE_VERSION>=1 Group = select, policy-path=\"nodes,a?x=1\" # region, fast"
    let doc = try ProfileSource(file: root, contents: "[Proxy Group]\n" + quoted + "\n[Rule]\nFINAL,Group")
    let remote = try doc.importSnapshot(origin: origin)
    XCTAssertTrue(remote.contains(quoted.replacingOccurrences(of: "nodes,a?x=1", with: "https://provider.test/work/nodes,a?x=1")))
    XCTAssertEqual(try Profile(remote).policyPaths.map(\.path), ["https://provider.test/work/nodes,a?x=1"])
  }

  @MainActor func testLinkedProfileStaysIntactWhenCreatingEditableSnapshot() async throws {
    let root = try save("Default.conf", "[Rule]\n#!include policy.dconf\nFINAL,DIRECT")
    let child = try save("policy.dconf", "[Rule]\nDOMAIN,local,REJECT")
    let helpers =
      ProcessInfo.processInfo.environment["OPENSURGE_TEST_HELPERS"].map { URL(fileURLWithPath: $0) }
      ?? URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
      .deletingLastPathComponent().appendingPathComponent("build/Open Surge.app/Contents/MacOS")
    guard
      ["open-surge-core", "debug-proxy"].allSatisfy({
        FileManager.default.isExecutableFile(atPath: helpers.appendingPathComponent($0).path)
      })
    else { throw XCTSkip("Build the validation helpers to test snapshot editing.") }
    let engine = Engine(profileDirectory: directory, helperDirectory: helpers)
    XCTAssertEqual(engine.profileIncludes.map(\.lastPathComponent), ["policy.dconf"])
    XCTAssertEqual(
      engine.source.components(separatedBy: "\n")[engine.profile.rules[0].id], "DOMAIN,local,REJECT"
    )
    let edit = engine.source.replacingOccurrences(
      of: "DOMAIN,local,REJECT", with: "DOMAIN,local,DIRECT")
    do {
      try await engine.apply(edit)
      XCTFail("Modified linked root")
    } catch {}
    try await engine.createProfile(name: "Snapshot", text: edit)
    XCTAssertTrue(engine.profileIncludes.isEmpty)
    XCTAssertEqual(engine.profileName, "Snapshot")
    XCTAssertEqual(
      try String(contentsOf: root, encoding: .utf8), "[Rule]\n#!include policy.dconf\nFINAL,DIRECT")
    XCTAssertEqual(try String(contentsOf: child, encoding: .utf8), "[Rule]\nDOMAIN,local,REJECT")
    XCTAssertFalse(ProfileSource.containsInclude(try engine.profiles.text(for: "Snapshot")))
    try await engine.switchProfile(to: "Default")
    XCTAssertEqual(engine.profile.rules.first?.policy, "REJECT")
  }
}
