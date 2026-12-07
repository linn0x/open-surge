import Foundation
import XCTest

@testable import OpenSurge

final class ProfileWorkflowTests: XCTestCase {
  private var directory: URL!
  private var store: ProfileStore!
  override func setUpWithError() throws {
    directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    store = ProfileStore(directory: directory)
  }
  override func tearDownWithError() throws {
    if FileManager.default.fileExists(atPath: directory.path) {
      try FileManager.default.removeItem(at: directory)
    }
  }
  func testLegacyDefaultAndPersistedSelection() throws {
    XCTAssertEqual(store.names(), ["Default"])
    XCTAssertEqual(store.selected(), "Default")
    XCTAssertEqual(try store.text(for: "Default"), Profile.initial)
    let legacy = "[Rule]\r\nFINAL,DIRECT"
    try store.save(legacy, named: "Default")
    try store.save("[Rule]\nFINAL,REJECT", named: "Office", creating: true)
    try store.select("Office")
    let reopened = ProfileStore(directory: directory)
    XCTAssertEqual(reopened.selected(), "Office")
    XCTAssertEqual(reopened.names(), ["Default", "Office"])
    try reopened.save("[Rule]\nFINAL,DIRECT # edited", named: "Office")
    XCTAssertEqual(try reopened.text(for: "Default"), Profile.normalize(legacy))
    try FileManager.default.removeItem(at: reopened.url(for: "Office"))
    XCTAssertEqual(reopened.selected(), "Default")
  }
  func testStorageRejectsDuplicateUnsafeAndLinkedNames() throws {
    XCTAssertThrowsError(try store.save("x", named: "Default", creating: true))
    try store.save("original", named: "Office", creating: true)
    XCTAssertThrowsError(try store.save("replacement", named: "office", creating: true))
    XCTAssertEqual(try store.text(for: "Office"), "original")
    for name in ["../bad", "a/b", ".hidden", "dash\ntest", "  ", "name:", " name"] {
      XCTAssertThrowsError(try store.save("x", named: name))
    }
    let link = directory.appendingPathComponent("Link.conf")
    try FileManager.default.createSymbolicLink(
      at: link, withDestinationURL: store.url(for: "Office"))
    XCTAssertFalse(store.names().contains("Link"))
    XCTAssertThrowsError(try store.save("changed", named: "Link"))
    XCTAssertEqual(try store.text(for: "Office"), "original")
    let attrs = try FileManager.default.attributesOfItem(atPath: store.url(for: "Office").path)
    XCTAssertEqual(attrs[.posixPermissions] as? Int, 0o600)
  }
  func testRemoteSourcePersistenceAndDownloadFormat() throws {
    let source = try RemoteProfile.url("https://example.test/config?subscription=sample")
    try store.save(Profile.initial, named: "Remote", creating: true)
    try store.setRemoteSource(source, for: "Remote")
    XCTAssertEqual(ProfileStore(directory: directory).remoteSource(for: "Remote"), source)
    XCTAssertEqual(store.names(), ["Default", "Remote"])
    try store.setRemoteSource(nil, for: "Remote")
    XCTAssertNil(store.remoteSource(for: "Remote"))
    for input in ["file:///tmp/example", "http://example.test/config", "example.test", "https:///"]
    {
      XCTAssertThrowsError(try RemoteProfile.url(input))
    }
    XCTAssertEqual(
      try RemoteProfile.decode(Data([0xef, 0xbb, 0xbf]) + Data("a\r\nb".utf8)), "a\nb")
    XCTAssertThrowsError(try RemoteProfile.decode(Data([0xff])))
  }
  func testEditingPreservesSurroundingLinesAndRejectsStaleEdits() throws {
    let source = "[Host]\n    dev.test = 127.0.0.1 # test host\n\n[Rule]\nFINAL,DIRECT\n"
    let document = ProfileDocument(source)
    let host = try XCTUnwrap(document.entries.first)
    let updated = try document.update(
      section: "Host", original: host, value: "dev.test = 127.0.0.2")
    XCTAssertEqual(updated, source.replacingOccurrences(of: "127.0.0.1", with: "127.0.0.2"))
    XCTAssertEqual(try Profile(updated).hosts["dev.test"], "127.0.0.2")
    XCTAssertThrowsError(
      try ProfileDocument(updated).update(section: "Host", original: host, value: nil))
    XCTAssertThrowsError(try document.update(section: "Rule", original: host, value: nil))
    XCTAssertThrowsError(
      try document.update(section: "Host", original: host, value: "a = b\n[Rule]"))
    let fresh = ProfileDocument(updated)
    let removed = try fresh.update(section: "Host", original: fresh.entries.first, value: nil)
    XCTAssertNil(try Profile(removed).hosts["dev.test"])
  }
  func testAddingEntriesToExistingAndMissingSections() throws {
    let source = "[Host]\n# local\n\n[Rule]\nFINAL,DIRECT"
    let initial = ProfileDocument(source)
    let first = try initial.update(section: "Host", original: nil, value: "test.local = 127.0.0.1")
    XCTAssertEqual(try Profile(first).hosts["test.local"], "127.0.0.1")
    let added = try ProfileDocument(first).update(
      section: "Proxy", original: nil, value: "Example = http, example.test, 8080")
    let parsed = try Profile(added)
    XCTAssertEqual(parsed.policies.first?["name"] as? String, "Example")
    XCTAssertEqual(parsed.rules.last?.policy, "DIRECT")
    XCTAssertTrue(added.contains("# local"))
  }

  func testEditingQuotedValuesPreservesOnlyTheRealComment() throws {
    for marker in ["#", ";", "//"] {
      let original = "Node = http, example.test, 80, password=\"alpha \(marker) beta\""
      let replacement = "Node = http, example.test, 80, password=\"new\""
      let comment = "\t\(marker) retained"
      let source = "[Proxy]\n  " + original + comment + "\n[Rule]\nFINAL,Node"
      let document = ProfileDocument(source)
      let entry = try XCTUnwrap(document.entries.first)
      XCTAssertEqual(entry.value, original)
      XCTAssertEqual(entry.comment, comment)
      let edited = try document.update(section: "Proxy", original: entry, value: replacement)
      XCTAssertEqual(edited, source.replacingOccurrences(of: original, with: replacement))
      XCTAssertEqual(try Profile(edited).policies.first?["password"] as? String, "new")
    }
  }

  func testManagedConfigDirectiveHeaderParsesCleanlyWhileUnknownDirectivesFail() throws {
    let subscription = """
      \u{feff}#!MANAGED-CONFIG https://example.org/surge?token=abc interval=86400 strict=false
      [General]
      loglevel = notify
      [Rule]
      FINAL,DIRECT
      """
    let document = try ProfileSource(file: store.url(for: "Remote"), contents: subscription)
    let profile = try document.parsed()
    XCTAssertEqual(profile.rules.last?.policy, "DIRECT")

    let lowercase = "#!managed-config https://example.org/surge\n[Rule]\nFINAL,REJECT"
    XCTAssertEqual(try Profile(lowercase).rules.last?.policy, "REJECT")

    let unknown = "#!UNKNOWN-DIRECTIVE foo\n[Rule]\nFINAL,DIRECT"
    XCTAssertThrowsError(try Profile(unknown))
  }
}
