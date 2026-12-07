import Darwin
import Foundation
import XCTest

@testable import OpenSurge

private actor DelayedDownload {
  private var result: CheckedContinuation<String, Never>?
  private var observer: CheckedContinuation<Void, Never>?
  func fetch() async -> String {
    await withCheckedContinuation { continuation in
      result = continuation
      observer?.resume()
      observer = nil
    }
  }
  func waitUntilPending() async {
    if result != nil { return }
    await withCheckedContinuation { observer = $0 }
  }
  func reply(_ text: String) {
    result?.resume(returning: text)
    result = nil
  }
}

final class LiveProfileTests: XCTestCase {
  private func localPort() throws -> Int {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { throw POSIXError(.EMFILE) }
    defer { close(fd) }
    var address = sockaddr_in()
    address.sin_family = sa_family_t(AF_INET)
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    var size = socklen_t(MemoryLayout<sockaddr_in>.size)
    let result = withUnsafeMutablePointer(to: &address) { ptr in
      ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { addr in
        guard Darwin.bind(fd, addr, size) == 0 else { return -1 as Int32 }
        return getsockname(fd, addr, &size)
      }
    }
    guard result == 0 else { throw POSIXError(.EADDRNOTAVAIL) }
    return Int(UInt16(bigEndian: address.sin_port))
  }

  @MainActor func testRunningProfileSwitchAndRemoteRefreshRollback() async throws {
    let workspace = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
      .deletingLastPathComponent().deletingLastPathComponent()
    let bundled = workspace.appendingPathComponent("build/Open Surge.app/Contents/MacOS")
    let helpers =
      ProcessInfo.processInfo.environment["OPENSURGE_TEST_HELPERS"].map { URL(fileURLWithPath: $0) }
      ?? bundled
    guard
      ["open-surge-core", "debug-proxy"].allSatisfy({
        FileManager.default.isExecutableFile(atPath: helpers.appendingPathComponent($0).path)
      })
    else {
      throw XCTSkip("Build the application helpers to verify live profile switching.")
    }
    let id = UUID().uuidString
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(id)
    let defaults = try XCTUnwrap(UserDefaults(suiteName: id))
    defaults.set(try localPort(), forKey: "proxyPort")
    let engine = Engine(profileDirectory: directory, helperDirectory: helpers, defaults: defaults)
    defer {
      engine.stop()
      defaults.removePersistentDomain(forName: id)
      try? FileManager.default.removeItem(at: directory)
    }
    let url = try RemoteProfile.url("https://example.test/surge.conf")
    let reject = "[Rule]\nFINAL,REJECT"
    let direct = "[Rule]\nFINAL,DIRECT"
    try await engine.createProfile(name: "Office", text: reject, remoteSource: url)
    await engine.start()
    XCTAssertTrue(engine.running, engine.error ?? engine.status)
    guard engine.running else { return }
    let initialRules = try await engine.api("/rules")
    XCTAssertNotNil((initialRules["rules"] as? [[String: Any]])?.first)
    try await engine.switchProfile(to: "Default")
    try await engine.refreshRemoteProfile("Office") { _ in direct }
    XCTAssertEqual(engine.profileName, "Default")
    XCTAssertEqual(try engine.profiles.text(for: "Office"), direct)
    try await engine.switchProfile(to: "Office")
    try await engine.refreshRemoteProfile("Office") { _ in reject }
    XCTAssertEqual(engine.source, reject)
    let rules = try await engine.api("/rules")
    XCTAssertEqual((rules["rules"] as? [[String: Any]])?.last?["rule"] as? String, "MATCH,REJECT")
    for download: (URL) async throws -> String in [
      { _ in throw URLError(.networkConnectionLost) },
      { _ in "[Rule]\nINVALID" },
      { _ in "[Header Rewrite]\nbad-format\n[Rule]\nFINAL,DIRECT" },
    ] {
      do {
        try await engine.refreshRemoteProfile("Office", download: download)
        XCTFail("Invalid update succeeded")
      } catch {}
      XCTAssertEqual(try engine.profiles.text(for: "Office"), reject)
      XCTAssertEqual(engine.source, reject)
      XCTAssertEqual(engine.profileName, "Office")
      XCTAssertEqual(engine.profiles.selected(), "Office")
      XCTAssertEqual(engine.profiles.remoteSource(for: "Office"), url)
      XCTAssertTrue(engine.running)
    }
    // The body and URL stay identical for the newer refresh. Comparing those
    // alone would let the superseded response overwrite the current profile.
    for restart in [false, true] {
      let delayed = DelayedDownload()
      let old = Task {
        try await engine.refreshRemoteProfile("Office") { _ in await delayed.fetch() }
      }
      await delayed.waitUntilPending()
      if restart {
        engine.stop()
        await engine.start()
        XCTAssertTrue(engine.running)
      } else {
        try await engine.refreshRemoteProfile("Office") { _ in reject }
      }
      await delayed.reply(direct)
      do {
        try await old.value
        XCTFail("Superseded response was committed")
      } catch {}
      XCTAssertEqual(try engine.profiles.text(for: "Office"), reject)
      XCTAssertEqual(engine.source, reject)
    }
    let reopened = Engine(profileDirectory: directory, helperDirectory: helpers, defaults: defaults)
    XCTAssertEqual(reopened.profileName, "Office")
    XCTAssertEqual(reopened.source, reject)
    // Force the atomic selection write to fail after the helper accepted PUT.
    // The previously selected profile stays authoritative across a restart.
    try await engine.switchProfile(to: "Default")
    let pointer = directory.appendingPathComponent("active-profile.json")
    try FileManager.default.removeItem(at: pointer)
    try FileManager.default.createDirectory(at: pointer, withIntermediateDirectories: false)
    do {
      try await engine.switchProfile(to: "Office")
      XCTFail("Failed pointer update succeeded")
    } catch {}
    XCTAssertFalse(engine.running)
    XCTAssertEqual(engine.profileName, "Default")
    XCTAssertEqual(engine.profiles.selected(), "Default")
    XCTAssertEqual(engine.source, Profile.initial)

  }
}
