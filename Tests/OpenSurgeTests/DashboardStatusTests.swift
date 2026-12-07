import XCTest

@testable import OpenSurge

final class DashboardStatusTests: XCTestCase {
  @MainActor func testInvalidSavedPortAndStoppedSessionSamples() throws {
    let id = UUID().uuidString
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent(id)
    let defaults = try XCTUnwrap(UserDefaults(suiteName: id))
    defer {
      defaults.removePersistentDomain(forName: id)
      try? FileManager.default.removeItem(at: folder)
    }
    defaults.set(65536, forKey: "proxyPort")
    let engine = Engine(profileDirectory: folder, defaults: defaults)
    XCTAssertEqual(engine.port, 16152)
    engine.externalAddress = "192.0.2.1"
    engine.latency = 40
    engine.probing = true
    engine.lookingUpAddress = true
    engine.stop()
    XCTAssertNil(engine.latency)
    XCTAssertEqual(engine.externalAddress, "—")
    XCTAssertFalse(engine.probing)
    XCTAssertFalse(engine.lookingUpAddress)
  }

  func testArchivedOutcomesPreserveTheCoreErrorAndEndTime() {
    let end = "2026-11-23T08:15:29.123456789Z"
    for (status, failure) in [
      ("Completed", ""),
      ("Rejected", "rejected by policy"),
      ("Failed", "connect: connection refused"),
    ] {
      let row = Connection(["id": "8", "status": status, "error": failure, "end": end])
      XCTAssertEqual(row.archivedStatus, status)
      let details = Dictionary(uniqueKeysWithValues: row.detailRows(active: false))
      XCTAssertEqual(details["Status"], status)
      XCTAssertEqual(details["Ended"], end)
      XCTAssertEqual(details["Error"], failure.isEmpty ? nil : failure)
      XCTAssertTrue(row.matches(status.lowercased(), archived: true))
      if !failure.isEmpty { XCTAssertTrue(row.matches(failure.uppercased(), archived: true)) }
      XCTAssertFalse(row.matches("unexpected filter", archived: true))
    }
  }

  func testMissingTerminalOutcomeDoesNotInventSuccessOrFailure() {
    for data: [String: Any] in [[:], ["status": "Active"]] {
      let row = Connection(data)
      XCTAssertEqual(row.archivedStatus, "Closed")
      XCTAssertTrue(row.matches("closed", archived: true))
      XCTAssertEqual(row.detailRows(active: true).first?.1, "Active")
      XCTAssertFalse(row.detailRows(active: false).contains { ["Error", "Ended"].contains($0.0) })
    }
  }
}
