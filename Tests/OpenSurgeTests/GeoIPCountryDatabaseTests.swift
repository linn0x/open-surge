import Foundation
import XCTest
@testable import OpenSurge

final class GeoIPCountryDatabaseTests: XCTestCase {
  func testCacheRetainsCurrentPreviousAndRecentDownloads() throws {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: folder) }
    let database = GeoIPCountryDatabase(folder: folder, source: nil)
    try FileManager.default.createDirectory(at: database.directory, withIntermediateDirectories: true)
    let older = Date().addingTimeInterval(-60 * 86_400)
    func makeFile(_ name: String, modified: Date) throws -> URL {
      let file = database.directory.appendingPathComponent(name + ".mmdb")
      try Data().write(to: file)
      try FileManager.default.setAttributes([.modificationDate: modified], ofItemAtPath: file.path)
      return file
    }
    let previous = try makeFile(String(repeating: "a", count: 64), modified: older)
    try database.publish(previous)
    let stale = try makeFile(String(repeating: "b", count: 64), modified: older)
    let recent = try makeFile(String(repeating: "c", count: 64), modified: Date())
    let unrelated = try makeFile("operator-copy", modified: older)
    let current = try makeFile(String(repeating: "d", count: 64), modified: older)
    try database.publish(current)
    XCTAssertEqual(database.current, current)
    XCTAssertFalse(FileManager.default.fileExists(atPath: stale.path))
    for kept in [previous, recent, unrelated, current] {
      XCTAssertTrue(FileManager.default.fileExists(atPath: kept.path), kept.lastPathComponent)
    }
  }
}
