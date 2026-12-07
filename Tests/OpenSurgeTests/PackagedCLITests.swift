import Foundation
import XCTest

@testable import OpenSurge

final class PackagedCLITests: XCTestCase {
  static var helpers: URL {
    let workspace = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
      .deletingLastPathComponent().deletingLastPathComponent()
    return ProcessInfo.processInfo.environment["OPENSURGE_TEST_HELPERS"].map { URL(fileURLWithPath: $0) }
      ?? workspace.appendingPathComponent("build/Open Surge.app/Contents/MacOS")
  }

  func testOfflineRuleAddRejectsInvalidCIDRWithoutChangingFile() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: directory) }
    let store = ProfileStore(directory: directory)
    let source = "[Rule]\nFINAL,DIRECT"
    try store.save(source, named: "Default")
    XCTAssertThrowsError(try OpenSurgeCLI.run(["rule", "add", "IP-CIDR,invalid,DIRECT"], directory: directory, helperDirectory: Self.helpers)) {
      XCTAssertTrue($0.localizedDescription.contains("CIDR"), $0.localizedDescription)
    }
    XCTAssertEqual(try store.text(for: "Default"), source)
  }

  func testInstallPreservesExistingCLIEntries() throws {
    let fm = FileManager.default
    let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let bin = root.appendingPathComponent("bin")
    let source = root.appendingPathComponent("OpenSurge")
    try fm.createDirectory(at: bin, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: root) }
    try Data("source".utf8).write(to: source)
    let first = bin.appendingPathComponent("surge-cli")
    let other = bin.appendingPathComponent("open-surge")
    try fm.createDirectory(at: other, withIntermediateDirectories: false)
    let marker = other.appendingPathComponent("keep")
    try Data("kept".utf8).write(to: marker)
    XCTAssertThrowsError(try CLIInstaller.installToUserBin(source: source, directory: bin))
    XCTAssertEqual(try Data(contentsOf: marker), Data("kept".utf8))
    XCTAssertFalse(fm.fileExists(atPath: first.path))

    try fm.removeItem(at: other)
    try Data("existing tool".utf8).write(to: first)
    XCTAssertThrowsError(try CLIInstaller.installToUserBin(source: source, directory: bin))
    XCTAssertEqual(try Data(contentsOf: first), Data("existing tool".utf8))
    try fm.removeItem(at: first)
    try fm.createSymbolicLink(at: other, withDestinationURL: root.appendingPathComponent("missing"))
    XCTAssertThrowsError(try CLIInstaller.installToUserBin(source: source, directory: bin))
    XCTAssertEqual(try fm.destinationOfSymbolicLink(atPath: other.path), root.appendingPathComponent("missing").path)
    try fm.removeItem(at: other)

    let links = try CLIInstaller.installToUserBin(source: source, directory: bin)
    XCTAssertEqual(links, [first, other])
    XCTAssertEqual(try CLIInstaller.installToUserBin(source: source, directory: bin), links)
    for link in links {
      XCTAssertEqual(try fm.destinationOfSymbolicLink(atPath: link.path), source.path)
    }
  }

  func testProfileCheckThroughBundledAndInstalledAliases() throws {
    let helpers = Self.helpers
    let binaries = helpers.deletingLastPathComponent().appendingPathComponent("Applications")
    let cli = binaries.appendingPathComponent("surge-cli")
    guard FileManager.default.isExecutableFile(atPath: cli.path) else {
      throw XCTSkip("Build the application to check its CLI aliases.")
    }
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    let installed = directory.appendingPathComponent("surge-cli")
    try FileManager.default.createSymbolicLink(at: installed, withDestinationURL: cli)
    let profile = directory.appendingPathComponent("cli.conf")
    for (text, expectedStatus, diagnostic) in [
      ("[Rule]\nFINAL,DIRECT", Int32(0), "OK"),
      ("[Rule]\nIP-CIDR,invalid,DIRECT\nFINAL,DIRECT", Int32(1), "cli.conf at #2"),
    ] {
      try text.write(to: profile, atomically: true, encoding: .utf8)
      for binary in [cli, binaries.appendingPathComponent("open-surge"), installed] {
        for command in [["--check"], ["-c"], ["profile", "check"]] {
          let process = Process()
          let output = Pipe()
          process.executableURL = binary
          process.arguments = command + [profile.path]
          process.standardOutput = output
          process.standardError = output
          try process.run()
          let result = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
          process.waitUntilExit()
          XCTAssertEqual(process.terminationStatus, expectedStatus, result)
          XCTAssertTrue(result.contains(diagnostic), "\(binary.path) \(command) returned \(result)")
        }
      }
    }
  }
}
