import CryptoKit
import Darwin
import Foundation

struct GeoIPCountryDatabase {
  let directory: URL
  let customSource: URL?
  init(folder: URL, source: URL?) {
    customSource = source
    let key = source.map { SHA256.hash(data: Data($0.absoluteString.utf8)).map { String(format: "%02x", $0) }.joined() } ?? "db-ip"
    directory = folder.appendingPathComponent("geoip", isDirectory: true).appendingPathComponent(key, isDirectory: true)
  }

  func beginUpdate() throws -> Int32 {
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let fd = open(directory.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
      let code = errno
      close(fd)
      if code == EWOULDBLOCK { throw AppError("Another GeoIP update is running.") }
      throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO)
    }
    return fd
  }

  private var pointer: URL { directory.appendingPathComponent("current") }

  private static func validDigest(_ value: String) -> Bool {
    value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
  }

  var current: URL? {
    guard let name = try? String(contentsOf: pointer, encoding: .utf8), Self.validDigest(name) else { return nil }
    let file = directory.appendingPathComponent(name + ".mmdb")
    return FileManager.default.fileExists(atPath: file.path) ? file : nil
  }

  static func month(_ date: Date) -> String {
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = TimeZone(secondsFromGMT: 0)!
    let parts = calendar.dateComponents([.year, .month], from: date)
    return String(format: "%04d-%02d", parts.year!, parts.month!)
  }

  func isDue(now: Date = Date()) -> Bool {
    if current != nil,
       let modified = try? pointer.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate {
      if customSource == nil { return Self.month(now) > Self.month(modified) }
      return now.timeIntervalSince(modified) >= 7 * 86_400
    }
    return customSource != nil || Self.month(now) > "2026-12"
  }

  // Only the atomic pointer is authoritative. A failed download or database switch
  // leaves the previously selected immutable file accessible to new readers.
  func stage(binary: URL, now: Date = Date()) throws -> URL {
    let manager = FileManager.default
    let staging = directory.appendingPathComponent("." + UUID().uuidString)
    defer { try? manager.removeItem(at: staging) }
    let source = customSource ?? URL(string: "https://download.db-ip.com/free/dbip-country-lite-\(Self.month(now)).mmdb.gz")!
    let child = Process(), input = Pipe(), output = Pipe()
    child.executableURL = binary
    child.arguments = ["prepare-country-database", staging.path]
    child.standardInput = input
    child.standardOutput = output
    child.standardError = output
    try child.run()
    do {
      try input.fileHandleForWriting.write(contentsOf: Data(source.absoluteString.utf8))
      try input.fileHandleForWriting.close()
    } catch {
      try? input.fileHandleForWriting.close()
      child.waitUntilExit()
      throw error
    }
    let response = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
      .trimmingCharacters(in: .whitespacesAndNewlines)
    child.waitUntilExit()
    guard child.terminationStatus == 0 else { throw AppError(response) }
    guard Self.validDigest(response) else { throw AppError("Invalid GeoIP database digest.") }
    let file = directory.appendingPathComponent(response + ".mmdb")
    // Atomic replacement also repairs a previously damaged file with the same name.
    guard rename(staging.path, file.path) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    return file
  }

  func publish(_ file: URL) throws {
    let previous = current
    try Data(file.deletingPathExtension().lastPathComponent.utf8).write(to: pointer, options: .atomic)
    // Keep the previous version and a grace period for concurrent readers.
    let manager = FileManager.default
    let cutoff = Date().addingTimeInterval(-30 * 86_400)
    guard let entries = try? manager.contentsOfDirectory(at: directory,
      includingPropertiesForKeys: [.contentModificationDateKey], options: [.skipsHiddenFiles]) else { return }
    for entry in entries where entry.lastPathComponent != file.lastPathComponent &&
      entry.lastPathComponent != previous?.lastPathComponent && entry.pathExtension == "mmdb" {
      guard Self.validDigest(entry.deletingPathExtension().lastPathComponent),
            let modified = try? entry.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate,
            modified < cutoff else { continue }
      try? manager.removeItem(at: entry)
    }
  }
}
