import CryptoKit
import Darwin
import Foundation

/// A download stays provisional until its caller has validated the effective profile.
actor PolicySubscriptionStore {
  struct Candidate {
    let url: URL
    let text: String
    let previousText: String?
    let warning: String?
    fileprivate let base: UUID?
    fileprivate let revision: UUID?
    fileprivate let fetched: Date
  }

  private struct Entry: Codable {
    let revision: UUID
    let digest: String
    let fetched: Date
  }

  private struct Flight {
    let id: UUID
    let base: UUID?
    let task: Task<String, Error>
  }

  private let directory: URL
  private let download: (URL) async throws -> String
  private let normalize: (String) throws -> String
  private let validate: (String) throws -> Void
  private let now: () -> Date
  private var flights: [URL: Flight] = [:]
  private var latest: [URL: UUID] = [:]

  init(
    directory: URL, download: @escaping (URL) async throws -> String = RemoteProfile.downloadSubscription,
    normalize: @escaping (String) throws -> String = { $0 },
    validate: @escaping (String) throws -> Void = Profile.validatePolicyResource,
    now: @escaping () -> Date = Date.init
  ) {
    self.directory = directory
    self.download = download
    self.normalize = normalize
    self.validate = validate
    self.now = now
  }

  static func resolve(_ path: String, relativeTo source: URL) throws -> URL {
    let path = path.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !path.isEmpty else { throw AppError("Empty policy-path.") }
    if let specified = URL(string: path), specified.scheme != nil {
      if specified.isFileURL && !source.isFileURL {
        throw AppError("A downloaded profile cannot load a local policy-path.")
      }
      return try canonical(specified)
    }
    if source.isFileURL {
      return try canonical(URL(fileURLWithPath: path, relativeTo: source.deletingLastPathComponent()))
    }
    let origin = try RemoteProfile.subscriptionURL(source.absoluteString)
    guard let target = URL(string: path, relativeTo: origin)?.absoluteURL, !target.isFileURL else {
      throw AppError("Invalid remote policy-path.")
    }
    return try canonical(target)
  }

  private static func canonical(_ url: URL) throws -> URL {
    if url.isFileURL {
      guard url.host == nil || url.host == "" || url.host?.lowercased() == "localhost" else {
        throw AppError("A file policy-path must be local.")
      }
      return url.standardizedFileURL
    }
    let remote = try RemoteProfile.subscriptionURL(url.absoluteString)
    guard var parts = URLComponents(url: remote, resolvingAgainstBaseURL: true) else {
      throw AppError("Invalid remote policy-path.")
    }
    parts.fragment = nil
    guard let target = parts.url else { throw AppError("Invalid remote policy-path.") }
    return target
  }

  private static func digest(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  }

  private static func key(_ url: URL) -> String { digest(Data(url.absoluteString.utf8)) }

  private static func validDigest(_ value: String) -> Bool {
    value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
  }

  private static func index(in directory: URL) throws -> [String: Entry] {
    let file = directory.appendingPathComponent("index.plist")
    do {
      let data = try Data(contentsOf: file)
      return (try? PropertyListDecoder().decode([String: Entry].self, from: data)) ?? [:]
    }
    catch let error as CocoaError where error.code == .fileReadNoSuchFile { return [:] }
  }

  private static func body(_ entry: Entry, in directory: URL) -> String? {
    guard validDigest(entry.digest),
      let data = try? Data(contentsOf: directory.appendingPathComponent(entry.digest)),
      data.count <= RemoteProfile.maximumBytes, digest(data) == entry.digest
    else { return nil }
    return try? RemoteProfile.decode(data)
  }

  private static func previous(_ url: URL, in directory: URL) -> (entry: Entry, text: String?)? {
    // A concurrent publisher may have retired the old body between these two reads.
    for attempt in 0..<2 {
      guard let entry = try? index(in: directory)[key(url)] else { return nil }
      if let text = body(entry, in: directory) { return (entry, text) }
      if attempt == 1 { return (entry, nil) }
    }
    return nil
  }

  static func cached(_ url: URL, directory: URL) -> String? {
    cachedCandidate(url, directory: directory)?.text
  }

  static func cachedCandidate(_ url: URL, directory: URL) -> Candidate? {
    guard let target = try? canonical(url), let old = previous(target, in: directory),
          let text = old.text else { return nil }
    return Candidate(url: target, text: text, previousText: text, warning: nil,
                     base: old.entry.revision, revision: nil, fetched: old.entry.fetched)
  }

  func stage(_ url: URL, updateInterval: TimeInterval, force: Bool = false) async throws -> Candidate {
    let target = try Self.canonical(url)
    let old = Self.previous(target, in: directory)
    let time = now()
    func retained(_ warning: String?) -> Candidate? {
      guard let old, let text = old.text else { return nil }
      return Candidate(url: target, text: text, previousText: text, warning: warning,
                       base: old.entry.revision, revision: nil, fetched: old.entry.fetched)
    }
    try Task.checkCancellation()
    if !force && !target.isFileURL, let old {
      let age = time.timeIntervalSince(old.entry.fetched)
      if (updateInterval < 0 || (age >= 0 && age < updateInterval)), let current = retained(nil) {
        return current
      }
    }
    let flight: Flight
    // A different publisher may have replaced the cache since the download
    // started. Only callers reading the same revision can share that result.
    if let existing = flights[target], existing.base == old?.entry.revision {
      flight = existing
    } else {
      let id = UUID()
      let task = Task { [download, normalize, validate] in
        let raw = target.isFileURL ? try Self.localText(target) : try await download(target)
        let text = try normalize(raw)
        guard text.utf8.count <= RemoteProfile.maximumBytes else {
          throw AppError("The policy subscription exceeds the 32 MiB limit.")
        }
        try validate(text)
        return text
      }
      flight = Flight(id: id, base: old?.entry.revision, task: task)
      flights[target] = flight
      latest[target] = id
    }
    defer { if flights[target]?.id == flight.id { flights.removeValue(forKey: target) } }
    do {
      let text = try await flight.task.value
      try Task.checkCancellation()
      if target.isFileURL, old?.text == text, let current = retained(nil) { return current }
      return Candidate(url: target, text: text, previousText: old?.text, warning: nil,
                       base: flight.base, revision: flight.id, fetched: now())
    } catch {
      try Task.checkCancellation()
      if let fallback = retained(error.localizedDescription) { return fallback }
      throw error
    }
  }

  private static func localText(_ url: URL) throws -> String {
    guard try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else {
      throw AppError("The policy subscription must be a regular file.")
    }
    let handle = try FileHandle(forReadingFrom: url)
    defer { try? handle.close() }
    let data = try handle.read(upToCount: RemoteProfile.maximumBytes + 1) ?? Data()
    guard data.count <= RemoteProfile.maximumBytes else {
      throw AppError("The policy subscription exceeds the 32 MiB limit.")
    }
    return try RemoteProfile.decode(data)
  }

  /// The manifest switches all validated resources together. An older download
  /// cannot replace a newer snapshot accepted in this process or another one.
  func commit(_ candidates: [Candidate]) throws {
    guard !candidates.isEmpty else { return }
    let fm = FileManager.default
    try fm.createDirectory(at: directory, withIntermediateDirectories: true,
                           attributes: [.posixPermissions: 0o700])
    let lock = open(directory.appendingPathComponent(".lock").path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
    guard lock >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    defer { close(lock) }
    guard flock(lock, LOCK_EX) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }

    var entries = try Self.index(in: directory)
    let retired = Set(entries.values.map(\.digest))
    var bodies: [String: Data] = [:]
    for candidate in candidates {
      let key = Self.key(candidate.url)
      guard let revision = candidate.revision else {
        guard entries[key]?.revision == candidate.base else {
          throw AppError("A policy subscription changed during validation. Reload the profile.")
        }
        continue
      }
      if entries[key]?.revision == revision { continue }
      guard latest[candidate.url] == revision, entries[key]?.revision == candidate.base else {
        throw AppError("A policy subscription changed during validation. Reload the profile.")
      }
      let data = Data(candidate.text.utf8)
      let digest = Self.digest(data)
      entries[key] = Entry(revision: revision, digest: digest, fetched: candidate.fetched)
      bodies[digest] = data
    }
    guard !bodies.isEmpty else { return }
    // Write immutable bodies before publishing the index; an incomplete write leaves
    // the previous manifest readable. Rewriting also repairs damaged cached bodies.
    for (digest, data) in bodies {
      try data.write(to: directory.appendingPathComponent(digest), options: .atomic)
    }
    try PropertyListEncoder().encode(entries)
      .write(to: directory.appendingPathComponent("index.plist"), options: .atomic)
    for digest in retired.subtracting(entries.values.map(\.digest)) where Self.validDigest(digest) {
      try? fm.removeItem(at: directory.appendingPathComponent(digest))
    }
  }

  func load(_ url: URL, updateInterval: TimeInterval, force: Bool = false) async throws -> String {
    let candidate = try await stage(url, updateInterval: updateInterval, force: force)
    try commit([candidate])
    return candidate.text
  }
}
