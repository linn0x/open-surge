import Darwin
import Foundation

struct ProfileStore {
  let directory: URL
  static let defaultName = "Default"
  private var selectionURL: URL { directory.appendingPathComponent("active-profile.json") }

  func names() -> [String] {
    let urls =
      (try? FileManager.default.contentsOfDirectory(
        at: directory,
        includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
        options: [.skipsHiddenFiles])) ?? []
    let names = urls.compactMap { url -> String? in
      guard url.pathExtension == "conf",
        let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]),
        values.isRegularFile == true, values.isSymbolicLink != true
      else { return nil }
      return url.deletingPathExtension().lastPathComponent
    }
    return [Self.defaultName]
      + names.filter { $0 != Self.defaultName }.sorted {
        $0.localizedStandardCompare($1) == .orderedAscending
      }
  }

  func selected() -> String {
    guard let data = try? Data(contentsOf: selectionURL),
      let name = try? JSONDecoder().decode(String.self, from: data),
      names().contains(name)
    else { return Self.defaultName }
    return name
  }

  func url(for name: String) throws -> URL {
    let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, name == trimmed, !name.hasPrefix("."), name.utf8.count <= 120,
      name.rangeOfCharacter(from: CharacterSet(charactersIn: "/:").union(.controlCharacters)) == nil
    else {
      throw AppError("Choose a profile name without path separators or control characters.")
    }
    let url = directory.appendingPathComponent(name + ".conf")
    if (try? url.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == true {
      throw AppError("This file is a symbolic link.")
    }
    return url
  }
  private func sourceMetadata(for name: String) throws -> URL {
    try url(for: name).appendingPathExtension("source.json")
  }

  func remoteSources(for names: [String]) -> [String: URL] {
    var sources: [String: URL] = [:]
    for name in names { sources[name] = remoteSource(for: name) }
    return sources
  }

  func remoteSource(for name: String) -> URL? {
    guard let path = try? sourceMetadata(for: name), let data = try? Data(contentsOf: path),
      let text = try? JSONDecoder().decode(String.self, from: data)
    else { return nil }
    return try? RemoteProfile.subscriptionURL(text)
  }

  func setRemoteSource(_ source: URL?, for name: String) throws {
    let path = try sourceMetadata(for: name)
    if let source {
      let url = try RemoteProfile.subscriptionURL(source.absoluteString)
      try replaceFile(at: path, data: JSONEncoder().encode(url.absoluteString))
    } else if FileManager.default.fileExists(atPath: path.path) {
      try FileManager.default.removeItem(at: path)
    }
  }

  func text(for name: String) throws -> String {
    let path = try url(for: name)
    if name == Self.defaultName && !FileManager.default.fileExists(atPath: path.path) {
      return Profile.initial
    }
    return Profile.normalize(try String(contentsOf: path, encoding: .utf8))
  }
  func document(for name: String, contents: String? = nil) throws -> ProfileSource {
    let raw = try contents ?? text(for: name)
    if remoteSource(for: name) != nil, ProfileSource.containsInclude(raw) {
      throw AppError("A downloaded profile cannot include local files.")
    }
    return try ProfileSource(file: url(for: name), contents: raw)
  }

  func addingRule(_ rule: String, to name: String, modules: ModuleCatalog) throws -> (text: String, previous: Profile) {
    var statement = try ModuleRequirement.line(rule)
    if statement.hasPrefix("#- ") { statement.removeFirst(3) }
    guard !rule.contains(where: \.isNewline), !statement.isEmpty,
      !["[", "#", ";", "//"].contains(where: statement.hasPrefix),
      (Profile.ruleFields(Profile.content(statement))?.count ?? 0) >= 2
    else { throw AppError("Enter one routing rule.") }

    let raw = try text(for: name)
    let effective = try modules.apply(to: document(for: name, contents: raw))
    let previous = try effective.parsed()
    let active = previous.rules.filter(\.enabled)
    guard let final = active.firstIndex(where: { $0.type == "FINAL" }) else {
      throw AppError("Rules must end with FINAL.")
    }
    let location = effective.lines[active[final].id]
    let insertion: Int
    if let directive = location.rootIncludeLine {
      // Inserting before the whole directive is equivalent only when FINAL is
      // its first active rule, including nested or comma-separated includes.
      if final > 0, effective.lines[active[final - 1].id].rootIncludeLine == directive {
        throw location.error("Cannot insert before this FINAL from the main profile without reordering earlier rules in the same #!include.")
      }
      insertion = directive - 1
    } else {
      guard location.file == (try url(for: name)).standardizedFileURL else {
        throw location.error("FINAL has no insertion point in the main profile.")
      }
      insertion = location.number - 1
    }
    var lines = raw.components(separatedBy: "\n")
    guard lines.indices.contains(insertion) else { throw location.error("The source of FINAL changed. Retry the command.") }
    lines.insert(rule, at: insertion)
    return (lines.joined(separator: "\n"), previous)
  }
  func select(_ name: String) throws {
    guard names().contains(name) else { throw AppError("The selected profile no longer exists.") }
    try replaceFile(at: selectionURL, data: JSONEncoder().encode(name))
  }

  // Profile writes replace the file by rename. Independent CLI processes use
  // its stable parent directory for the whole read/validate/publish sequence.
  func withRuleEditLock(_ edit: () throws -> Void) throws {
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                           attributes: [.posixPermissions: 0o700])
    let fd = open(directory.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    defer { close(fd) }
    while flock(fd, LOCK_EX) != 0 {
      if errno != EINTR { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    }
    try edit()
  }
  func save(_ text: String, named name: String, creating: Bool = false) throws {
    let path = try url(for: name)
    try FileManager.default.createDirectory(
      at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    if creating && names().contains(where: { $0.caseInsensitiveCompare(name) == .orderedSame }) {
      throw AppError("A profile with that name already exists.")
    }
    try replaceFile(at: path, data: Data(text.utf8), creating: creating)
  }

  // No fallible work follows the rename. An error always leaves the previous
  // destination intact, including when setting the private permissions fails.
  private func replaceFile(at path: URL, data: Data, creating: Bool = false) throws {
    let temporary = directory.appendingPathComponent("." + UUID().uuidString)
    try data.write(to: temporary, options: .withoutOverwriting)
    defer { try? FileManager.default.removeItem(at: temporary) }
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: temporary.path)
    let flags = creating ? UInt32(RENAME_EXCL) : 0
    guard renamex_np(temporary.path, path.path, flags) == 0 else {
      throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
  }
}
