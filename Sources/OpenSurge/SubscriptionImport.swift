import Foundation

/// Converts a downloaded node list into an editable Surge profile. Full Surge
/// profiles retain their routing configuration and original text.
enum SubscriptionImport {
  static let warningPrefix = "# Subscription import: "
  struct Provider: Decodable {
    let name: String
    let url: String
    let interval: Int?
  }
  private struct Conversion: Decodable {
    var lines: [String]
    var warnings: [String]
    var providers: [Provider]?
  }

  static func sourceURL(_ input: String) throws -> URL {
    let value = input.trimmingCharacters(in: .whitespacesAndNewlines)
    if let direct = try? RemoteProfile.subscriptionURL(value) { return direct }
    guard let parts = URLComponents(string: value), let scheme = parts.scheme?.lowercased() else {
      throw AppError("Enter an HTTP(S) subscription URL or an install-config link.")
    }
    if ["surge", "clash", "clashx", "stash", "sing-box", "loon", "shadowrocket"].contains(scheme),
       let wrapped = parts.queryItems?.first(where: { $0.name.lowercased() == "url" })?.value {
      return try RemoteProfile.subscriptionURL(wrapped)
    }
    for prefix in ["hiddify://import/", "v2rayng://install-config?url="] where value.lowercased().hasPrefix(prefix) {
      let wrapped = String(value.dropFirst(prefix.count))
      return try RemoteProfile.subscriptionURL(wrapped.hasPrefix("http") && wrapped.contains("://") ? wrapped : (wrapped.removingPercentEncoding ?? wrapped))
    }
    if scheme == "sub" {
      let encoded = String(value.dropFirst("sub://".count)).components(separatedBy: "#")[0]
      return try RemoteProfile.subscriptionURL(unwrapped(encoded))
    }
    throw AppError("This link does not contain a supported subscription URL.")
  }

  static func warnings(in text: String) -> [String] {
    text.components(separatedBy: "\n").compactMap {
      guard $0.hasPrefix(warningPrefix) else { return nil }
      let note = String($0.dropFirst(warningPrefix.count))
      // Older imports saved these parser messages as comments. The current
      // parser reports any inapplicable option against the actual node.
      if note.hasPrefix("Line "), note.contains(": Proxy '"),
         ["tfo", "vmess-aead"].contains(where: {
           note.hasSuffix("' option '\($0)' is accepted for compatibility and has no local effect.")
         }) { return nil }
      return note
    }
  }

  static func profile(_ input: String, binary: URL) throws -> String {
    let text = try unwrapped(input)
    let headers = sections(text)
    if !headers.isDisjoint(with: ["[Rule]", "[General]", "[Proxy Group]"])
      || (headers.contains("[Proxy]") && headers.count > 1) {
      return text
    }
    let converted = try conversion(text, binary: binary)
    let providers = converted.providers ?? []
    var used = Set(converted.lines.compactMap { $0.split(separator: "=", maxSplits: 1).first?.trimmingCharacters(in: .whitespaces) })
    func group(_ base: String) -> String {
      var name = base
      var index = 2
      while !used.insert(name).inserted { name = "\(base) \(index)"; index += 1 }
      return name
    }
    let selector = group("Subscription")
    var groups = [String]()
    var providerGroups = [String]()
    for (index, provider) in providers.enumerated() {
      let label = provider.name.trimmingCharacters(in: .whitespacesAndNewlines)
      let unsafe = CharacterSet(charactersIn: ",=|[]#;\"/\\").union(.controlCharacters)
      let usable = !label.isEmpty && !label.hasPrefix("DEVICE:") && !Profile.reservedExternalNames.contains(label)
        && label.rangeOfCharacter(from: unsafe) == nil
      let name = group(usable ? label : "Provider \(index + 1)")
      let url = try RemoteProfile.subscriptionURL(provider.url)
      guard !url.absoluteString.contains(where: { "\"\n\r".contains($0) }) else {
        throw AppError("Invalid provider URL.")
      }
      let interval = provider.interval.map { ", update-interval=\($0)" } ?? ""
      groups.append("\(name) = select, policy-path=\"\(url.absoluteString)\"\(interval)")
      providerGroups.append(name)
    }
    guard !converted.lines.isEmpty || !groups.isEmpty else {
      throw AppError((["No supported subscription nodes."] + converted.warnings.prefix(4)).joined(separator: "\n"))
    }
    var membership = ["select", "include-all-proxies=true"]
    if !providerGroups.isEmpty {
      membership.append("include-other-group=\"\(providerGroups.joined(separator: ","))\"")
    }
    groups.append("\(selector) = \(membership.joined(separator: ", "))")
    let managedHeader = ManagedSubscription(text).flatMap { _ in
      text.split(whereSeparator: \.isNewline).first(where: { !$0.trimmingCharacters(in: .whitespaces).isEmpty })
    }.map { String($0) + "\n" } ?? ""
    return managedHeader + comments(converted.warnings) + "[Proxy]\n" + converted.lines.joined(separator: "\n")
      + "\n\n[Proxy Group]\n" + groups.joined(separator: "\n") + "\n\n[Rule]\nFINAL,\(selector)\n"
  }

  static func resource(_ input: String, binary: URL) throws -> String {
    let text = try unwrapped(input)
    if sections(text).contains("[Proxy]") || isNativeList(text) { return text }
    let result = try conversion(text, binary: binary)
    guard !result.lines.isEmpty else {
      throw AppError((["No supported nodes in this policy resource."] + result.warnings.prefix(4)).joined(separator: "\n"))
    }
    return comments(result.warnings) + result.lines.joined(separator: "\n")
  }

  static func unwrapped(_ input: String) throws -> String {
    guard input.utf8.count <= RemoteProfile.maximumBytes else { throw AppError("Subscription exceeds 32 MiB.") }
    let text = Profile.normalize(input.hasPrefix("\u{feff}") ? String(input.dropFirst()) : input)
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { throw AppError("The subscription is empty.") }
    let alphabet = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-/+=").union(.whitespacesAndNewlines)
    guard trimmed.rangeOfCharacter(from: alphabet.inverted) == nil else { return text }
    var base64 = trimmed.components(separatedBy: .whitespacesAndNewlines).joined()
      .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    base64 += String(repeating: "=", count: (4 - base64.utf8.count % 4) % 4)
    if let data = Data(base64Encoded: base64), let decoded = try? RemoteProfile.decode(data) { return decoded }
    return text
  }

  private static func sections(_ text: String) -> Set<String> {
    Set(text.components(separatedBy: "\n").compactMap {
      let line = Profile.content($0)
      return line.hasPrefix("[") && line.hasSuffix("]") ? line : nil
    })
  }

  private static func isNativeList(_ text: String) -> Bool {
    Profile.policyResourceRows(text).contains { (_, line) in
      guard let equal = line.firstIndex(of: "=") else { return false }
      let lhs = line[..<equal]
      guard !lhs.contains("://"), !lhs.contains(","), !lhs.contains(":") else { return false }
      let fields = Profile.fields(String(line[line.index(after: equal)...]))
      return fields.count >= 3 && UInt16(fields[2]) != nil
    }
  }

  private static func comments(_ warnings: [String]) -> String {
    warnings.prefix(50).map { warningPrefix + $0.components(separatedBy: .newlines).joined(separator: " ") + "\n" }.joined()
      + (warnings.count > 50 ? warningPrefix + "\(warnings.count - 50) additional entries skipped.\n" : "")
  }

  private static func conversion(_ text: String, binary: URL) throws -> Conversion {
    if sections(text).contains("[Proxy]") || isNativeList(text) {
      var seen = Profile.reservedExternalNames
      var lines = [String](), warnings = [String]()
      for (line, row) in Profile.policyResourceRows(text) {
        guard let equal = row.firstIndex(of: "=") else { warnings.append("Line \(line): skipped invalid node."); continue }
        let name = row[..<equal].trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty, !name.hasPrefix("DEVICE:"), !seen.contains(name) else {
          warnings.append("Line \(line): skipped duplicate or reserved node."); continue
        }
        do {
          try Profile.validatePolicyResource(row)
          lines.append(row)
          seen.insert(name)
        } catch { warnings.append("Line \(line): unsupported or invalid node.") }
      }
      return Conversion(lines: lines, warnings: warnings)
    }
    // A regular file for stdin avoids filling two pipes in opposite directions.
    let temp = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: temp, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: temp) }
    let input = temp.appendingPathComponent("input")
    try Data(text.utf8).write(to: input)
    let handle = try FileHandle(forReadingFrom: input)
    defer { try? handle.close() }
    let process = Process(), output = Pipe()
    process.executableURL = binary
    process.arguments = ["-convert-subscription"]
    process.standardInput = handle
    process.standardOutput = output
    process.standardError = FileHandle.nullDevice
    try process.run()
    let data = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    if let result = try? JSONDecoder().decode(Conversion.self, from: data) { return result }
    throw AppError("The subscription could not be converted. Check its format and use the bundled proxy core.")
  }
}
