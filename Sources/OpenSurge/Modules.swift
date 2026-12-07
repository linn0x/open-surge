import Foundation

struct ModuleInstance: Codable, Equatable, Identifiable {
  let id: String
  var source: URL?
  var text: String
  var updatedAt: Date?
  var enabled = false
  var arguments: [String: String] = [:]

  var title: String { (try? SurgeModule(text).name) ?? source?.lastPathComponent ?? id }
}

struct ModuleCatalog: Codable, Equatable {
  var entries: [ModuleInstance]
  var hiddenLocalSources: [URL]?
  static let builtin = ModuleInstance(
    id: "builtin.block-quic", source: nil,
    text: """
      #!name=Block QUIC
      #!desc=Reject identified QUIC datagrams.
      [Rule]
      PROTOCOL,QUIC,REJECT
      """)
  static let initial = ModuleCatalog(entries: [builtin])

  static func load(_ directory: URL) throws -> ModuleCatalog {
    let file = directory.appendingPathComponent("modules.json")
    var catalog = Self.initial
    if FileManager.default.fileExists(atPath: file.path) {
      catalog = try JSONDecoder().decode(Self.self, from: Data(contentsOf: file))
      guard Set(catalog.entries.map(\.id)).count == catalog.entries.count else {
        throw AppError("Duplicate installed module identifiers.")
      }
    }
    if FileManager.default.fileExists(atPath: directory.path) {
      let urls = try FileManager.default.contentsOfDirectory(
        at: directory, includingPropertiesForKeys: [.isRegularFileKey], options: .skipsHiddenFiles)
      for url in urls.sorted(by: { $0.path < $1.path })
      where url.pathExtension.lowercased() == "sgmodule" {
        let url = url.standardizedFileURL
        guard try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else { continue }
        guard !catalog.entries.contains(where: { $0.source == url }),
          catalog.hiddenLocalSources?.contains(url) != true
        else { continue }
        let text = try String(contentsOf: url, encoding: .utf8)
        catalog.entries.append(ModuleInstance(id: "local." + url.path, source: url, text: text))
      }
    }
    return catalog
  }
  mutating func remove(at index: Int) {
    let item = entries.remove(at: index)
    if let source = item.source, source.isFileURL {
      hiddenLocalSources = Array(Set((hiddenLocalSources ?? []) + [source]))
    }
  }
  static func validationDocument(file: URL, applicationDirectory: URL) throws -> ProfileSource {
    let parent = file.deletingLastPathComponent()
    let settings =
      FileManager.default.fileExists(atPath: parent.appendingPathComponent("modules.json").path)
      ? parent : applicationDirectory
    return try Self.load(settings).apply(to: ProfileSource(file: file))
  }

  func save(_ directory: URL) throws {
    let file = directory.appendingPathComponent("modules.json")
    let staged = directory.appendingPathComponent(".modules-" + UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: staged) }
    guard
      FileManager.default.createFile(
        atPath: staged.path, contents: try JSONEncoder().encode(self),
        attributes: [.posixPermissions: 0o600])
    else { throw AppError("Could not stage module settings.") }
    guard rename(staged.path, file.path) == 0 else {
      throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
  }

  func apply(to base: ProfileSource) throws -> ProfileSource {
    var result = base
    let enabled = try entries.filter(\.enabled).map { ($0, try SurgeModule($0.text)) }
    var inlineNames = Set<String>()
    for line in base.lines {
      let h = line.text.trimmingCharacters(in: .whitespaces)
      if h.hasPrefix("[Ruleset "), let end = h.firstIndex(of: "]") {
        inlineNames.insert(String(h[h.index(h.startIndex, offsetBy: 8)..<end]))
      }
    }
    for (_, module) in enabled {
      for statement in module.body where statement.section.hasPrefix("Ruleset ") {
        inlineNames.insert(String(statement.section.dropFirst(8)))
      }
    }
    // The first enabled item has highest priority.
    for (item, module) in enabled.reversed() {
      let url = item.source ?? URL(fileURLWithPath: item.id + ".sgmodule")
      do {
        result = try module.apply(
          to: result, source: url, overrides: item.arguments, inlineNames: inlineNames)
      } catch { throw AppError("\(item.title) · \(error.localizedDescription)") }
    }
    return result
  }
}

struct SurgeModule {
  struct Statement {
    let section: String
    let number: Int
    let text: String
  }
  var metadata: [String: String] = [:]
  var defaults: [String: String] = [:]
  var body: [Statement] = []
  var name: String? { metadata["name"] }
  init(_ text: String) throws {
    var section = ""
    for (offset, raw) in Profile.normalize(text).components(separatedBy: "\n").enumerated() {
      let fail = { (s: String) in AppError("Module line \(offset + 1) · \(s)") }
      let rawValue: String
      do { rawValue = try ModuleRequirement.line(raw) } catch { throw fail(error.localizedDescription) }
      let value = rawValue.hasPrefix("#!") ? rawValue : Profile.content(rawValue)
      if value.hasPrefix("#!") {
        let pair = value.dropFirst(2).split(
          separator: "=", maxSplits: 1, omittingEmptySubsequences: false
        ).map(String.init)
        guard section.isEmpty, pair.count == 2, metadata[pair[0].lowercased()] == nil,
          pair[0].range(of: #"^[A-Za-z][A-Za-z0-9_-]*$"#, options: .regularExpression) != nil
        else { throw fail("Invalid or duplicate module metadata: " + value) }
        metadata[pair[0].lowercased()] = pair[1]
        continue
      }
      if value.isEmpty || value.hasPrefix("#") || value.hasPrefix("//") || value.hasPrefix(";") {
        continue
      }
      if value.first == "[", value.last == "]" {
        section = String(value.dropFirst().dropLast())
        guard
          ["General", "Rule", "Host", "Script", "Panel",
           "MITM", "URL Rewrite", "Header Rewrite", "Body Rewrite", "Map Local"].contains(section)
            || section.hasPrefix("Ruleset ")
        else {
          throw fail("Unsupported module section [\(section)].")
        }
        continue
      }
      guard !section.isEmpty else { throw fail("Expected a section header.") }
      body.append(Statement(section: section, number: offset + 1, text: value))
    }
    if let args = metadata["arguments"] {
      for spec in args.split(separator: ",", omittingEmptySubsequences: false) {
        let pair = spec.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
        let key = pair[0].trimmingCharacters(in: .whitespaces)
        guard key.range(of: #"^[a-zA-Z0-9_]+$"#, options: .regularExpression) != nil,
          defaults[key] == nil
        else {
          throw AppError("Invalid or duplicate module parameter " + key)
        }
        defaults[key] = pair.count == 2 ? String(pair[1]) : ""
      }
    }
    guard !body.isEmpty else { throw AppError("The module has no settings.") }
  }
  private func substitute(_ original: String, values: [String: String]) throws -> String {
    let pattern = try NSRegularExpression(pattern: #"\{\{\{([A-Za-z0-9_]+)\}\}\}"#)
    var value = original as NSString
    for match in pattern.matches(in: original, range: NSRange(location: 0, length: value.length))
      .reversed()
    {
      let key = (original as NSString).substring(with: match.range(at: 1))
      guard let argument = values[key], argument.rangeOfCharacter(from: .newlines) == nil else {
        throw AppError("Unknown parameter or multiline value for " + key)
      }
      value = value.replacingCharacters(in: match.range, with: argument) as NSString
    }
    let replaced = value as String
    guard !replaced.contains("{{{"), !replaced.contains("}}}") else {
      throw AppError("Invalid module placeholder.")
    }
    return replaced
  }
  func checkRequirements() throws {
    if let system = metadata["system"] {
      let platforms = system.lowercased().split(separator: ",").map {
        $0.trimmingCharacters(in: .whitespaces)
      }
      guard platforms.contains("mac") || platforms.contains("macos") else {
        throw AppError("This module requires " + system)
      }
    }
    if let expr = metadata["requirement"] {
      var predicate = try ModuleRequirement(expr)
      guard try predicate.evaluate() else { throw AppError("Module requirement is unmet: " + expr) }
    }
  }
  private func arguments(_ overrides: [String: String]) throws -> [String: String] {
    for key in overrides.keys where defaults[key] == nil {
      throw AppError("Unknown module argument " + key)
    }
    return defaults.merging(overrides) { _, new in new }
  }
  func sectionCounts(overrides: [String: String]) throws -> [String: Int] {
    let values = try arguments(overrides)
    var counts: [String: Int] = [:]
    for line in body {
      _ = try substitute(line.text, values: values)
      counts[line.section, default: 0] += 1
    }
    return counts
  }
  func apply(
    to base: ProfileSource, source: URL, overrides: [String: String], inlineNames: Set<String> = []
  ) throws
    -> ProfileSource
  {
    try checkRequirements()
    let values = try arguments(overrides)
    var lines = base.lines
    func header(_ text: String) -> String? {
      let s = Profile.content(text)
      return s.first == "[" && s.last == "]" ? String(s.dropFirst().dropLast()) : nil
    }
    func assignment(_ text: String) -> (String, String)? {
      let text = Profile.content(text)
      guard let index = text.firstIndex(of: "=") else { return nil }
      return (
        text[..<index].trimmingCharacters(in: .whitespaces),
        text[text.index(after: index)...].trimmingCharacters(in: .whitespaces)
      )
    }
    func resourcePath(_ input: String) throws -> String {
      let value = input.trimmingCharacters(in: CharacterSet(charactersIn: "\""))
      if source.isFileURL {
        if let url = URL(string: value), url.scheme != nil {
          guard ["http", "https"].contains(url.scheme) else {
            throw AppError("Unsupported module resource URL.")
          }
          return url.absoluteString
        }
        return URL(fileURLWithPath: value, relativeTo: source.deletingLastPathComponent())
          .standardizedFileURL.path
      }
      guard let url = URL(string: value, relativeTo: source)?.absoluteURL, url.scheme == "https",
        url.host != nil
      else { throw AppError("An installed module resource needs an HTTPS URL.") }
      return url.absoluteString
    }
    func bindRule(_ text: String, depth: Int = 0) throws -> String {
      guard depth < 12, var fields = Profile.ruleFields(text), fields.count >= 2 else {
        throw AppError("Invalid module rule.")
      }
      let raw = fields[1].trimmingCharacters(in: CharacterSet(charactersIn: "\""))
      if fields[0] == "DOMAIN-SET"
        || (fields[0] == "RULE-SET" && !["LAN", "SYSTEM"].contains(raw)
          && !inlineNames.contains(raw))
      {
        let path = try resourcePath(raw)
        guard !path.contains("\"") else { throw AppError("Invalid quote in module resource path.") }
        fields[1] = path.contains(",") ? "\"" + path + "\"" : path
      } else if ["AND", "OR", "NOT"].contains(fields[0]) {
        guard raw.first == "(", raw.last == ")",
          let conditions = Profile.ruleFields(String(raw.dropFirst().dropLast()))
        else { throw AppError("Invalid module logical rule.") }
        fields[1] =
          "("
          + (try conditions.map { child in
            guard child.first == "(", child.last == ")" else {
              throw AppError("Expected a parenthesized subrule.")
            }
            return "(" + (try bindRule(String(child.dropFirst().dropLast()), depth: depth + 1))
              + ")"
          }).joined(separator: ",") + ")"
      }
      return fields.joined(separator: ",")
    }
    func indices(_ section: String) -> [Int] {
      var inSection = false
      return lines.indices.filter { i in
        if let h = header(lines[i].text) {
          inSection = h == section
          return false
        }
        return inSection
      }
    }
    // Insert each section as an ordered batch so multiple module rules retain their order.
    var sections: [String] = []
    for line in body where !sections.contains(line.section) { sections.append(line.section) }
    for section in sections {
      let statements = body.filter { $0.section == section }
      var pending: [ProfileSource.Line] = []
      if !lines.contains(where: { header($0.text) == section }) {
        lines.append(.init(file: source, number: statements[0].number, text: "[" + section + "]"))
      }
      for statement in statements {
        var value = try substitute(statement.text, values: values)
        if ["General", "Host", "Script", "Panel", "MITM"].contains(section) {
          guard let (key, replacement) = assignment(value), !key.isEmpty else {
            throw AppError("Expected a key and value.")
          }
          let previous = indices(section).filter { assignment(lines[$0].text)?.0 == key }
          var old = previous.last.flatMap { assignment(lines[$0].text)?.1 } ?? ""
          if let left = pending.last(where: { assignment($0.text)?.0 == key }) {
            old = assignment(left.text)?.1 ?? ""
          }
          var new = replacement
          if section == "Script" {
            var fields = Profile.fields(replacement)
            for i in fields.indices {
              guard let (option, argument) = assignment(fields[i]) else {
                throw AppError("Invalid module script option.")
              }
              let unquoted = argument.trimmingCharacters(in: CharacterSet(charactersIn: "\""))
              if option == "script-path" {
                let absolute = try resourcePath(unquoted)
                guard !absolute.contains("\"") else {
                  throw AppError("Invalid quote in module script path.")
                }
                fields[i] = "script-path=\"" + absolute + "\""
              }
            }
            new = fields.joined(separator: ", ")
          }
          for op in ["%APPEND%", "%INSERT%"] where replacement.hasPrefix(op) {
            guard section == "General" || (section == "MITM" && key == "hostname") else {
              throw AppError("List operators require a General setting or MITM hostname.")
            }
            var prior = old
            if section == "MITM" && key == "hostname" {
              for prefix in ["%APPEND%", "%INSERT%"] where prior.hasPrefix(prefix) {
                prior = String(prior.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces)
              }
            }
            let added = replacement.dropFirst(op.count).trimmingCharacters(in: .whitespaces)
            new = (op == "%APPEND%" ? [prior, added] : [added, prior]).filter { !$0.isEmpty }.joined(
              separator: ", ")
          }
          for i in previous.reversed() { lines.remove(at: i) }
          pending.removeAll { assignment($0.text)?.0 == key }
          value = key + " = " + new
        } else if section == "Rule" {
          guard let parts = Profile.ruleFields(value), parts.count >= 3, parts.first != "FINAL"
          else { throw AppError("Invalid module rule or FINAL override.") }
          for flag in parts.dropFirst(3)
          where !["no-resolve", "requires-resolve"].contains(flag)
            && !flag.hasPrefix("update-interval=")
          {
            throw AppError("Unsupported module rule parameter " + flag)
          }
        }
        if section == "Rule" || section.hasPrefix("Ruleset ") { value = try bindRule(value) }
        pending.append(.init(file: source, number: statement.number, text: value))
      }
      if let headerIndex = lines.firstIndex(where: { header($0.text) == section }) {
        lines.insert(contentsOf: pending, at: headerIndex + 1)
      }
    }
    return ProfileSource(lines: lines, includedFiles: base.includedFiles)
  }
}

extension ModuleCatalog {
  // Convert an edit of the visible effective profile back to its source. Re-rendering
  // checks ambiguous diffs and prevents writing any module-owned setting to disk.
  func baseEdit(_ input: String, base: ProfileSource, effective: ProfileSource, file: URL) throws
    -> String
  {
    let after = Profile.normalize(input).components(separatedBy: "\n")
    let before = effective.lines.map(\.text)
    let changes = after.difference(from: before)
    var removed = Set<Int>()
    var inserted = Set<Int>()
    for change in changes {
      switch change {
      case .remove(let offset, _, _): removed.insert(offset)
      case .insert(let offset, _, _): inserted.insert(offset)
      }
    }
    let key = file.standardizedFileURL
    func sourceIndex(_ offset: Int) -> Int? {
      let line = effective.lines[offset]
      return line.file.standardizedFileURL == key ? line.number - 1 : nil
    }
    let message = AppError(
      "This edit changes a module setting. Edit its parameters in Modules or use Edit Profile to edit the base file."
    )
    var removeBase = Set<Int>()
    for offset in removed {
      guard let index = sourceIndex(offset) else { throw message }
      removeBase.insert(index)
    }
    var additions: [Int: [String]] = [:]
    var old = 0
    for i in after.indices {
      if inserted.contains(i) {
        let end = effective.lines.count
        let next = (old..<end).compactMap(sourceIndex).first ?? base.lines.count
        additions[next, default: []].append(after[i])
      } else {
        while removed.contains(old) { old += 1 }
        old += 1
      }
    }
    var lines: [String] = []
    for i in 0...base.lines.count {
      lines += additions[i] ?? []
      if i < base.lines.count && !removeBase.contains(i) { lines.append(base.lines[i].text) }
    }
    let result = lines.joined(separator: "\n")
    let check = try apply(to: ProfileSource(file: file, contents: result))
    guard check.text == after.joined(separator: "\n") else { throw message }
    return result
  }
}

struct ModuleUpdateReview: Identifiable {
  let id = UUID()
  let original: ModuleCatalog
  var candidate: ModuleCatalog
  var changed: [String] = []
  var errors: [String] = []
}

extension ModuleCatalog {
  func checkUpdates(only ids: Set<String>? = nil, download: (URL) async throws -> String = RemoteProfile.download) async
    -> ModuleUpdateReview
  {
    var review = ModuleUpdateReview(original: self, candidate: self)
    for (index, item) in entries.enumerated() {
      guard ids?.contains(item.id) != false, let source = item.source else { continue }
      do {
        let next =
          source.isFileURL
          ? try String(contentsOf: source, encoding: .utf8) : try await download(source)
        guard Profile.normalize(next) != Profile.normalize(item.text) else { continue }
        let parsed = try SurgeModule(next)
        let version = parsed.metadata["version"].map { " · " + $0 } ?? ""
        review.changed.append(item.title + version)
        review.candidate.entries[index].text = next
        review.candidate.entries[index].updatedAt = Date()
      } catch { review.errors.append(item.title + " · " + error.localizedDescription) }
    }
    return review
  }
}
