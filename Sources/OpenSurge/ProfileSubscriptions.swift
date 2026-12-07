import Foundation

extension ProfileSource {
  func resourceURLs(for profile: Profile, root: URL, origin: URL?) throws -> [(PolicyPath, URL)] {
    try profile.policyPaths.map { spec in
      let file = lines[spec.line - 1].file
      let base = file.standardizedFileURL == root.standardizedFileURL ? (origin ?? file) : file
      return (spec, try PolicySubscriptionStore.resolve(spec.path, relativeTo: base))
    }
  }

  /// Imported files can move or be flattened. Preserve the declaring file as
  /// the base of each policy-path before copying the configuration.
  func importSnapshot(origin: URL? = nil) throws -> String {
    var inGroups = false
    return try lines.map { line in
      if line.text.contains("[") {
        let header = Profile.content(try ModuleRequirement.line(line.text))
        if header.hasPrefix("["), header.hasSuffix("]") { inGroups = header == "[Proxy Group]" }
      }
      guard inGroups else { return line.text }
      return try line.rebasingPolicyPath { path in
        let url = try PolicySubscriptionStore.resolve(path, relativeTo: origin ?? line.file)
        return URL(string: path)?.scheme == nil ? url : nil
      }
    }.joined(separator: "\n")
  }
}

extension ProfileSource.Line {
  /// Change only the value in the active declaration. Keep spacing, comments,
  /// and both forms of conditional directive exactly as the author wrote them.
  func rebasingPolicyPath(_ resolve: (String) throws -> URL?) throws -> String {
    guard text.contains("policy-path") else { return text }
    let statement = Profile.content(try ModuleRequirement.line(text))
    guard !statement.isEmpty, !["#", ";", "//"].contains(where: statement.hasPrefix),
          let declaration = text.range(of: statement), let equal = text[declaration].firstIndex(of: "=")
    else { return text }
    var remaining = text.index(after: equal)..<declaration.upperBound
    for field in Profile.fields(String(text[remaining])) where !field.isEmpty {
      guard let range = text.range(of: field, range: remaining) else { return text }
      remaining = range.upperBound..<declaration.upperBound
      guard let split = text[range].firstIndex(of: "="),
            text[range.lowerBound..<split].trimmingCharacters(in: .whitespaces) == "policy-path" else { continue }
      let raw = text[text.index(after: split)..<range.upperBound]
      let value = raw.trimmingCharacters(in: .whitespaces)
      let path = value.trimmingCharacters(in: CharacterSet(charactersIn: "\""))
      guard !path.isEmpty else { throw error("Empty policy-path.") }
      guard let url = try resolve(path), let valueRange = raw.range(of: value) else { return text }
      return text.replacingCharacters(in: valueRange, with: "\"\(url.absoluteString)\"")
    }
    return text
  }
}

struct PreparedPolicies {
  var profile: Profile
  var bodies: [String: String]
  var candidates: [PolicySubscriptionStore.Candidate]
}

struct ProfileSubscriptions {
  let store: PolicySubscriptionStore
  let directory: URL

  init(folder: URL, binary: URL, download: @escaping (URL) async throws -> String) {
    directory = folder.appendingPathComponent("policy-subscriptions", isDirectory: true)
    store = PolicySubscriptionStore(directory: directory, download: download,
      normalize: { try SubscriptionImport.resource($0, binary: binary) })
  }

  func cached(_ document: ProfileSource, root: URL, origin: URL?) throws -> PreparedPolicies {
    let base = try document.parsed()
    var bodies = [String: String]()
    var candidates = [URL: PolicySubscriptionStore.Candidate]()
    let paths = try document.resourceURLs(for: base, root: root, origin: origin)
    for (spec, url) in paths {
      if let candidate = candidates[url] ?? PolicySubscriptionStore.cachedCandidate(url, directory: directory) {
        candidates[url] = candidate
        bodies[spec.group] = candidate.text
      }
    }
    var parsed = bodies.isEmpty ? base : try document.parsed(policyResources: bodies)
    parsed.resourceDNSHosts.formUnion(paths.compactMap { $0.1.host })
    if let host = origin?.host { parsed.resourceDNSHosts.insert(host) }
    parsed.warnings += SubscriptionImport.warnings(in: document.text)
    return PreparedPolicies(profile: parsed, bodies: bodies, candidates: Array(candidates.values))
  }

  func prepare(_ document: ProfileSource, root: URL, origin: URL?, force: Bool) async throws -> PreparedPolicies {
    let base = try document.parsed()
    let paths = try document.resourceURLs(for: base, root: root, origin: origin)
    var candidates = [URL: PolicySubscriptionStore.Candidate]()
    var intervals = [URL: Int]()
    for (spec, url) in paths {
      // A negative interval disables refresh for this group only.
      let current = intervals[url] ?? -1
      if current < 0 || (spec.updateInterval >= 0 && spec.updateInterval < current) {
        intervals[url] = spec.updateInterval
      }
    }
    for (url, interval) in intervals {
      candidates[url] = try await store.stage(url, updateInterval: TimeInterval(interval), force: force)
    }
    let bodies = Dictionary(uniqueKeysWithValues: paths.compactMap { spec, url in candidates[url].map { (spec.group, $0.text) } })
    var parsed = paths.isEmpty ? base : try document.parsed(policyResources: bodies)
    parsed.resourceDNSHosts.formUnion(paths.compactMap { $0.1.host })
    if let host = origin?.host { parsed.resourceDNSHosts.insert(host) }
    parsed.warnings += SubscriptionImport.warnings(in: document.text)
    for (spec, url) in paths {
      if candidates[url]?.warning != nil {
        parsed.warnings.append("Policy group '\(spec.group)' is using its last saved subscription after a refresh failure.")
      }
      if let text = bodies[spec.group] { parsed.warnings += SubscriptionImport.warnings(in: text) }
    }
    return PreparedPolicies(profile: parsed, bodies: bodies, candidates: Array(candidates.values))
  }
}
