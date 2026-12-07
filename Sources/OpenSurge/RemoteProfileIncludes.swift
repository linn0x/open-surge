import Foundation

/// Flattens only the sections referenced by a downloaded Surge profile. The
/// caller stores the snapshot after validation and retains its original URL.
enum RemoteProfileIncludes {
  static func expand(_ text: String, origin: URL, download: (URL) async throws -> String) async throws -> String {
    try await expand(RemoteProfile.Document(text: text, url: origin), requested: origin) { url in
      try await RemoteProfile.Document(text: download(url), url: url)
    }
  }

  static func expand(_ document: RemoteProfile.Document, requested: URL,
                     download: (URL) async throws -> RemoteProfile.Document) async throws -> String {
    guard document.text.utf8.count <= RemoteProfile.maximumBytes else { throw AppError("Profile exceeds 32 MiB.") }
    let root = try reference(requested.absoluteString, from: requested)
    // The stored refresh URL can differ from the base for a returned profile.
    // Make its relative policy paths portable before the snapshot is saved.
    if !ProfileSource.containsInclude(document.text) {
      let base = try reference(document.url.absoluteString, from: root)
      let refresh = ManagedSubscription(document.text)?.url ?? root
      guard base != refresh && document.text.contains("policy-path") else { return document.text }
    }
    let reader = Reader()
    try await reader.expand(root, document: document, section: nil, directive: nil, download: download)
    return reader.lines.joined(separator: "\n")
  }

  private static func reference(_ reference: String, from base: URL) throws -> URL {
    guard let resolved = URL(string: reference, relativeTo: base)?.absoluteURL,
      RemoteProfile.allowsRedirect(from: base, to: resolved),
      var parts = URLComponents(url: resolved.standardized, resolvingAgainstBaseURL: true)
    else { throw AppError("Remote references must use HTTP or HTTPS and cannot downgrade HTTPS.") }
    parts.fragment = nil
    parts.host = parts.host?.lowercased()
    parts.scheme = parts.scheme?.lowercased()
    if (parts.scheme == "https" && parts.port == 443) || (parts.scheme == "http" && parts.port == 80) {
      parts.port = nil
    }
    guard let url = parts.url else { throw AppError("Invalid remote profile reference.") }
    return url
  }

  private final class Reader {
    var lines: [String] = []
    private var documents: [URL: [ProfileSource.Block]] = [:]
    private var redirectTargets: [URL: URL] = [:]
    private var ancestors: Set<URL> = []
    private var inputBytes = 0
    private var outputBytes = 0
    private var visits = 0

    func expand(_ url: URL, document: RemoteProfile.Document?, section: String?, directive: ProfileSource.Line?,
                download: (URL) async throws -> RemoteProfile.Document) async throws {
      try Task.checkCancellation()
      let location = directive ?? ProfileSource.Line(file: url, number: 1, text: "")
      guard !ancestors.contains(url) else { throw location.error("Cyclic remote #!include.") }
      guard ancestors.count < 64 else { throw location.error("Detached sections exceed 64 levels.") }
      // Bounds repeated expansion even for branches that contribute no lines.
      visits += 1
      guard visits <= 4096 else { throw location.error("Too many remote #!include references.") }
      let source: (url: URL, blocks: [ProfileSource.Block])
      let knownTarget = redirectTargets[url] ?? url
      if let cached = documents[knownTarget] {
        source = (knownTarget, cached)
      } else {
        let response: RemoteProfile.Document
        if let document { response = document } else { response = try await download(url) }
        let final = try RemoteProfileIncludes.reference(response.url.absoluteString, from: url)
        inputBytes += response.text.utf8.count
        guard inputBytes <= RemoteProfile.maximumBytes else { throw location.error("Remote profile sources exceed 32 MiB.") }
        // Different include URLs can redirect to the same live document.
        // All sections in this expansion must see its first captured revision.
        let blocks = documents[final] ?? ProfileSource.Reader.parseBlocks(file: final, text: response.text)
        documents[final] = blocks
        if final != url { redirectTargets[url] = final }
        source = (final, blocks)
      }
      guard ancestors.insert(source.url).inserted else { throw location.error("Cyclic remote #!include.") }
      defer { ancestors.remove(source.url) }
      for entry in try ProfileSource.Reader.entries(source.blocks, section: section, location: location, file: source.url) {
        switch entry {
        case .line(let line, let section):
          let text = section == "Proxy Group" ? try line.rebasingPolicyPath {
            try RemoteProfileIncludes.reference($0, from: line.file)
          } : line.text
          outputBytes += text.utf8.count + (lines.isEmpty ? 0 : 1)
          guard outputBytes <= RemoteProfile.maximumBytes else { throw line.error("Expanded profile exceeds 32 MiB.") }
          lines.append(text)
        case .include(let path, let name, let source):
          let child = try RemoteProfileIncludes.reference(path, from: source.file)
          try await expand(child, document: nil, section: name, directive: source, download: download)
        }
      }
    }
  }
}
