import Foundation

/// Immutable, ordered expansion of one local profile. A rule's id indexes both
/// this text and the corresponding original location; it never indexes a child
/// file through an unrelated root document.
struct ProfileSource {
  struct Line {
    let file: URL
    let number: Int
    let text: String
    var rootIncludeLine: Int? = nil
    func error(_ reason: String) -> AppError {
      AppError("Invalid line in \(file.lastPathComponent) at #\(number)\nError: \(reason)")
    }
  }
  let lines: [Line]
  let includedFiles: [URL]
  var text: String { lines.map(\.text).joined(separator: "\n") }

  init(lines: [Line], includedFiles: [URL]) {
    self.lines = lines
    self.includedFiles = includedFiles
  }

  init(file: URL, contents: String? = nil) throws {
    var reader = Reader()
    try reader.expand(file.standardizedFileURL, contents: contents, section: nil, directive: nil)
    lines = reader.result
    includedFiles = reader.includes
  }
  func parsed(policyResources: [String: String] = [:]) throws -> Profile {
    do { return try Profile(text, policyResources: policyResources) } catch let error as ProfileLineError {
      guard lines.indices.contains(error.line - 1) else { throw error }
      throw lines[error.line - 1].error(error.reason)
    }
  }

  func validationError(_ error: Error, profile: Profile) -> Error {
    // The native validator numbers active rules, excluding comments and
    // disabled rules. Convert its ordinal before using the expansion map.
    let message = error.localizedDescription
    guard let match = message.range(of: #"\brule [0-9]+:"#, options: .regularExpression),
      let ordinal = Int(message[match].dropFirst(5).dropLast()), ordinal > 0
    else { return error }
    let rules = profile.rules.filter(\.enabled)
    guard rules.indices.contains(ordinal - 1), lines.indices.contains(rules[ordinal - 1].id) else {
      return error
    }
    return lines[rules[ordinal - 1].id].error(message)
  }

  static func containsInclude(_ text: String) -> Bool {
    Profile.normalize(text).components(separatedBy: "\n").contains {
      Reader.includeArgument($0) != nil
    }
  }

  struct Block {
    let name: String?
    let header: Line?
    var body: [Line]
  }
  struct Reader {
    var result: [Line] = []
    var includes: [URL] = []
    private var documents: [URL: [Block]] = [:]
    private var stack: [URL] = []
    private var byteCount = 0

    init() {}
    static func includeArgument(_ raw: String) -> String? {
      let line = raw.trimmingCharacters(in: .whitespaces)
      let keyword = "#!include"
      guard line.hasPrefix(keyword) else { return nil }
      let rest = Profile.content(line).dropFirst(keyword.count)
      guard rest.isEmpty || rest.first?.isWhitespace == true else { return nil }
      return String(rest).trimmingCharacters(in: .whitespaces)
    }
    private static func content(_ raw: String) -> String {
      Profile.content(raw)
    }
    private static func paths(_ argument: String, line: Line) throws -> [String] {
      var paths: [String] = []
      var part = ""
      var quote: Character?
      for c in argument {
        if let open = quote {
          if c == open { quote = nil } else { part.append(c) }
        } else if c == "\"" || c == "'" {
          quote = c
        } else if c == "," {
          paths.append(part.trimmingCharacters(in: .whitespaces))
          part = ""
        } else {
          part.append(c)
        }
      }
      paths.append(part.trimmingCharacters(in: .whitespaces))
      guard quote == nil, !paths.contains("") else {
        throw line.error("Expected one or more paths after #!include.")
      }
      return paths
    }
    private mutating func blocks(_ file: URL, contents: String?) throws -> [Block] {
      if let cached = documents[file] { return cached }
      let content: String
      if let contents {
        content = contents
      } else {
        content = try String(contentsOf: file, encoding: .utf8)
      }
      let blocks = Self.parseBlocks(file: file, text: content)
      documents[file] = blocks
      return blocks
    }

    static func parseBlocks(file: URL, text content: String) -> [Block] {
      var blocks = [Block(name: nil, header: nil, body: [])]
      for (index, raw) in Profile.normalize(content).components(separatedBy: "\n").enumerated() {
        let raw = index == 0 && raw.hasPrefix("\u{feff}") ? String(raw.dropFirst()) : raw
        let source = Line(file: file, number: index + 1, text: raw)
        let clean = Self.content(raw)
        if clean.hasPrefix("["), clean.hasSuffix("]") {
          blocks.append(Block(name: String(clean.dropFirst().dropLast()), header: source, body: []))
        } else {
          blocks[blocks.count - 1].body.append(source)
        }
      }
      return blocks
    }
    private mutating func append(_ line: Line) throws {
      byteCount += line.text.utf8.count + 1
      guard byteCount <= 32 * 1024 * 1024 else {
        throw line.error("Expanded profile exceeds 32 MiB.")
      }
      result.append(line)
    }
    private static func wildcard(_ name: String?) -> String? {
      guard let name, name.hasSuffix(" *") else { return nil }
      let type = String(name.dropLast(2))
      return ["Ruleset", "WireGuard", "Tailscale"].contains(type) ? type + " " : nil
    }
    mutating func expand(_ file: URL, contents: String? = nil, section: String?, directive: Line?,
                         rootIncludeLine: Int? = nil)
      throws
    {
      let identity = file.resolvingSymlinksInPath().standardizedFileURL
      let location = directive ?? Line(file: file, number: 1, text: "")
      guard !stack.contains(identity) else {
        throw location.error(
          "Cyclic #!include: "
            + (stack + [identity]).map(\.lastPathComponent).joined(separator: " → "))
      }
      guard stack.count < 64 else { throw location.error("Detached sections exceed 64 levels.") }
      stack.append(identity)
      defer { stack.removeLast() }
      let all: [Block]
      do { all = try blocks(file, contents: contents) } catch {
        throw location.error(
          "Failed to load detached section from \(file.path): \(error.localizedDescription)")
      }
      if directive != nil && !includes.contains(file) { includes.append(file) }
      for entry in try Self.entries(all, section: section, location: location, file: file) {
        switch entry {
        case .line(var source, _):
          source.rootIncludeLine = rootIncludeLine
          try append(source)
        case .include(let path, let name, let source):
          guard URLComponents(string: path)?.scheme == nil else {
            throw source.error("Only local file paths are supported in detached sections.")
          }
          let child = URL(fileURLWithPath: path, relativeTo: file.deletingLastPathComponent()).standardizedFileURL
          try expand(child, section: name, directive: source, rootIncludeLine: rootIncludeLine ?? source.number)
        }
      }
    }

    enum Entry {
      case line(Line, section: String?)
      case include(String, section: String, directive: Line)
    }

    static func entries(_ all: [Block], section: String?, location: Line, file: URL) throws -> [Entry] {
      var entries: [Entry] = []
      let selected: [Block]
      if let section {
        guard all.contains(where: { $0.header != nil }) else {
          throw location.error("Not a valid Surge profile: " + file.lastPathComponent)
        }
        if let prefix = wildcard(section) {
          selected = all.filter { $0.name?.hasPrefix(prefix) == true }
        } else {
          selected = all.filter { $0.name == section }
        }
        guard !selected.isEmpty else {
          throw location.error(
            "Section [\(section)] doesn't exist in the detached section file: "
              + file.lastPathComponent)
        }
      } else {
        selected = all
      }
      for block in selected {
        let isWildcard = wildcard(block.name) != nil
        if let header = block.header, !isWildcard, section == nil || wildcard(section) != nil {
          entries.append(.line(header, section: nil))
        }
        for source in block.body {
          if let arg = Self.includeArgument(source.text) {
            guard let name = block.name else {
              throw source.error("#!include must be inside a profile section.")
            }
            for path in try paths(arg, line: source) {
              entries.append(.include(path, section: name, directive: source))
            }
          } else {
            if isWildcard {
              let value = Self.content(source.text)
              guard
                value.isEmpty || value.hasPrefix("#") || value.hasPrefix(";")
                  || value.hasPrefix("//")
              else { throw source.error("A wildcard section expects #!include.") }
            }
            entries.append(.line(source, section: block.name))
          }
        }
      }
      return entries
    }
  }
}
