import Darwin
import Foundation

/// Requirement expressions use a small predicate grammar with no function calls or key paths.
struct ModuleRequirement {
  enum Value: Equatable {
    case number(Int)
    case text(String)
  }
  static var environment: [String: Value] {
    var size = 0
    var model = ""
    if sysctlbyname("hw.model", nil, &size, nil, 0) == 0 && size > 0 {
      var buffer = [CChar](repeating: 0, count: size)
      if sysctlbyname("hw.model", &buffer, &size, nil, 0) == 0 { model = String(cString: buffer) }
    }
    return [
      // The compatibility baseline is Surge Mac 6.12.0.
      "CORE_VERSION": .number(6_012_000),
      "SYSTEM": .text("macOS"),
      "SYSTEM_VERSION": .text(ProcessInfo.processInfo.operatingSystemVersionString),
      "DEVICE_MODEL": .text(model),
      "LANGUAGE": .text(Locale.preferredLanguages.first ?? Locale.current.identifier),
      "DEVICE_NAME": .text(Host.current().localizedName ?? ProcessInfo.processInfo.hostName),
    ]
  }
  private let tokens: [String]
  private var cursor = 0
  private let variables: [String: Value]
  init(_ string: String, variables: [String: Value] = Self.environment) throws {
    self.variables = variables
    var expression = string.trimmingCharacters(in: .whitespaces)
    if expression.first == "\"", expression.last == "\"", expression.count >= 2 {
      expression = String(expression.dropFirst().dropLast())
    }
    let lexer = try NSRegularExpression(
      pattern:
        #"\s*(>=|=>|<=|=<|==|!=|<>|&&|\|\||[()!<>=]|'(?:[^'\\]|\\.)*'|[A-Za-z_][A-Za-z_0-9]*|[0-9]+)"#
    )
    let source = expression as NSString
    var parsed: [String] = []
    var offset = 0
    while offset < source.length {
      guard parsed.count < 512,
        let match = lexer.firstMatch(
          in: expression, options: .anchored,
          range: NSRange(location: offset, length: source.length - offset))
      else { throw AppError("Invalid module requirement expression.") }
      parsed.append(source.substring(with: match.range(at: 1)))
      offset = NSMaxRange(match.range)
    }
    tokens = parsed
  }
  mutating func evaluate() throws -> Bool {
    let result = try disjunction(depth: 0)
    guard cursor == tokens.count else { throw AppError("Unexpected tokens in module requirement.") }
    return result
  }
  private mutating func accept(_ words: String...) -> Bool {
    guard cursor < tokens.count, words.contains(tokens[cursor].uppercased()) else { return false }
    cursor += 1
    return true
  }
  private mutating func next() throws -> String {
    guard cursor < tokens.count else { throw AppError("Incomplete module requirement.") }
    defer { cursor += 1 }
    return tokens[cursor]
  }
  private mutating func disjunction(depth: Int) throws -> Bool {
    var matched = try conjunction(depth: depth)
    while accept("||", "OR") {
      let right = try conjunction(depth: depth)
      matched = matched || right
    }
    return matched
  }
  private mutating func conjunction(depth: Int) throws -> Bool {
    var matched = try term(depth: depth)
    while accept("&&", "AND") {
      let right = try term(depth: depth)
      matched = matched && right
    }
    return matched
  }
  private mutating func term(depth: Int) throws -> Bool {
    guard depth < 48 else { throw AppError("Module requirement exceeds its nesting limit.") }
    if accept("!", "NOT") { return try !term(depth: depth + 1) }
    if accept("(") {
      let result = try disjunction(depth: depth + 1)
      guard accept(")") else { throw AppError("Unclosed module requirement group.") }
      return result
    }
    let leftToken = try next()
    let op = try next().uppercased()
    let rightToken = try next()
    let left = try value(leftToken)
    let right = try value(rightToken)
    let cmp: ComparisonResult
    switch (left, right) {
    case (.number(let a), .number(let b)):
      cmp = a == b ? .orderedSame : a < b ? .orderedAscending : .orderedDescending
    case (.text(let a), .text(let b)):
      switch op {
      case "CONTAINS": return a.contains(b)
      case "BEGINSWITH": return a.hasPrefix(b)
      case "ENDSWITH": return a.hasSuffix(b)
      case "LIKE", "MATCHES":
        let pattern =
          op == "MATCHES"
          ? b
          : NSRegularExpression.escapedPattern(for: b).replacingOccurrences(of: "\\*", with: ".*")
            .replacingOccurrences(of: "\\?", with: ".")
        let regex = try NSRegularExpression(pattern: "\\A(?:" + pattern + ")\\z")
        return regex.firstMatch(in: a, range: NSRange(a.startIndex..., in: a)) != nil
      default: cmp = a.compare(b, options: .literal)
      }
    default: throw AppError("Module requirement compares incompatible values.")
    }
    switch op {
    case "=", "==": return cmp == .orderedSame
    case "!=", "<>": return cmp != .orderedSame
    case "<": return cmp == .orderedAscending
    case "<=", "=<": return cmp != .orderedDescending
    case ">": return cmp == .orderedDescending
    case ">=", "=>": return cmp != .orderedAscending
    default: throw AppError("Unsupported module requirement operator " + op)
    }
  }
  private func value(_ token: String) throws -> Value {
    if token.first == "'", token.last == "'" {
      return .text(
        String(token.dropFirst().dropLast()).replacingOccurrences(of: "\\'", with: "'")
          .replacingOccurrences(of: "\\\\", with: "\\"))
    }
    if let n = Int(token) { return .number(n) }
    if let v = variables[token] { return v }
    throw AppError("Unknown module requirement variable " + token)
  }
}

extension ModuleRequirement {
  static func line(_ raw: String) throws -> String {
    let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard text.contains("#!") || text.contains("//!") else { return text }
    let statement = Profile.content(text)
    let suffix = text.dropFirst(statement.count).trimmingCharacters(in: .whitespaces)
    let leading = text.hasPrefix("#!") || text.hasPrefix("//!")
    let directive = leading ? text : suffix
    let prefix: String
    if directive.hasPrefix("#!") { prefix = "#!" }
    else if directive.hasPrefix("//!") { prefix = "//!" }
    else { return text }
    let tokens = directive.dropFirst(prefix.count).split(maxSplits: 1, whereSeparator: \.isWhitespace)
    guard let keyword = tokens.first else { return text }
    var remainder = tokens.count == 2 ? String(tokens[1]).trimmingCharacters(in: .whitespaces) : ""
    let matched: Bool
    switch keyword.uppercased() {
    case "MACOS-ONLY": matched = true
    case "IOS-ONLY", "TVOS-ONLY": matched = false
    case "REQUIREMENT":
      let expression: String
      if !leading { expression = remainder; remainder = "" }
      else if remainder.first == "\"" {
        guard let end = remainder.dropFirst().firstIndex(of: "\"") else { throw AppError("Unterminated requirement expression.") }
        expression = String(remainder[...end])
        remainder = remainder[remainder.index(after: end)...].trimmingCharacters(in: .whitespaces)
      } else {
        let pieces = remainder.split(maxSplits: 1, whereSeparator: \.isWhitespace)
        guard pieces.count == 2 else { throw AppError("Expected a requirement expression and statement.") }
        expression = String(pieces[0]); remainder = String(pieces[1])
      }
      var predicate = try ModuleRequirement(expression)
      matched = try predicate.evaluate()
    default: return text
    }
    guard leading ? !remainder.isEmpty : remainder.isEmpty else { throw AppError("Malformed line requirement.") }
    return matched ? (leading ? remainder : statement) : ""
  }
}
