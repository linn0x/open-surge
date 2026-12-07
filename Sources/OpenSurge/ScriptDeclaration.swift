import Foundation

extension Profile {
  mutating func addScriptEntry(section: String, key: String, value: String, line i: Int) throws {
    let fail = { (reason: String) in ProfileLineError(line: i + 1, reason: reason) }
    let isPanel = section == "Panel"
    let accepted =
      isPanel
      ? ["title", "content", "style", "icon", "icon-color", "script-name", "update-interval"]
      : [
        "type", "script-path", "argument", "timeout", "cronexp", "event-name", "debug", "engine",
        "pattern", "requires-body", "full-header-mode", "binary-body-mode", "max-size",
        "script-update-interval",
      ]
    var options: [String: String] = [:]
    for entry in try ScriptSyntax.fields(value) {
      let pair = entry.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
      guard pair.count == 2 else { throw fail("Expected a named option.") }
      let option = pair[0].trimmingCharacters(in: .whitespaces)
      guard accepted.contains(option), options[option] == nil else {
        throw fail("Unsupported or duplicate option " + option)
      }
      var value = pair[1].trimmingCharacters(in: .whitespaces)
      if let first = value.first, first == "\"" || first == "'",
        value.count >= 2 && value.last == first
      {
        value = String(value.dropFirst().dropLast())
      }
      options[option] = value
    }
    if isPanel {
      guard panels[key] == nil,
        options["style"].map({ ["info", "good", "alert", "error"].contains($0) }) ?? true,
        options["update-interval"].map({ (Int($0) ?? -1) >= 0 }) ?? true
      else { throw fail("Invalid panel or duplicate panel name.") }
      panels[key] = options
    } else {
      let type = options["type"] ?? "generic"
      guard ["auto", "jsc", "webview"].contains(options["engine"] ?? "auto") else {
        throw fail("Invalid script engine.")
      }
      guard
        ["generic", "rule", "dns", "cron", "event", "http-request", "http-response"].contains(type),
        let path = options["script-path"], !path.isEmpty, ruleScripts[key] == nil,
        let timeout = Double(options["timeout"] ?? "5"), timeout > 0, timeout <= 60,
        let debug = Bool(options["debug"] ?? "false"),
        type == "cron" ? options["cronexp"] != nil : options["cronexp"] == nil,
        type == "event" || options["event-name"] == nil
      else { throw fail("Invalid script type, path, schedule, timeout or duplicate name.") }
      let http = type == "http-request" || type == "http-response"
      guard let body = Bool(options["requires-body"] ?? "false"),
        let full = Bool(options["full-header-mode"] ?? "false"),
        let binary = Bool(options["binary-body-mode"] ?? "false"),
        let size = Int(options["max-size"] ?? "10485760"), size >= -1,
        let interval = Int(options["script-update-interval"] ?? "86400"),
        (-1...2_147_483_647).contains(interval),
        http
          ? (options["pattern"]?.isEmpty == false)
          : ["pattern", "requires-body", "full-header-mode", "binary-body-mode", "max-size"]
            .allSatisfy({ options[$0] == nil })
      else { throw fail("Invalid HTTP script options.") }
      ruleScripts[key] = [
        "engine": options["engine"] ?? "auto", "binary-body-mode": binary,
        "script-update-interval": interval,
        "pattern": options["pattern"] ?? "", "order": i, "max-size": size, "requires-body": body,
        "full-header-mode": full, "type": type, "path": path, "argument": options["argument"] ?? "",
        "timeout": timeout, "debug": debug, "cronexp": options["cronexp"] ?? "",
        "event-name": options["event-name"] ?? "",
      ]
    }
  }
}

enum ScriptSyntax {
  static func settingEngine(_ value: String, for name: String, at index: Int, in source: String)
    throws -> String
  {
    var lines = Profile.normalize(source).components(separatedBy: "\n")
    guard lines.indices.contains(index), ["auto", "jsc", "webview"].contains(value) else {
      throw AppError("The selected script declaration changed.")
    }
    let original = lines[index]
    let indentation = original.prefix(while: { $0 == " " || $0 == "\t" })
    let trimmed = String(original.dropFirst(indentation.count))
    let statement = Profile.content(trimmed)
    let suffix = String(trimmed.dropFirst(statement.count))
    let options: String
    if let legacy = try legacy(statement), legacy.name == name {
      options = legacy.options
    } else if let equal = statement.firstIndex(of: "="),
      statement[..<equal].trimmingCharacters(in: .whitespaces) == name
    {
      options = String(statement[statement.index(after: equal)...])
    } else {
      throw AppError("Edit this conditional declaration in the profile editor.")
    }
    var parts = try fields(options).filter { field in
      field.split(separator: "=", maxSplits: 1).first?.trimmingCharacters(in: .whitespaces)
        != "engine"
    }
    parts.append("engine=" + value)
    lines[index] = indentation + name + " = " + parts.joined(separator: ", ") + suffix
    return lines.joined(separator: "\n")
  }

  static func fields(_ text: String) throws -> [String] {
    var fields: [String] = []
    var field = ""
    var quote: Character?
    var escaped = false
    for character in text {
      if let opening = quote {
        field.append(character)
        if escaped {
          escaped = false
        } else if character == "\\" {
          escaped = true
        } else if character == opening {
          quote = nil
        }
      } else if character == "," {
        fields.append(field.trimmingCharacters(in: .whitespaces))
        field = ""
      } else {
        field.append(character)
        if character == "\"" || character == "'" { quote = character }
      }
    }
    guard quote == nil else { throw AppError("Unterminated quoted script option.") }
    fields.append(field.trimmingCharacters(in: .whitespaces))
    return fields
  }

  static func legacy(_ text: String) throws -> (name: String, options: String)? {
    guard let space = text.firstIndex(where: \.isWhitespace) else { return nil }
    let kind = String(text[..<space])
    guard
      ["dns", "generic", "rule", "cron", "event", "http-request", "http-response"].contains(kind)
    else { return nil }
    let rest = String(text[space...]).trimmingCharacters(in: .whitespaces)
    guard !rest.hasPrefix("="),
      let firstOption = rest.range(
        of:
          #"(?:^|\s)(?:script-path|timeout|argument|debug|engine|requires-body|pattern|cronexp|event-name)\s*="#,
        options: .regularExpression)
    else { return nil }
    let value = String(rest[..<firstOption.lowerBound]).trimmingCharacters(in: .whitespaces)
    let options = String(rest[firstOption.lowerBound...]).trimmingCharacters(in: .whitespaces)
    let path = try fields(options).compactMap { option -> String? in
      let pair = option.split(separator: "=", maxSplits: 1)
      guard pair.count == 2, pair[0].trimmingCharacters(in: .whitespaces) == "script-path" else {
        return nil
      }
      return pair[1].trimmingCharacters(in: CharacterSet(charactersIn: " \"'"))
    }.first
    guard let path else { throw AppError("A legacy script requires script-path.") }
    let name = URL(string: path)?.lastPathComponent ?? URL(fileURLWithPath: path).lastPathComponent
    var prefix = "type=" + kind + ","
    switch kind {
    case "http-request", "http-response": prefix += "pattern=" + value + ","
    case "cron": prefix += "cronexp=" + value + ","
    case "event": prefix += "event-name=" + value + ","
    default: return (value.isEmpty ? name : value, prefix + options)
    }
    return (name, prefix + options)
  }
}
