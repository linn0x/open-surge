import SwiftUI

/// A source-backed entry keeps its line and original text so that an edit from
/// another window cannot silently overwrite an intervening profile change.
struct ProfileEntry: Identifiable {
  let id: Int
  let section: String
  let original: String
  let value: String
  let comment: String

  var assignment: (name: String, value: String)? {
    guard let equals = value.firstIndex(of: "=") else { return nil }
    return (
      value[..<equals].trimmingCharacters(in: .whitespaces),
      value[value.index(after: equals)...].trimmingCharacters(in: .whitespaces)
    )
  }
}

struct ProfileDocument {
  let lines: [String]
  let entries: [ProfileEntry]
  private let insertionPoints: [String: Int]

  init(_ source: String) {
    lines = Profile.normalize(source).components(separatedBy: "\n")
    var section: String?
    var insertionPoints: [String: Int] = [:]
    var entries: [ProfileEntry] = []
    for (id, raw) in lines.enumerated() {
      let line = raw.trimmingCharacters(in: .whitespaces)
      guard !line.isEmpty, !["#", ";", "//"].contains(where: line.hasPrefix) else { continue }
      let value = Profile.content(line)
      if value.hasPrefix("["), value.hasSuffix("]") {
        let title = String(value.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
        section = title
        insertionPoints[title] = id + 1
      } else if let section {
        entries.append(
          ProfileEntry(
            id: id, section: section, original: raw, value: value,
            comment: String(line.dropFirst(value.count))))
        insertionPoints[section] = id + 1
      }
    }
    self.entries = entries
    self.insertionPoints = insertionPoints
  }

  func update(section: String, original: ProfileEntry?, value: String?) throws -> String {
    var result = lines
    if let value,
      value.trimmingCharacters(in: .whitespaces).isEmpty || value.contains(where: \.isNewline)
    {
      throw AppError("Enter one configuration entry.")
    }
    if let original {
      guard original.section == section,
        entries.contains(where: {
          $0.id == original.id && $0.section == section && $0.original == original.original
        })
      else {
        throw AppError("This entry changed in another window. Reopen it to edit the current value.")
      }
      if let value {
        let indent = original.original.prefix(while: { $0 == " " || $0 == "\t" })
        result[original.id] = indent + value + original.comment
      } else {
        result.remove(at: original.id)
      }
    } else if let value {
      if let index = insertionPoints[section] {
        result.insert(value, at: index)
      } else {
        if result.last != "" { result.append("") }
        result.append(contentsOf: ["[\(section)]", value, ""])
      }
    }
    return result.joined(separator: "\n")
  }
}

func copyText(_ text: String) {
  NSPasteboard.general.clearContents()
  NSPasteboard.general.setString(text, forType: .string)
}

struct ProfileEditRequest: Identifiable {
  let id = UUID()
  let section: String
  let entry: ProfileEntry?
  init(_ section: String, entry: ProfileEntry? = nil) {
    self.section = section
    self.entry = entry
  }
}

struct ProfileEntryEditor: View {
  @ObservedObject var engine: Engine
  let request: ProfileEditRequest
  @Environment(\.dismiss) private var dismiss
  @State private var originalName: String
  @State private var name: String
  @State private var value: String
  @State private var message = ""
  @State private var saving = false

  init(engine: Engine, request: ProfileEditRequest) {
    self.engine = engine
    self.request = request
    _originalName = State(initialValue: engine.profileName)
    let assignment = request.entry?.assignment
    _name = State(initialValue: assignment?.name ?? "")
    _value = State(
      initialValue: Self.isNamed(request.section)
        ? assignment?.value ?? "" : request.entry?.value ?? "")
  }

  private static func isNamed(_ section: String) -> Bool {
    ["Proxy", "Proxy Group", "Host", "Open Surge Devices"].contains(section)
  }
  private var placeholder: String {
    switch request.section {
    case "Open Surge Devices": return "host:port, server-name=host, ca-file=ca.pem, cert-file=client.pem, key-file=client.key"
    case "Proxy": return "http, proxy.example.test, 8080"
    case "Proxy Group": return "select, DIRECT, REJECT"
    case "Host": return "127.0.0.1"
    case "URL Rewrite": return #"^http://old\.example/ https://new.example/ 302"#
    case "Header Rewrite": return #"http-response ^http://example\.test/ header-add X-Test yes"#
    case "Body Rewrite": return #"http-response ^http://example\.test/ before after"#
    case "Map Local": return #"^http://example\.test/ data-type=text data="hello" status-code=200"#
    default: return ""
    }
  }
  private var noun: String { request.section == "Proxy" ? "Proxy Policy" : request.section }
  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text((request.entry == nil ? "Add " : "Edit ") + noun).font(.title2.bold())
      Form {
        if Self.isNamed(request.section) {
          TextField(request.section == "Host" ? "Hostname" : "Name", text: $name)
            .disabled(request.entry != nil && request.section != "Host")
        }
        TextField(
          Self.isNamed(request.section) ? "Parameters" : "Rule", text: $value,
          prompt: Text(placeholder), axis: .vertical
        )
        .font(.system(.body, design: .monospaced)).lineLimit(1...5)
      }
      if !message.isEmpty { Text(message).foregroundStyle(.red).textSelection(.enabled) }
      GlassActionBar {
        Spacer()
        Button("Cancel") { dismiss() }
          .buttonStyle(GlassButtonStyle(prominence: .standard))
          .keyboardShortcut(.cancelAction)
        Button("Save") { Task { await save() } }
          .buttonStyle(GlassButtonStyle(prominence: .accent))
          .keyboardShortcut(.defaultAction)
          .disabled(
            saving || engine.busy || value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
      }
    }.padding(24).frame(width: 550)
  }

  @MainActor private func save() async {
    guard engine.profileName == originalName else {
      message = "The active profile has changed. Reopen the editor."
      return
    }
    let key = name.trimmingCharacters(in: .whitespacesAndNewlines)
    let definition = value.trimmingCharacters(in: .whitespacesAndNewlines)
    if Self.isNamed(request.section)
      && (key.isEmpty || key.contains("=") || key.contains(",") || key.contains(where: \.isNewline))
    {
      message = "Enter a valid name."
      return
    }
    saving = true
    defer { saving = false }
    do {
      let line = Self.isNamed(request.section) ? "\(key) = \(definition)" : definition
      let updated = try ProfileDocument(engine.source).update(
        section: request.section, original: request.entry, value: line)
      try await engine.apply(updated)
      dismiss()
    } catch { message = error.localizedDescription }
  }
}
