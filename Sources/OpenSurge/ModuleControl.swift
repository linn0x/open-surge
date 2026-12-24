import Foundation
import CoreFoundation

final class ModuleFrames: @unchecked Sendable {
  private let lock = NSLock()
  private var buffer = Data()
  func consume(_ chunk: Data) -> [Data] {
    lock.lock()
    defer { lock.unlock() }
    buffer.append(chunk)
    var packets: [Data] = []
    while let end = buffer.firstIndex(of: 10) {
      packets.append(Data(buffer[..<end]))
      buffer.removeSubrange(...end)
    }
    return packets
  }
}

private struct ModuleAPIError: LocalizedError {
  let status: Int
  let errorDescription: String?
  init(_ status: Int, _ message: String) { self.status = status; self.errorDescription = message }
}

extension ModuleCatalog {
  fileprivate func index(named name: String) throws -> Int {
    let hits = entries.indices.filter { entries[$0].title == name }
    guard let first = hits.first else { throw ModuleAPIError(404, "Module not found: " + name) }
    guard hits.count == 1 else { throw ModuleAPIError(409, "More than one module is named " + name) }
    return first
  }

  fileprivate func summary(_ item: ModuleInstance, includeText: Bool) -> [String: Any] {
    let kind = item.source == nil ? "internal" : (item.source?.isFileURL == true ? "local" : "installed")
    var out: [String: Any] = ["name": item.title, "enabled": item.enabled, "type": kind]
    out["path"] = item.source.map { $0.isFileURL ? $0.path : $0.absoluteString } as Any? ?? NSNull()
    var modified = item.updatedAt
    if let file = item.source, file.isFileURL {
      modified = (try? file.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate
    }
    out["updated-at"] = modified?.timeIntervalSince1970 as Any? ?? NSNull()
    if includeText { out["text"] = item.text }
    do {
      let module = try SurgeModule(item.text)
      out["header"] = module.metadata
      out["description"] = module.metadata["desc"] as Any? ?? NSNull()
      out["category"] = module.metadata["category"] as Any? ?? NSNull()
      out["arguments"] = module.defaults.keys.sorted()
      try module.checkRequirements()
      out["sections"] = try module.sectionCounts(overrides: item.arguments)
    } catch { out["load-error"] = error.localizedDescription }
    return out
  }

  fileprivate var response: [String: Any] {
    ["available": entries.map(\.title), "enabled": entries.filter(\.enabled).map(\.title),
     "modules": entries.map { summary($0, includeText: false) }]
  }
}

extension Engine {
  func handleModuleCommand(action: String, name: String, body: Any?) async throws -> [String: Any] {
    let original = modules
    switch action {
    case "manage-profile": return try await manageProfile(body)
    case "events": return try eventPage(body)
    case "add-rule":
      guard let input = body as? [String: String], let name = input["profile"], let rule = input["rule"] else {
        throw ModuleAPIError(400, "Expected a profile name and one routing rule.")
      }
      guard name == profileName else { throw ModuleAPIError(409, "The active profile changed. Retry the command.") }
      let edit = try profiles.addingRule(rule, to: name, modules: modules)
      try await applyBaseProfile(edit.text)
      return ["profile": name, "rule": rule, "reloaded": true]
    case "list": return original.response
    case "show": return original.summary(original.entries[try original.index(named: name)], includeText: true)
    case "set":
      guard let flags = body as? [String: Any], !flags.isEmpty else {
        throw ModuleAPIError(400, "Expected a mapping of module names to boolean states.")
      }
      var next = original
      for (name, state) in flags {
        guard let flag = state as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID() else {
          throw ModuleAPIError(400, "Expected a boolean state for " + name)
        }
        next.entries[try original.index(named: name)].enabled = flag.boolValue
      }
      if next != original { try await changeModules(next, from: original) }
      return modules.response
    case "update":
      guard let input = body as? [String: Any], let names = input["names"] as? [String] else {
        throw ModuleAPIError(400, "Expected a list of module names.")
      }
      let ids = try Set(names.map { name in
        let item = original.entries[try original.index(named: name)]
        guard item.source != nil else { throw ModuleAPIError(400, "Built-in modules have no update source.") }
        return item.id
      })
      let checked = await original.checkUpdates(only: names.isEmpty ? nil : ids)
      guard checked.errors.isEmpty else { throw ModuleAPIError(400, checked.errors.joined(separator: "\n")) }
      if !checked.changed.isEmpty { try await changeModules(checked.candidate, from: original) }
      return ["updated": checked.changed]
    default: throw ModuleAPIError(400, "Unknown module command.")
    }
  }

  func respondToModuleCommand(_ packet: Data, pipe: FileHandle, session: UUID) async {
    guard let frame = (try? JSONSerialization.jsonObject(with: packet)) as? [String: Any],
      let id = frame["id"] as? String, let action = frame["action"] as? String,
      let name = frame["name"] as? String, activeModuleSession(session)
    else { return }
    if action == "udp-protection-result" {
      receiveUDPResult(id: id, value: name, ok: frame["ok"] as? Bool == true)
      return
    }
    let status: Int
    let value: [String: Any]
    do {
      value = try await handleModuleCommand(action: action, name: name, body: frame["body"])
      status = 200
    } catch {
      value = ["message": error.localizedDescription, "error": error.localizedDescription]
      status = (error as? ModuleAPIError)?.status ?? 400
    }
    guard activeModuleSession(session),
      var data = try? JSONSerialization.data(withJSONObject: ["id": id, "status": status, "value": value])
    else { return }
    data.append(10)
    let frameData = data
    moduleReplies.async { try? pipe.write(contentsOf: frameData) }
  }
}

extension Engine {
  private func manageProfile(_ body: Any?) async throws -> [String: Any] {
    guard let args = body as? [String: String], let action = args["action"],
      let name = args["name"] else { throw ModuleAPIError(400, "Expected action and profile name.") }
    _ = try profiles.url(for: name)
    // On case-insensitive volumes an alternative spelling must never bypass the active/default guards.
    if !["create", "import", "check"].contains(action), !profiles.names().contains(name) {
      throw ModuleAPIError(404, "Unknown profile.")
    }
    switch action {
    case "show": return ["name": name, "text": try profiles.text(for: name)]
    case "create", "update", "check":
      guard let text = args["text"], !text.isEmpty, !ProfileSource.containsInclude(text) else {
        throw ModuleAPIError(400, "Supply a nonempty profile without local includes.")
      }
      if action == "check" {
        _ = try ProfileSource(file: profiles.url(for: name), contents: Profile.normalize(text)).parsed()
        return ["validSyntax": true]
      }
      if action == "create" { try await createProfile(name: name, text: text) }
      else {
        guard name == profileName else { throw ModuleAPIError(409, "Switch to this profile before editing it.") }
        guard profileIncludes.isEmpty, profiles.remoteSource(for: name) == nil else {
          throw ModuleAPIError(409, "Create a local copy before editing an included or subscribed profile.")
        }
        try await applyBaseProfile(Profile.normalize(text))
      }
    case "import":
      let url = try RemoteProfile.subscriptionURL(args["url"] ?? "")
      try await importRemoteProfile(name: name, source: url)
    case "use": try await switchProfile(to: name)
    case "refresh": try await refreshRemoteProfile(name)
    case "delete": try trashProfile(name)
    default: throw ModuleAPIError(400, "Unsupported profile operation.")
    }
    return ["active": profileName, "profiles": profileNames]
  }

  private func eventPage(_ body: Any?) throws -> [String: Any] {
    guard let args = body as? [String: Any] else { throw ModuleAPIError(400, "Invalid log query.") }
    let limit = args["limit"] as? Int ?? 50
    guard (1...200).contains(limit) else { throw ModuleAPIError(400, "Limit must be 1–200.") }
    let cursor = args["cursor"] as? String ?? ""
    let filter = args["filter"] as? String ?? ""
    let entries = live.entries
    let position = cursor.isEmpty ? nil : entries.firstIndex { $0.id.uuidString == cursor }
    let matches = entries.prefix(position ?? entries.count).reversed().filter {
      filter.isEmpty || $0.text.localizedCaseInsensitiveContains(filter)
    }
    let page = position == nil ? matches.suffix(limit) : matches.prefix(limit)
    let more = position != nil && matches.count > limit
    let next = more ? page.last?.id.uuidString : entries.first?.id.uuidString
    let rows: [[String: Any]] = page.map {
      ["id": $0.id.uuidString, "time": $0.time.timeIntervalSince1970, "text": String($0.text.prefix(4096))]
    }
    return ["events": rows, "cursor": next ?? "", "more": more, "gap": !cursor.isEmpty && position == nil]
  }
}
