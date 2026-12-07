import SwiftUI
import UniformTypeIdentifiers

struct ScriptLibrary: View {
  @Environment(\.colorScheme) private var scheme
  @ObservedObject var engine: Engine
  @State private var selection: String?
  @State private var output = ""
  @State private var busy = false
  @State private var tab = "Scripts"
  @State private var port = ""
  @State private var writeOrigin = ""
  @State private var editor = "$done({title: \"Hello\"})"
  @State private var scriptEngine = "auto"
  @State private var mock = "generic"
  @State private var sourceFile: URL?
  @State private var panels: [String: [String: String]] = [:]
  @State private var updated: [String: Date] = [:]
  @State private var error = ""

  private var cacheFile: URL {
    ScriptPanelCache.file(
      directory: engine.folder, profile: engine.profileName, definitions: engine.profile.panels)
  }

  private func symbolColor(_ hex: String?, dark: Bool) -> Color {
    guard var text = hex else { return GlassPalette.accent(dark: dark) }
    if text.hasPrefix("#") { text.removeFirst() }
    guard text.count == 6, let value = UInt32(text, radix: 16) else {
      return GlassPalette.accent(dark: dark)
    }
    return Color(
      red: Double((value >> 16) & 255) / 255, green: Double((value >> 8) & 255) / 255,
      blue: Double(value & 255) / 255)
  }

  private func loadCache() {
    let cache = ScriptPanelCache.load(cacheFile)
    panels = cache.content
    updated = cache.updated
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      GlassSegmentedPill(options: ["Scripts", "Panels", "Editor"], selection: $tab) { $0 }
      if tab == "Scripts" {
        List(engine.profile.ruleScripts.keys.sorted(), id: \.self, selection: $selection) { name in
          let dark = scheme == .dark
          let scriptType = (engine.profile.ruleScripts[name]?["type"] as? String ?? "generic")
          let badgeColor = scriptTypeColor(for: scriptType, dark: dark)
          HStack(spacing: 8) {
            Image(systemName: scriptIcon(for: scriptType))
              .font(.system(size: 12, weight: .medium))
              .foregroundStyle(badgeColor)
              .frame(width: 16)
            Text(name)
              .lineLimit(1)
            Spacer()
            if !scriptType.isEmpty {
              Text(scriptType.uppercased())
                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                .foregroundStyle(badgeColor)
                .padding(.horizontal, 7)
                .padding(.vertical, 2)
                .background(
                  Capsule(style: .continuous)
                    .fill(badgeColor.opacity(dark ? 0.16 : 0.11))
                )
                .overlay(
                  Capsule(style: .continuous)
                    .strokeBorder(badgeColor.opacity(dark ? 0.32 : 0.24), lineWidth: 0.5)
                )
            }
          }
          .padding(.vertical, 2)
        }
        .scrollContentBackground(.hidden)
        .overlay {
          if engine.profile.ruleScripts.isEmpty {
            GlassEmptyState(icon: "chevron.left.forwardslash.chevron.right", title: "No scripts in this profile")
          }
        }
        .glassSurface(cornerRadius: 12, level: .card)
        GlassActionBar {
          Button("Run Script") { if let selection { Task { await run(selection) } } }
            .buttonStyle(GlassButtonStyle(prominence: .accent))
            .disabled(
              !engine.running || busy
                || !["cron", "generic", "event"].contains(
                  engine.profile.ruleScripts[selection ?? ""]?["type"] as? String ?? "")
            )
          Button("Edit Source…") {
            guard let name = selection, let config = engine.profile.ruleScripts[name],
              let path = config["path"] as? String
            else { return }
            let file = URL(fileURLWithPath: path, relativeTo: engine.folder).standardizedFileURL
            scriptEngine = config["engine"] as? String ?? "auto"
            loadSource(file, type: config["type"] as? String ?? "generic")
          }
          .buttonStyle(GlassButtonStyle())
          .disabled(
            selection == nil
              || (engine.profile.ruleScripts[selection ?? ""]?["path"] as? String)?.contains("://")
                == true
          )
          if let selection, let row = engine.profile.ruleScripts[selection], let order = row["order"] as? Int {
            Picker("Engine", selection: Binding(
              get: { row["engine"] as? String ?? "auto" },
              set: { newValue in
                Task {
                  do {
                    let updated = try ScriptSyntax.settingEngine(newValue, for: selection, at: order, in: engine.source)
                    try await engine.apply(updated)
                    error = ""
                  } catch { self.error = error.localizedDescription }
                }
              })) {
              Text("Auto").tag("auto")
              Text("JavaScriptCore").tag("jsc")
              Text("WebView").tag("webview")
            }.fixedSize().disabled(engine.busy || !engine.profileIncludes.isEmpty)
          }
          if busy { ProgressView().controlSize(.small) }
        }
        if engine.profile.ruleScripts.values.contains(where: {
          ($0["type"] as? String)?.hasPrefix("http-") == true
        }) {
          GlassActionBar {
            Text("HTTP scripts · local development server")
            GlassTextField(placeholder: "Port", text: $port, monospaced: true)
              .frame(width: 72)
            Button("Apply") { Task { await applyPort() } }
              .buttonStyle(GlassButtonStyle())
              .disabled(!engine.running)
          }
          Text(
            "Use the proxy with an HTTP origin on a loopback IP. Clear the port to stop processing."
          ).font(.caption).foregroundStyle(.secondary)
        }
        if !engine.profile.ruleScripts.isEmpty {
          GlassActionBar {
            Text("Script HTTP writes")
            GlassTextField(placeholder: "https://api.example.com", text: $writeOrigin, monospaced: true)
            Button("Apply Origin") {
              Task {
                do {
                  let response = try await engine.api("/scripts/write-origin", method: "PUT", body: ["origin": writeOrigin])
                  writeOrigin = response["origin"] as? String ?? ""
                  error = ""
                } catch { self.error = error.localizedDescription }
              }
            }
            .buttonStyle(GlassButtonStyle())
            .disabled(!engine.running)
          }
        }
        if !output.isEmpty {
          ScrollView {
            Text(output)
              .font(.body.monospaced())
              .textSelection(.enabled)
              .frame(maxWidth: .infinity, alignment: .leading)
              .padding(10)
          }
          .frame(maxHeight: 120)
          .glassSurface(cornerRadius: 10, level: .inset)
        }
      } else if tab == "Editor" {
        GlassSegmentedPill(options: ["auto", "jsc", "webview"], selection: $scriptEngine) {
          switch $0 {
          case "auto": return "Auto"
          case "jsc": return "JavaScriptCore"
          default: return "WebView"
          }
        }
        Picker("Mock input", selection: $mock) {
          ForEach(
            ["generic", "cron", "event", "dns", "rule", "http-request", "http-response"], id: \.self
          ) { Text($0) }
        }
        TextEditor(text: $editor)
          .font(.body.monospaced())
          .scrollContentBackground(.hidden)
          .padding(6)
          .glassSurface(cornerRadius: 12, level: .inset)
        GlassActionBar {
          Button("Open…") {
            let panel = NSOpenPanel()
            panel.allowedContentTypes = [.javaScript]
            if panel.runModal() == .OK, let file = panel.url { loadSource(file, type: mock) }
          }
          .buttonStyle(GlassButtonStyle())
          Button("Save As…") { saveSource() }
            .buttonStyle(GlassButtonStyle())
          Button("Evaluate Sample") { Task { await evaluate() } }
            .buttonStyle(GlassButtonStyle(prominence: .accent))
            .disabled(busy || !engine.running)
          Button("Reload Profile") {
            Task {
              do {
                try await engine.switchProfile(to: engine.profileName)
                error = ""
              } catch { self.error = error.localizedDescription }
            }
          }
          .buttonStyle(GlassButtonStyle())
          .disabled(!engine.running || engine.busy)
        }
        ScrollView {
          Text(output)
            .textSelection(.enabled)
            .font(.body.monospaced())
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(10)
        }
        .frame(maxHeight: 110)
        .glassSurface(cornerRadius: 10, level: .inset)
      } else {
        ScrollView {
          VStack(alignment: .leading, spacing: 10) {
            ForEach(engine.profile.panels.keys.sorted(), id: \.self) { key in
              let base = engine.profile.panels[key] ?? [:]
              let display = base.merging(panels[key] ?? [:]) { _, new in new }
              VStack(alignment: .leading, spacing: 8) {
                HStack {
                  let dark = scheme == .dark
                  if let style = display["style"],
                    let icon = [
                      "info": "info.circle", "good": "checkmark.circle",
                      "alert": "exclamationmark.triangle", "error": "xmark.circle",
                    ][style]
                  {
                    Image(systemName: icon)
                      .foregroundStyle(panelStyleColor(style, dark: dark))
                  } else if let icon = display["icon"] {
                    Image(systemName: icon)
                      .foregroundStyle(symbolColor(display["icon-color"], dark: dark))
                  }
                  Text(display["title"] ?? key).font(.headline)
                  Spacer()
                  if let script = base["script-name"] {
                    Button("Refresh") { Task { await run(script, panel: key) } }
                      .buttonStyle(GlassButtonStyle(size: .compact))
                      .disabled(busy || !engine.running)
                  }
                }
                Text((display["content"] ?? "").replacingOccurrences(of: "\\n", with: "\n"))
                  .textSelection(.enabled)
              }
              .frame(maxWidth: .infinity, alignment: .leading)
              .padding(12)
              .glassSurface(cornerRadius: 12, level: .card)
            }
            if engine.profile.panels.isEmpty {
              GlassEmptyState(icon: "rectangle.grid.2x2", title: "No panels in this profile")
                .frame(maxWidth: .infinity)
            }
          }
        }.task(id: cacheFile.path + String(engine.running)) {
          loadCache()
          guard engine.running else { return }
          for (key, panel) in engine.profile.panels.sorted(by: { $0.key < $1.key }) {
            guard let name = panel["script-name"],
              let seconds = Double(panel["update-interval"] ?? ""), seconds > 0,
              Date().timeIntervalSince(updated[key] ?? .distantPast) >= seconds, !Task.isCancelled
            else { continue }
            await run(name, panel: key, trigger: "auto-interval")
          }
        }
      }
      if !error.isEmpty {
        Text(error)
          .foregroundStyle(GlassPalette.danger(dark: scheme == .dark))
          .textSelection(.enabled)
      }
    }
    .onChange(of: engine.profileName) { _, _ in
      selection = nil
      output = ""
      error = ""
      sourceFile = nil
      loadCache()
    }
    .task(id: engine.profileName + engine.source + String(engine.running)) {
      guard engine.running, let current = try? await engine.api("/scripts/local-port"),
        let value = current["port"] as? Int
      else {
        port = ""
        writeOrigin = ""
        return
      }
      writeOrigin = current["origin"] as? String ?? ""
      port = value == 0 ? "" : String(value)
    }
    .padding()
    .frame(minWidth: 440, minHeight: 300)
    .background {
      ZStack {
        GlassWindowBackdrop(style: .main)
        WindowGlassConfigurator()
      }
      .ignoresSafeArea()
    }
  }

  private func scriptTypeColor(for type: String, dark: Bool) -> Color {
    switch type.lowercased() {
    case "dns": return GlassPalette.cyan(dark: dark)
    case "cron": return GlassPalette.warning(dark: dark)
    case "rule": return GlassPalette.indigo(dark: dark)
    case "event": return GlassPalette.success(dark: dark)
    case let t where t.hasPrefix("http-"): return GlassPalette.accent(dark: dark)
    default: return GlassPalette.accent(dark: dark)
    }
  }

  private func panelStyleColor(_ style: String, dark: Bool) -> Color {
    switch style {
    case "good": return GlassPalette.success(dark: dark)
    case "error": return GlassPalette.danger(dark: dark)
    case "alert": return GlassPalette.warning(dark: dark)
    default: return GlassPalette.accent(dark: dark)
    }
  }

  private func scriptIcon(for type: String) -> String {
    switch type.lowercased() {
    case "cron": return "clock"
    case "dns": return "network"
    case "rule": return "checklist"
    case "http-request", "http-response": return "arrow.left.arrow.right"
    case "event": return "bolt"
    default: return "chevron.left.forwardslash.chevron.right"
    }
  }

  private func loadSource(_ file: URL, type: String) {
    do {
      let info = try file.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
      guard info.isRegularFile == true, (info.fileSize ?? Int.max) <= 2 << 20 else {
        throw AppError("Choose a JavaScript file up to 2 MiB.")
      }
      editor = try String(contentsOf: file, encoding: .utf8)
      sourceFile = file
      mock = type
      tab = "Editor"
      error = ""
    } catch { self.error = error.localizedDescription }
  }

  private func saveSource() {
    let panel = NSSavePanel()
    panel.allowedContentTypes = [.javaScript]
    panel.directoryURL = sourceFile?.deletingLastPathComponent() ?? engine.folder
    panel.nameFieldStringValue = sourceFile?.lastPathComponent ?? "script.js"
    guard panel.runModal() == .OK, let file = panel.url else { return }
    do {
      try editor.write(to: file, atomically: true, encoding: .utf8)
      sourceFile = file
      error = ""
    } catch { self.error = error.localizedDescription }
  }

  private func applyPort() async {
    guard let value = Int(port.isEmpty ? "0" : port), (0...65535).contains(value) else {
      error = "Enter a valid TCP port."
      return
    }
    do {
      _ = try await engine.api("/scripts/local-port", method: "PUT", body: ["port": value])
      error = ""
    } catch { self.error = error.localizedDescription }
  }

  private func evaluate() async {
    busy = true
    defer { busy = false }
    do {
      let response = try await engine.api(
        "/v1/scripting/evaluate", method: "POST", body: ["script_text": editor, "mock_type": mock, "engine": scriptEngine, "trigger": "editor"])
      let data = try JSONSerialization.data(
        withJSONObject: response["result"] ?? [:], options: [.prettyPrinted, .sortedKeys])
      output = String(decoding: data, as: UTF8.self)
      error = ""
    } catch { self.error = error.localizedDescription }
  }

  private func run(_ name: String, panel: String? = nil, trigger: String = "button") async {
    guard !busy else { return }
    busy = true
    error = ""
    defer { busy = false }
    do {
      let currentFile = cacheFile
      var body = ["script_name": name, "trigger": panel == nil ? "editor" : trigger]
      if let panel { body["panel"] = panel }
      let response = try await engine.api("/scripts/run", method: "POST", body: body)
      let result = response["result"] as? [String: Any] ?? [:]
      if let panel {
        guard currentFile == cacheFile else { return }
        guard result["title"] is String else {
          throw AppError("The panel script must return a title.")
        }
        panels[panel] = result.compactMapValues { $0 as? String }
        updated[panel] = Date()
        try ScriptPanelCache(content: panels, updated: updated).write(currentFile)
      } else {
        let data = try JSONSerialization.data(
          withJSONObject: result, options: [.prettyPrinted, .sortedKeys])
        output = name + "\n" + String(decoding: data, as: UTF8.self)
      }
    } catch { self.error = error.localizedDescription }
  }
}
