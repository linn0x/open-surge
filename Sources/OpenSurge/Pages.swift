import SwiftUI
import UniformTypeIdentifiers

@MainActor
func setSystemProxy(_ on: Bool, engine: Engine, system: SystemProxy) {
  Task {
    if on {
      if !engine.running { await engine.start() }
      guard engine.running else { return }
      do { try system.set(true, port: engine.port, skipProxy: engine.profile.skipProxy) } catch {
        engine.error = error.localizedDescription
      }
    } else {
      do { try system.set(false, port: engine.port) } catch {
        engine.error = error.localizedDescription
      }
    }
  }
}

struct Overview: View {
  @ObservedObject var engine: Engine
  @ObservedObject var system: SystemProxy
  let manageDevices: () -> Void
  @Environment(\.colorScheme) private var scheme
  @State private var gatewayPanel = false
  private let localColumns = [GridItem(.adaptive(minimum: 280), spacing: 16)]
  private let twoColumns = [
    GridItem(.flexible(), spacing: 16),
    GridItem(.flexible(), spacing: 16),
  ]

  var body: some View {
    let dark = scheme == .dark
    ScrollView {
      VStack(alignment: .leading, spacing: 18) {
        section("Local Proxy & Takeover", GlassPalette.indigo(dark: dark))
        LazyVGrid(columns: localColumns, spacing: 16) {
          card(
            "System Proxy",
            "Route proxy-aware apps through Open Surge using macOS network settings.",
            system.enabled ? "Open Surge manages the system proxy" : "Disabled",
            system.enabled
          ) { on in
            setSystemProxy(on, engine: engine, system: system)
          }
          EnhancedModeCard(engine: engine, controller: engine.enhanced)
          card(
            "HTTP & SOCKS5 Proxy",
            "Use HTTP, HTTPS CONNECT or SOCKS5 on the local loopback interface.",
            engine.running ? "Listening on 127.0.0.1:\(engine.port)" : "Stopped",
            engine.running
          ) { on in
            Task {
              if on {
                await engine.start()
              } else {
                do {
                  try system.set(false, port: engine.port)
                  engine.stop()
                } catch { engine.error = error.localizedDescription }
              }
            }
          }
        }
        section("LAN device takeover", GlassPalette.accent(dark: dark))
        LazyVGrid(columns: twoColumns, spacing: 16) {
          Surface {
            VStack(alignment: .leading, spacing: 8) {
              Text("Gateway Mode").fontWeight(.semibold)
              Text("Manage IPv4 packet forwarding and DHCP leases.").font(.system(size: 12))
                .foregroundStyle(.secondary)
              Spacer()
              Button("Manage Gateway…") { gatewayPanel = true }
                .buttonStyle(GlassButtonStyle(size: .compact))
            }.frame(maxWidth: .infinity, alignment: .leading)
          }.frame(minHeight: 128)
        }
        section("Remote connectivity", GlassPalette.cyan(dark: dark))
        LazyVGrid(columns: twoColumns, spacing: 16) {
          ponteCard
          Surface {
            VStack(alignment: .leading, spacing: 8) {
              Text("Self-managed devices").fontWeight(.semibold)
              Text("\(engine.profile.managedDevices.count) peers configured")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
              Spacer()
              Button("Manage devices…", action: manageDevices)
                .buttonStyle(GlassButtonStyle(size: .compact))
            }.frame(maxWidth: .infinity, alignment: .leading)
          }.frame(minHeight: 128)
        }
      }.frame(maxWidth: 920, alignment: .leading).frame(maxWidth: .infinity, alignment: .leading)
        .padding(.bottom)
    }.sheet(isPresented: $gatewayPanel) { GatewayPanel(engine: engine) }
  }

  private var ponteCard: some View {
    let dark = scheme == .dark
    let statusText = engine.running
      ? (engine.profile.ponteHostnameBridge.map { "Bridge configured · " + $0 } ?? "Local routing active")
      : "Engine stopped"
    return Surface {
      VStack(alignment: .leading, spacing: 8) {
        HStack {
          Text("Surge Ponte").fontWeight(.semibold)
          Spacer()
          HStack(spacing: 5) {
            Circle()
              .fill(engine.running ? GlassPalette.success(dark: dark) : GlassPalette.inactive(dark: dark))
              .frame(width: glassStatusDotSize, height: glassStatusDotSize)
            Text(engine.running ? "Active" : "Stopped")
              .font(.system(size: 11, weight: .medium))
              .foregroundStyle(.secondary)
          }
          .padding(.horizontal, 8)
          .padding(.vertical, 3)
          .glassSurface(cornerRadius: GlassRadius.pill, level: .pill)
        }
        Text("Local device routing and optional access through the original Surge client.")
          .font(.system(size: 12))
          .foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
        Spacer(minLength: 0)
        OverviewStatusRow(
          text: statusText,
          dotColor: engine.running ? GlassPalette.success(dark: dark) : GlassPalette.warning(dark: dark)
        )
      }
    }.frame(minHeight: 128)
  }

  func section(_ text: String, _ color: Color) -> some View {
    Text(text.uppercased()).font(.system(size: 13, weight: .semibold)).foregroundStyle(color)
      .padding(.top, 7)
  }
  func card(
    _ title: String, _ detail: String, _ status: String, _ on: Bool, _ action: @escaping (Bool) -> Void
  ) -> some View {
    let dark = scheme == .dark
    return Surface {
      VStack(alignment: .leading, spacing: 8) {
        HStack {
          Text(title).fontWeight(.semibold)
          Spacer()
          Toggle(title, isOn: Binding(get: { on }, set: { action($0) })).labelsHidden()
            .toggleStyle(.switch).controlSize(.small).disabled(engine.busy)
        }
        Text(detail).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(
          horizontal: false, vertical: true)
        Spacer(minLength: 0)
        OverviewStatusRow(
          text: status,
          dotColor: on ? GlassPalette.success(dark: dark) : GlassPalette.warning(dark: dark)
        )
      }
    }.frame(minHeight: 128)
  }
}

struct RuleDraft: Identifiable {
  let id = UUID()
  var line: Int?, type = "DOMAIN", value = "", policy = "DIRECT", noResolve = false
  var enabled = true
  var requiresResolve = false
  var extraFlags: [String] = []
  var updateInterval = ""
}
struct Rules: View {
  @ObservedObject var engine: Engine
  @State var search = ""
  @State var selected: Int?
  @State var draft: RuleDraft?
  var list: [Route] {
    engine.profile.rules.filter {
      search.isEmpty
        || [$0.value, $0.policy, $0.type].joined(separator: " ").localizedCaseInsensitiveContains(
          search)
    }
  }
  var selectedRule: Route? { engine.profile.rules.first { $0.id == selected } }
  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack {
        Text("Rules are evaluated in priority order, from top to bottom.").foregroundStyle(
          .secondary)
        Spacer()
        GlassSearchField(placeholder: "Search", text: $search, height: 28)
          .frame(width: 170)
      }
      Table(list, selection: $selected) {
        TableColumn("") { item in
          Toggle(
            "Enable rule",
            isOn: Binding(
              get: { item.enabled },
              set: { enabled in
                var lines = engine.source.components(separatedBy: "\n")
                if enabled {
                  lines[item.id] = String(
                    lines[item.id].trimmingCharacters(in: .whitespaces).dropFirst(3))
                } else {
                  lines[item.id] = "#- " + lines[item.id]
                }
                commit(lines)
              })
          ).labelsHidden().disabled(item.type == "FINAL" || engine.busy)
        }.width(26)
        TableColumn("#") { item in
          Text("\(engine.profile.rules.firstIndex(where:{$0.id==item.id}) ?? 0)")
        }.width(30)
        TableColumn("Type", value: \.type).width(min: 90, ideal: 110)
        TableColumn("Value", value: \.value)
        TableColumn("Policy", value: \.policy).width(min: 72, ideal: 100)
        TableColumn("Hits") { item in Text("\(engine.live.hits[item.id] ?? 0)") }.width(45)
      }
      .alternatingRowBackgrounds(.enabled)
      .scrollContentBackground(.hidden)
      .glassSurface(cornerRadius: 12, level: .card)
      .contextMenu(forSelectionType: Int.self) { ids in
        if let id = ids.first, let r = engine.profile.rules.first(where: { $0.id == id }) {
          Button("Edit Rule") { edit(r) }
        }
      } primaryAction: { ids in
        if let id = ids.first, let r = engine.profile.rules.first(where: { $0.id == id }) {
          edit(r)
        }
      }
      HStack {
        GlassActionBar {
          Button {
            draft = RuleDraft()
          } label: {
            Image(systemName: "plus")
          }
          .buttonStyle(GlassButtonStyle(iconOnly: true))
          .accessibilityLabel("Add Rule")

          Button {
            if let s = selectedRule {
              var lines = engine.source.components(separatedBy: "\n")
              lines.remove(at: s.id)
              commit(lines)
            }
          } label: {
            Image(systemName: "minus")
          }
          .buttonStyle(GlassButtonStyle(iconOnly: true))
          .disabled(selectedRule == nil || selectedRule?.type == "FINAL")
          .accessibilityLabel("Remove Rule")

          Button("Edit") { if let s = selectedRule { edit(s) } }
            .buttonStyle(GlassButtonStyle())
            .disabled(selectedRule == nil)

          Button {
            move(-1)
          } label: {
            Image(systemName: "chevron.up")
          }
          .buttonStyle(GlassButtonStyle(iconOnly: true))
          .disabled(!canMove(-1))
          .accessibilityLabel("Move Rule Up")

          Button {
            move(1)
          } label: {
            Image(systemName: "chevron.down")
          }
          .buttonStyle(GlassButtonStyle(iconOnly: true))
          .disabled(!canMove(1))
          .accessibilityLabel("Move Rule Down")
        }
        Spacer()
        Button("Reset Counter") { engine.resetRuleCounters() }
          .buttonStyle(GlassButtonStyle())
      }.disabled(engine.busy)
    }.sheet(item: $draft) { value in RuleEditor(engine: engine, draft: value) }
  }
  func canMove(_ step: Int) -> Bool {
    guard let s = selectedRule, s.type != "FINAL",
      let i = engine.profile.rules.firstIndex(where: { $0.id == s.id })
    else { return false }
    return engine.profile.rules.indices.contains(i + step)
      && engine.profile.rules[i + step].type != "FINAL"
  }
  func move(_ step: Int) {
    guard canMove(step), let s = selectedRule,
      let i = engine.profile.rules.firstIndex(where: { $0.id == s.id })
    else { return }
    let target = engine.profile.rules[i + step].id
    var lines = engine.source.components(separatedBy: "\n")
    lines.swapAt(s.id, target)
    commit(lines)
    selected = target
  }
  func edit(_ r: Route) {
    draft = RuleDraft(
      line: r.id, type: r.type, value: r.value, policy: r.policy,
      noResolve: r.flags.contains("no-resolve"), enabled: r.enabled,
      requiresResolve: r.flags.contains("requires-resolve"),
      extraFlags: r.flags.filter {
        !["requires-resolve", "no-resolve"].contains($0) && !$0.hasPrefix("update-interval=")
      },
      updateInterval: r.flags.first(where: { $0.hasPrefix("update-interval=") }).map {
        String($0.dropFirst("update-interval=".count))
      } ?? "")
  }
  func commit(_ lines: [String]) {
    Task {
      do { try await engine.apply(lines.joined(separator: "\n")) } catch {
        engine.error = error.localizedDescription
      }
    }
  }
}
struct RuleEditor: View {
  @ObservedObject var engine: Engine
  @State var draft: RuleDraft
  @State private var message = ""
  @State private var originalName: String
  @State private var originalLine: String?
  @Environment(\.dismiss) var dismiss
  @Environment(\.colorScheme) private var scheme

  init(engine: Engine, draft: RuleDraft) {
    self.engine = engine
    _draft = State(initialValue: draft)
    _originalName = State(initialValue: engine.profileName)
    let lines = engine.source.components(separatedBy: "\n")
    _originalLine = State(
      initialValue: draft.line.flatMap { lines.indices.contains($0) ? lines[$0] : nil })
  }
  private var valueHint: String {
    switch draft.type {
    case "AND", "OR": return "((DOMAIN,example.org),(DEST-PORT,443))"
    case "NOT": return "((DOMAIN,example.org))"
    case "DOMAIN-WILDCARD": return "*.example.org"
    case "DEST-PORT", "SRC-PORT", "IN-PORT": return "443"
    default: return ""
    }
  }
  private func presets(_ values: [String]) -> some View {
    Picker("Value", selection: $draft.value) {
      if !values.contains(draft.value) {
        Text(draft.value.isEmpty ? "Choose…" : draft.value).tag(draft.value)
      }
      ForEach(values, id: \.self) { Text($0) }
    }
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text(draft.line == nil ? "Add Rule" : "Edit Rule").font(.title2.bold())
      Form {
        Picker("Type", selection: $draft.type) {
          ForEach(
            draft.type == "FINAL"
              ? ["FINAL"]
              : [
                "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "PROCESS-NAME",
                "DEST-PORT", "SRC-IP", "SRC-PORT", "DOMAIN-WILDCARD", "IN-PORT",
                "PROTOCOL", "HOSTNAME-TYPE", "AND", "OR", "NOT", "RULE-SET", "DOMAIN-SET", "SCRIPT",
                "USER-AGENT", "URL-REGEX",
              ], id: \.self
          ) { Text($0) }
        }
        if draft.type == "PROTOCOL" {
          presets(["HTTP", "HTTPS", "TCP", "UDP", "QUIC", "STUN"])
        } else if draft.type == "HOSTNAME-TYPE" {
          presets(["IPv4", "IPv6", "DOMAIN", "SIMPLE"])
        } else if draft.type != "FINAL" {
          TextField("Value", text: $draft.value, prompt: Text(valueHint))
        }
        if draft.type == "SCRIPT" { Toggle("Resolve hostname first", isOn: $draft.requiresResolve) }
        if ["IP-CIDR", "IP-CIDR6", "RULE-SET", "DOMAIN-SET"].contains(draft.type) {
          Toggle("No resolve", isOn: $draft.noResolve)
        }
        if ["RULE-SET", "DOMAIN-SET"].contains(draft.type) {
          TextField(
            "Update interval (seconds)", text: $draft.updateInterval, prompt: Text("Default"))
        }
        Picker("Policy", selection: $draft.policy) {
          ForEach(
            ["DIRECT", "REJECT"]
              + (engine.profile.groups + engine.profile.policies).compactMap {
                $0["name"] as? String
              }, id: \.self
          ) { Text($0) }
        }
      }
      if !message.isEmpty {
        Text(message).foregroundStyle(GlassPalette.danger(dark: scheme == .dark))
      }
      HStack {
        Spacer()
        GlassActionBar {
          Button("Cancel") { dismiss() }
            .buttonStyle(GlassButtonStyle(prominence: .standard))
            .keyboardShortcut(.cancelAction)
          Button("Save") {
            Task {
              guard originalName == engine.profileName else {
                message = "The active profile has changed. Reopen the rule editor."
                return
              }
              guard
                draft.type == "FINAL"
                  || (!draft.value.trimmingCharacters(in: .whitespaces).isEmpty
                    && !draft.value.contains(where: \.isNewline))
              else {
                message = "Enter one rule value."
                return
              }
              var fields =
                draft.type == "FINAL"
                ? ["FINAL", draft.policy] : [draft.type, draft.value, draft.policy]
              if draft.type == "SCRIPT" && draft.requiresResolve { fields.append("requires-resolve") }
              if draft.noResolve
                && ["IP-CIDR", "IP-CIDR6", "RULE-SET", "DOMAIN-SET"].contains(draft.type)
              {
                fields.append("no-resolve")
              }
              if ["RULE-SET", "DOMAIN-SET"].contains(draft.type), !draft.updateInterval.isEmpty {
                guard Int32(draft.updateInterval) != nil else {
                  message = "Enter an integer update interval in seconds."
                  return
                }
                fields.append("update-interval=" + draft.updateInterval)
              }
              fields.append(contentsOf: draft.extraFlags)
              let line = (draft.enabled ? "" : "#- ") + fields.joined(separator: ",")
              var lines = engine.source.components(separatedBy: "\n")
              do {
                let nextSource: String
                if let index = draft.line {
                  guard lines.indices.contains(index), let originalLine, lines[index] == originalLine
                  else {
                    message = "This rule has changed. Reopen it to edit the current value."
                    return
                  }
                  let raw = originalLine.trimmingCharacters(in: .whitespaces)
                  let marker = [" //", " #", " ;"].compactMap { raw.range(of: $0)?.lowerBound }.min()
                  let comment = marker.map { String(raw[$0...]) } ?? ""
                  lines[index] =
                    String(originalLine.prefix(while: { $0 == " " || $0 == "\t" })) + line + comment
                  nextSource = lines.joined(separator: "\n")
                } else if let final = engine.profile.rules.first(where: {
                  $0.type == "FINAL" && $0.enabled
                }) {
                  lines.insert(line, at: final.id)
                  nextSource = lines.joined(separator: "\n")
                } else {
                  nextSource = try ProfileDocument(engine.source).update(
                    section: "Rule", original: nil, value: line)
                }
                try await engine.apply(nextSource)
                dismiss()
              } catch { message = error.localizedDescription }
            }
          }
          .buttonStyle(GlassButtonStyle(prominence: .accent))
          .keyboardShortcut(.defaultAction)
          .disabled(engine.busy)
        }
      }
    }.padding(24).frame(width: 420)
  }
}
struct ProfileEditor: View {
  @ObservedObject var engine: Engine
  @State var text: String
  @State var message = ""
  @State private var snapshotName: String
  @State private var linked: Bool
  @State private var importNote = ""
  @State private var originalName: String
  @State private var originalSource: String
  @Environment(\.dismiss) var dismiss
  @Environment(\.colorScheme) private var scheme
  init(engine: Engine) {
    self.engine = engine
    _snapshotName = State(initialValue: engine.profileName + " Copy")
    _linked = State(initialValue: !engine.profileIncludes.isEmpty)
    _originalName = State(initialValue: engine.profileName)
    _originalSource = State(initialValue: engine.source)
    let document = try? engine.profiles.document(for: engine.profileName)
    if let document, !document.includedFiles.isEmpty {
      _text = State(initialValue: (try? document.importSnapshot()) ?? document.text)
    } else {
      _text = State(initialValue: document?.text ?? engine.source)
    }
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Text(originalName + ".conf").font(.title2.bold())
      if linked {
        Text(
          "Editing a copy of detached sections from "
            + engine.profileIncludes.map(\.lastPathComponent).joined(separator: ", ") + "."
        )
        .foregroundStyle(.secondary)
        TextField("Snapshot name", text: $snapshotName)
      }
      if !importNote.isEmpty { Text(importNote).foregroundStyle(.secondary) }
      TextEditor(text: $text)
        .font(.system(size: 12, design: .monospaced))
        .scrollContentBackground(.hidden)
        .padding(6)
        .glassSurface(cornerRadius: 10, level: .inset)
      if !message.isEmpty {
        Text(message)
          .foregroundStyle(GlassPalette.danger(dark: scheme == .dark))
          .lineLimit(5)
          .textSelection(.enabled)
      }
      HStack {
        GlassActionBar {
          Button("Import…") {
            let panel = NSOpenPanel()
            if panel.runModal() == .OK, let url = panel.url {
              do {
                let document = try ProfileSource(file: url)
                if !document.includedFiles.isEmpty { _ = try document.parsed() }
                text = try document.importSnapshot()
                importNote =
                  document.includedFiles.isEmpty
                  ? "" : "Imported detached sections as an independent snapshot."
              } catch {
                message = error.localizedDescription
              }
            }
          }
          .buttonStyle(GlassButtonStyle(prominence: .standard))

          Button("Export…") {
            let panel = NSSavePanel()
            panel.nameFieldStringValue = originalName + ".conf"
            if panel.runModal() == .OK, let url = panel.url {
              do {
                let file = try engine.profiles.url(for: originalName)
                let lines = Profile.normalize(text).components(separatedBy: "\n").enumerated().map {
                  ProfileSource.Line(file: file, number: $0.offset + 1, text: $0.element)
                }
                let draft = ProfileSource(lines: lines, includedFiles: [])
                try draft.importSnapshot(origin: engine.profileSources[originalName]).write(to: url, atomically: true, encoding: .utf8)
              } catch {
                message = error.localizedDescription
              }
            }
          }
          .buttonStyle(GlassButtonStyle(prominence: .standard))
        }
        Spacer()
        GlassActionBar {
          Button("Cancel") { dismiss() }
            .buttonStyle(GlassButtonStyle(prominence: .standard))
            .keyboardShortcut(.cancelAction)
          Button(linked ? "Save as Snapshot" : "Save & Apply") {
            Task {
              do {
                guard engine.profileName == originalName, engine.source == originalSource else {
                  throw AppError("The active profile has changed. Reopen its editor before saving.")
                }
                if linked {
                  try await engine.createProfile(name: snapshotName, text: text)
                } else {
                  try await engine.applyBaseProfile(text)
                }
                dismiss()
              } catch { message = error.localizedDescription }
            }
          }
          .buttonStyle(GlassButtonStyle(prominence: .accent))
          .keyboardShortcut(.defaultAction)
          .disabled(engine.busy)
        }
      }
    }.padding(18).frame(minWidth: 580, minHeight: 440)
  }
}

struct More: View {
  @ObservedObject var engine: Engine
  let edit: () -> Void
  @State var port = ""
  @Environment(\.openWindow) var openWindow
  @State private var hostEdit: ProfileEditRequest?
  @State private var selection: Int?
  @State private var pane = "Events"
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        smallTitle("Profile")
        Text(engine.profileName + ".conf").lineLimit(1).truncationMode(.middle).help(engine.profileName)
        GlassActionBar {
          Button("Manage Profiles…") { openWindow(id: "profiles") }
            .buttonStyle(GlassButtonStyle())
          Button("Modules…") { openWindow(id: "modules") }
            .buttonStyle(GlassButtonStyle())
          Button("Edit Profile…", action: edit)
            .buttonStyle(GlassButtonStyle())
          Button("Scripts & Panels…") { openWindow(id: "scripts") }
            .buttonStyle(GlassButtonStyle())
        }
        Spacer()
      }
      HStack(spacing: 10) {
        smallTitle("Local proxy port")
        GlassTextField(placeholder: "Port", text: $port, monospaced: true)
          .frame(width: 78)
          .disabled(engine.running || engine.busy)
        Button("Apply") {
          do { try engine.setPort(Int(port) ?? 0) } catch {
            engine.error = error.localizedDescription
          }
        }
        .buttonStyle(GlassButtonStyle())
        .disabled(engine.running || engine.busy)
        Button(engine.updatingGeoIP ? "Updating GeoIP…" : "Update GeoIP") {
          Task {
            do { try await engine.updateGeoIP() } catch { engine.error = error.localizedDescription }
          }
        }
        .buttonStyle(GlassButtonStyle())
        .disabled(engine.updatingGeoIP || engine.busy)
        if engine.running {
          Text("Stop proxy to change port")
            .font(.caption)
            .foregroundStyle(.secondary)
        }
      }
      Divider()
      GlassSegmentedPill(options: ["Events", "Hosts"], selection: $pane, style: .compact) {
        $0 == "Events" ? "Event Log" : "DNS Hosts"
      }
      if pane == "Events" {
        Records(engine: engine, events: true)
      } else {
        let rows = ProfileDocument(engine.source).entries.filter { $0.section == "Host" }
        Table(rows, selection: $selection) {
          TableColumn("Hostname") { Text($0.assignment?.name ?? "") }
          TableColumn("Address") { Text($0.assignment?.value ?? "") }
        }
        .alternatingRowBackgrounds(.enabled)
        .scrollContentBackground(.hidden)
        .overlay {
          if rows.isEmpty {
            GlassEmptyState(
              icon: "network",
              title: "No DNS Host Mappings",
              subtitle: "Add a hostname mapping to override DNS resolution locally."
            )
          }
        }
        .glassSurface(cornerRadius: 12, level: .card)
        let row = rows.first { $0.id == selection }
        GlassActionBar {
          Button {
            hostEdit = ProfileEditRequest("Host")
          } label: {
            Image(systemName: "plus")
          }
          .buttonStyle(GlassButtonStyle(iconOnly: true))
          .accessibilityLabel("Add Host")
          Button("Edit…") { if let row { hostEdit = ProfileEditRequest("Host", entry: row) } }
            .buttonStyle(GlassButtonStyle())
            .disabled(row == nil)
          Button("Remove") {
            if let row {
              Task {
                do {
                  try await engine.apply(
                    ProfileDocument(engine.source).update(
                      section: "Host", original: row, value: nil))
                  selection = nil
                } catch { engine.error = error.localizedDescription }
              }
            }
          }
          .buttonStyle(GlassButtonStyle(prominence: .destructive))
          .disabled(row == nil)
        }.disabled(engine.busy)
      }
    }.onAppear { port = String(engine.port) }
      .sheet(item: $hostEdit) { ProfileEntryEditor(engine: engine, request: $0) }
  }
}
struct Records: View {
  @ObservedObject var engine: Engine
  let events: Bool
  @State var search = ""
  @State var selected: UUID?
  var list: [Entry] {
    (events ? engine.live.entries : engine.live.captures).filter {
      search.isEmpty || $0.text.localizedCaseInsensitiveContains(search)
    }
  }
  var body: some View {
    VStack(spacing: 9) {
      HStack {
        if !events {
          Toggle("Record connections", isOn: $engine.captureEnabled).toggleStyle(.switch)
            .controlSize(.small)
        }
        Spacer()
        GlassActionBar {
          GlassSearchField(placeholder: "Filter", text: $search, height: 28)
            .frame(width: 170)
          Button("Clear") { if events { engine.live.entries = [] } else { engine.live.captures = [] } }
            .buttonStyle(GlassButtonStyle())
        }
      }
      Table(list, selection: $selected) {
        TableColumn("Time") { item in Text(item.time, style: .time).monospacedDigit() }.width(90)
        TableColumn(events ? "Event" : "Connection", value: \.text)
      }
      .alternatingRowBackgrounds(.enabled)
      .scrollContentBackground(.hidden)
      .overlay {
        if list.isEmpty {
          GlassEmptyState(
            icon: events ? "text.alignleft" : "viewfinder",
            title: search.isEmpty
              ? (events ? "No Events Recorded" : "No Captured Connections")
              : "No Matching Entries",
            subtitle: search.isEmpty
              ? (events
                ? "Engine lifecycle and rule notices appear here."
                : "Start the proxy with connection recording enabled to see traffic.")
              : "Try clearing or adjusting your filter."
          )
        }
      }
      .glassSurface(cornerRadius: 12, level: .card)
      if let entry = list.first(where: { $0.id == selected }) {
        Text(entry.text).font(.system(.caption, design: .monospaced)).textSelection(.enabled).frame(
          maxWidth: .infinity, alignment: .leading)
      }
    }
  }
}
struct AIIntegration: View {
  @ObservedObject var engine: Engine
  @Environment(\.colorScheme) private var scheme
  @State private var installed = CLIInstaller.isInstalled()
  @State private var statusMessage: String?
  @State private var copiedTag: String?
  @State private var readOnly = true
  @State private var showConfig = false

  private let quickCommands: [(title: String, command: String)] = [
    ("Live status & traffic (JSON)", "surge-cli status --json"),
    ("Switch outbound mode", "surge-cli mode rule"),
    ("Explain a route", "surge-cli rule explain chatgpt.com --json"),
    ("Follow engine events", "surge-cli logs --follow --json"),
    ("List policy groups & proxies", "surge-cli proxy list"),
    ("Select policy in group", "surge-cli proxy select Proxy HK-01"),
    ("Benchmark policy group", "surge-cli proxy test Proxy --group"),
    ("Inspect active connections", "surge-cli conn list --limit 20 --json"),
    ("Discover agent tools", "surge-cli mcp tools --json"),
    ("Flush DNS cache", "surge-cli dns flush"),
  ]

  var body: some View {
    let dark = scheme == .dark
    ScrollView {
      VStack(alignment: .leading, spacing: 12) {
        mcpCard(dark: dark)
        cliCard(dark: dark)
      }
      .padding(.bottom, 4)
    }
  }

  private func cliCard(dark: Bool) -> some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack(spacing: 12) {
        ZStack {
          RoundedRectangle(cornerRadius: 9, style: .continuous)
            .fill(GlassPalette.auroraGradient(dark: dark))
            .frame(width: 32, height: 32)
          Image(systemName: "terminal.fill")
            .font(.system(size: 14, weight: .semibold))
            .foregroundStyle(.white)
        }
        VStack(alignment: .leading, spacing: 2) {
          Text("Command-Line Interface (surge-cli)")
            .font(.system(size: 14, weight: .semibold))
          Text("Scriptable CLI & --json output for shell workflows and external AI coding agents.")
            .font(.system(size: 11.5))
            .foregroundStyle(.secondary)
        }
        Spacer()
        HStack(spacing: 5) {
          LuminousStatusDot(active: installed, size: 7)
          Text(installed ? "Installed in ~/.local/bin" : "Not linked in ~/.local/bin")
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 3.5)
        .glassSurface(cornerRadius: GlassRadius.pill, level: .pill)
      }

      HStack(spacing: 8) {
        Text(CLIInstaller.bundledCLIURL.path)
          .font(.system(size: 11.5, design: .monospaced))
          .lineLimit(1)
          .truncationMode(.middle)
          .textSelection(.enabled)
        Spacer()
        Button(copiedTag == "path" ? "Copied" : "Copy Path") {
          copy(CLIInstaller.bundledCLIURL.path, tag: "path")
        }
        .buttonStyle(GlassButtonStyle(size: .compact))
      }
      .padding(.horizontal, 10)
      .padding(.vertical, 6)
      .glassSurface(cornerRadius: 9, level: .inset)

      HStack(spacing: 8) {
        Button {
          do {
            _ = try CLIInstaller.installToUserBin()
            installed = CLIInstaller.isInstalled()
            statusMessage = "Linked surge-cli and open-surge in ~/.local/bin."
          } catch {
            statusMessage = error.localizedDescription
          }
        } label: {
          Label(
            installed ? "Relink ~/.local/bin" : "Install CLI to ~/.local/bin",
            systemImage: "square.and.arrow.down"
          )
        }
        .buttonStyle(GlassButtonStyle(prominence: .accent, size: .compact))

        Button(copiedTag == "sudo" ? "Copied" : "Copy /usr/local/bin Command") {
          copy(CLIInstaller.systemInstallCommand, tag: "sudo")
          statusMessage = "Copied system-wide symlink command for /usr/local/bin."
        }
        .buttonStyle(GlassButtonStyle(size: .compact))

      }
      if let statusMessage {
        Text(statusMessage).font(.caption).foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
      }

      Text("COMMAND REFERENCE")
        .font(.system(size: 10.5, weight: .semibold))
        .tracking(0.5)
        .foregroundStyle(.secondary)
        .padding(.top, 2)

      LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 7) {
        ForEach(quickCommands, id: \.command) { item in
          HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 1.5) {
              Text(item.title)
                .font(.system(size: 10.5, weight: .medium))
                .foregroundStyle(.secondary)
              Text(item.command)
                .font(.system(size: 11.5, design: .monospaced))
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
            }
            Spacer(minLength: 4)
            Button {
              copy(item.command, tag: item.command)
            } label: {
              Image(systemName: copiedTag == item.command ? "checkmark" : "doc.on.doc")
                .font(.system(size: 11))
            }
            .buttonStyle(GlassButtonStyle(size: .compact, iconOnly: true))
            .help("Copy command")
          }
          .padding(.horizontal, 10)
          .padding(.vertical, 5.5)
          .glassSurface(cornerRadius: 8, level: .inset)
        }
      }
    }
    .padding(14)
    .glassSurface(cornerRadius: 15, level: .card)
  }

  private func mcpCard(dark: Bool) -> some View {
    let config = LocalControl.clientConfig(readOnly: readOnly)
    let tools = LocalControl.tools(readOnly: readOnly)
    let tag = readOnly ? "mcp-read" : "mcp-all"
    return VStack(alignment: .leading, spacing: 10) {
      HStack(spacing: 10) {
        Image(systemName: "point.3.connected.trianglepath.dotted")
          .font(.system(size: 17, weight: .medium)).foregroundStyle(.white)
          .frame(width: 32, height: 32)
          .background(GlassPalette.auroraGradient(dark: dark), in: RoundedRectangle(cornerRadius: 9))
        VStack(alignment: .leading, spacing: 2) {
          Text("Agent access via MCP").font(.system(size: 14, weight: .semibold))
          Text(engine.running ? "Local proxy is running" : "Start the proxy to use live tools")
            .font(.caption).foregroundStyle(.secondary)
        }
        Spacer()
        Button { copy(config, tag: tag) } label: {
          Label(copiedTag == tag ? "Copied" : "Copy MCP Config",
                systemImage: copiedTag == tag ? "checkmark" : "doc.on.doc")
        }
        .buttonStyle(GlassButtonStyle(prominence: .accent))
      }
      Divider()
      HStack {
        Picker("Access for copied configuration", selection: $readOnly) {
          Text("Read Only").tag(true)
          Text("Full Control").tag(false)
        }
        .labelsHidden().pickerStyle(.segmented).fixedSize()
        Spacer()
        Text("\(tools.count) tools").font(.caption).foregroundStyle(.secondary)
      }
      Label(readOnly ? "Inspect traffic, DNS and routing without changing settings."
                     : "Agents can read logs and secrets, edit or delete profiles, run probes and change routing.",
            systemImage: readOnly ? "lock" : "exclamationmark.triangle.fill")
        .font(.callout).foregroundStyle(readOnly ? Color.secondary : Color.orange)
        .fixedSize(horizontal: false, vertical: true)
      LazyVGrid(columns: [GridItem(.adaptive(minimum: 136), spacing: 6)], alignment: .leading, spacing: 6) {
        ForEach(tools.indices, id: \.self) { index in
          let tool = tools[index]
          let name = tool["name"] as? String ?? ""
          Text(name)
            .lineLimit(1).font(.system(size: 10.5, design: .monospaced))
            .padding(.horizontal, 7).padding(.vertical, 3)
            .glassSurface(cornerRadius: GlassRadius.pill, level: .pill)
            .help(tool["description"] as? String ?? name)
        }
      }
      DisclosureGroup("Preview client configuration", isExpanded: $showConfig) {
        Text(config).font(.system(size: 11.5, design: .monospaced))
          .textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).padding(10)
          .glassSurface(cornerRadius: 10, level: .inset)
      }
      Text("Paste into your MCP client and reconnect. Existing clients keep their current access.")
        .font(.caption).foregroundStyle(.secondary)
    }
    .padding(14)
    .glassSurface(cornerRadius: 15, level: .card)
  }

  private func copy(_ text: String, tag: String) {
    NSPasteboard.general.clearContents()
    if NSPasteboard.general.setString(text, forType: .string) {
      copiedTag = tag
    }
  }
}
