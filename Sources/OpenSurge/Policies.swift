import SwiftUI

struct PolicyHeaderActions: View {
  @ObservedObject var engine: Engine
  let edit: () -> Void
  @State private var changingMode = false

  var body: some View {
    GlassActionBar {
      Picker("Outbound mode", selection: Binding(
        get: { engine.mode },
        set: { mode in
          guard mode != engine.mode, !changingMode else { return }
          changingMode = true
          Task {
            defer { changingMode = false }
            do { try await engine.setMode(mode) } catch { engine.error = error.localizedDescription }
          }
        }
      )) {
        ForEach(["direct", "global", "rule"], id: \.self) { mode in
          Text(modeLabel(mode)).tag(mode)
        }
      }
      .pickerStyle(.menu)
      .labelsHidden()
      .fixedSize()
      .help("Change outbound mode")
      .disabled(changingMode)
      Button("Edit Profile…", action: edit)
        .buttonStyle(GlassButtonStyle())
    }
    .disabled(engine.busy)
  }
}

private enum PolicyTab: String, CaseIterable {
  case groups = "Policy Groups"
  case policies = "Proxy Policies"
}

// Rebuild source line references only when the active profile changes.
private final class PolicyIndex {
  private var source: String?
  private(set) var proxies: [String: ProfileEntry] = [:]
  private(set) var groups: [String: ProfileEntry] = [:]

  func refresh(_ text: String) {
    guard source != text else { return }
    source = text
    proxies.removeAll(keepingCapacity: true)
    groups.removeAll(keepingCapacity: true)
    for entry in ProfileDocument(text).entries {
      guard entry.section == "Proxy" || entry.section == "Proxy Group",
        let name = entry.assignment?.name else { continue }
      if entry.section == "Proxy" {
        if proxies[name] == nil { proxies[name] = entry }
      } else if groups[name] == nil { groups[name] = entry }
    }
  }
}

struct Policies: View {
  @Environment(\.colorScheme) private var scheme
  @ObservedObject var engine: Engine
  @State private var tab = PolicyTab.groups
  @FocusState private var focusedTab: PolicyTab?
  @State private var search = ""
  @State private var editing: ProfileEditRequest?
  @State private var testing: Set<String> = []
  @State private var selectedPolicy: String?
  @State private var selectedGroup: String?
  @State private var memberSearch = ""
  @State private var index = PolicyIndex()
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack(spacing: 16) {
        HStack(spacing: 20) {
          ForEach(PolicyTab.allCases, id: \.self) { item in
            Button { tab = item } label: {
              Text(item.rawValue)
                .font(.system(size: 13, weight: tab == item ? .semibold : .medium))
                .foregroundStyle(tab == item ? Color.primary : .secondary)
                .fixedSize()
                .padding(.horizontal, 2)
                .frame(height: 38)
                .contentShape(Rectangle())
                .overlay(alignment: .bottom) {
                  if tab == item {
                    Capsule().fill(Color.accentColor).frame(height: 2)
                      .accessibilityHidden(true)
                  }
                }
            }
            .buttonStyle(.plain)
            .focused($focusedTab, equals: item)
            .accessibilityAddTraits(tab == item ? .isSelected : [])
            .onKeyPress(keys: [.leftArrow, .rightArrow]) { press in
              let next: PolicyTab = press.key == .leftArrow ? .groups : .policies
              tab = next
              focusedTab = next
              return .handled
            }
          }
        }
        Spacer(minLength: 0)
        GlassActionBar {
          GlassSearchField(placeholder: tab == .groups ? "Filter groups" : "Filter policies", text: $search, height: 28)
            .frame(minWidth: 100, maxWidth: 200)
          RouteCheckButton(engine: engine)
          let addTitle = tab == .groups ? "Add Policy Group" : "Add Proxy Policy"
          Button {
            editing = ProfileEditRequest(tab == .groups ? "Proxy Group" : "Proxy")
          } label: {
            Image(systemName: "plus")
          }
          .buttonStyle(GlassButtonStyle(iconOnly: true))
          .accessibilityLabel(addTitle)
          .help(addTitle)
        }
      }
      .background(alignment: .bottom) { Divider() }
      if tab == .groups {
        let filteredGroups = groups.filter(matches)
        let current = selectedGroup.flatMap { filteredGroups.contains($0) ? $0 : nil } ?? filteredGroups.first
        HStack(spacing: 0) {
          List(selection: Binding(get: { current }, set: { selectedGroup = $0 })) {
            ForEach(filteredGroups, id: \.self) { name in
              VStack(alignment: .leading, spacing: 4) {
                Text(name).fontWeight(.medium).foregroundStyle(.primary)
                if let choice = engine.groupSelections[name], !choice.isEmpty {
                  Text(choice).font(.caption).foregroundStyle(.secondary)
                }
              }
              .lineLimit(1)
              .padding(.vertical, 5)
              .help(name)
              .tag(name)
            }
          }
          .listStyle(.inset)
          .scrollContentBackground(.hidden)
          .frame(minWidth: 180, idealWidth: 230, maxWidth: 260)
          .accessibilityLabel("Policy groups")
          Divider()
          if let current {
            groupCard(current)
          } else {
            GlassEmptyState(
              icon: "arrow.triangle.branch",
              title: groups.isEmpty ? "No policy groups" : "No matching policy groups"
            ).frame(maxWidth: .infinity, maxHeight: .infinity)
          }
        }
        .glassSurface(cornerRadius: 12, level: .card)
        .onChange(of: current) { _, _ in memberSearch = "" }
      } else {
        let rows = policyRows.filter { matches($0.name) || matches($0.type) || matches($0.server) }
        Table(rows, selection: $selectedPolicy) {
          TableColumn("Policy", value: \.name)
          TableColumn("Type", value: \.type).width(min: 65, ideal: 90)
          TableColumn("Server", value: \.server)
          TableColumn("Delay") { row in
            Text(engine.policyLatencies[row.name] ?? "—").monospacedDigit()
          }.width(88)
        }
        .scrollContentBackground(.hidden)
        .alternatingRowBackgrounds(.enabled)
        .overlay {
          if rows.isEmpty {
            GlassEmptyState(
              icon: "arrow.triangle.branch",
              title: policyRows.isEmpty ? "No proxy policies" : "No matching proxy policies"
            )
          }
        }
        .contextMenu(forSelectionType: String.self) { ids in
          if let row = rows.first(where: { ids.contains($0.id) }) {
            Button("Test Policy") { test(row.name) }.disabled(!mayTest(row.name))
            Button("Copy Policy Name") { copyText(row.name) }
            if let entry = row.entry {
              Divider()
              Button("Edit…") { editing = ProfileEditRequest("Proxy", entry: entry) }
              Button("Remove Policy") { remove(entry) }
            }
          }
        } primaryAction: { ids in
          if let row = rows.first(where: { ids.contains($0.id) }), let entry = row.entry {
            editing = ProfileEditRequest("Proxy", entry: entry)
          }
        }
        .glassSurface(cornerRadius: 12, level: .card)
        let target = rows.first { $0.id == selectedPolicy }
        let canTestTarget = target.map { mayTest($0.name) } ?? false
        let testableNames = rows.map(\.name).filter(mayTest)
        GlassActionBar {
          Button("Edit…") {
            if let entry = target?.entry { editing = ProfileEditRequest("Proxy", entry: entry) }
          }
          .buttonStyle(GlassButtonStyle())
          .disabled(target?.entry == nil)
          Button("Remove") { if let entry = target?.entry { remove(entry) } }
            .buttonStyle(GlassButtonStyle(prominence: .destructive))
            .disabled(target?.entry == nil)
          Spacer()
          Button("Test All") { testAll(testableNames) }
            .buttonStyle(GlassButtonStyle())
            .disabled(testableNames.isEmpty)
          Button("Test Policy") { if let target { test(target.name) } }
            .buttonStyle(GlassButtonStyle(prominence: canTestTarget ? .accent : .standard))
            .disabled(!canTestTarget)
        }.disabled(engine.busy)
      }
    }
    .onChange(of: tab) { _, _ in search = ""; memberSearch = "" }
    .sheet(item: $editing) { item in PolicyEditor(engine: engine, request: item) }
  }

  private struct Row: Identifiable {
    let name, type, server: String
    let entry: ProfileEntry?
    var id: String { name }
  }
  private var policyRows: [Row] {
    var rows = [
      Row(name: "DIRECT", type: "Direct", server: "—", entry: nil),
      Row(name: "REJECT", type: "Reject", server: "—", entry: nil),
    ]
    index.refresh(engine.source)
    let entries = index.proxies
    rows += engine.profile.policies.compactMap { policy in
      guard let name = policy["name"] as? String, let host = policy["server"] as? String else {
        return nil
      }
      let entry = entries[name]
      let type =
        entry?.assignment?.value.components(separatedBy: ",").first ?? policy["type"] as? String
        ?? ""
      return Row(
        name: name, type: type.uppercased(),
        server: host + ":" + String(policy["port"] as? Int ?? 0), entry: entry)
    }
    return rows
  }
  private var groups: [String] {
    (engine.mode == "global" ? ["GLOBAL"] : [])
      + engine.profile.groups.compactMap { $0["name"] as? String }
  }
  private func matches(_ s: String) -> Bool {
    search.isEmpty || s.localizedCaseInsensitiveContains(search)
  }
  private func members(_ name: String) -> [String] {
    if name == "GLOBAL" {
      return ["DIRECT", "REJECT"] + engine.profile.policies.compactMap { $0["name"] as? String }
        + engine.profile.groups.compactMap { $0["name"] as? String }
    }
    return engine.profile.groups.first { $0["name"] as? String == name }?["proxies"] as? [String]
      ?? []
  }
  private func groupCard(_ name: String) -> some View {
    let group = engine.profile.groups.first { $0["name"] as? String == name }
    let kind = group?["type"] as? String ?? "select"
    index.refresh(engine.source)
    let entry = index.groups[name]
    let all = members(name)
    let current = engine.groupSelections[name]
    let visible =
      memberSearch.isEmpty ? all : all.filter { $0.localizedCaseInsensitiveContains(memberSearch) }
    return VStack(alignment: .leading, spacing: 10) {
      HStack {
        Image(systemName: "arrow.triangle.branch")
          .foregroundStyle(GlassPalette.indigo(dark: scheme == .dark))
        Text(name).font(.headline).lineLimit(1).help(name)
        Spacer()
        Button(testing.contains(name) ? "Testing…" : "Test Group") { testGroup(name) }
          .buttonStyle(GlassButtonStyle(size: .compact))
          .disabled(!mayTest(name))
        if entry != nil || engine.automaticOverrides[name] != nil {
          GlassIconMenu(systemImage: "ellipsis.circle", size: .compact) {
            if kind != "select", engine.running, engine.automaticOverrides[name] != nil {
              Button("Resume Automatic Selection") { select(name, "") }
            }
            if let entry {
              Button("Edit Group…") { editing = ProfileEditRequest("Proxy Group", entry: entry) }
              Button("Remove Group") { remove(entry) }
            }
          }
        }
      }
      ScrollViewReader { reader in
        HStack(spacing: 6) {
          smallTitle(kind)
          Text(memberSearch.isEmpty ? "\(all.count) members" : "\(visible.count) of \(all.count)")
            .font(.caption).foregroundStyle(.secondary).monospacedDigit().lineLimit(1)
          Spacer(minLength: 0)
          GlassSearchField(placeholder: "Find a node", text: $memberSearch, height: 26)
            .frame(minWidth: 86, maxWidth: 200)
          if let current, all.contains(current) {
            Button {
              memberSearch = ""
              Task { @MainActor in
                await Task.yield()
                reader.scrollTo(current, anchor: .center)
              }
            } label: {
              Image(systemName: "scope")
            }
            .buttonStyle(GlassButtonStyle(size: .compact, iconOnly: true))
            .help("Show selected node: \(current)")
            .accessibilityLabel("Show selected node: \(current)")
          }
        }
        Divider()
        ScrollView {
          LazyVStack(spacing: 2) {
            ForEach(visible, id: \.self) { member in
              Button {
                select(name, member)
              } label: {
                HStack {
                  Image(
                    systemName: current == member
                      ? "checkmark.circle.fill" : "circle"
                  )
                  .foregroundStyle(
                    current == member
                      ? AnyShapeStyle(GlassPalette.accent(dark: scheme == .dark))
                      : AnyShapeStyle(.secondary)
                  )
                  Text(member).lineLimit(1)
                  Spacer()
                  if engine.automaticOverrides[name] == member {
                    Image(systemName: "pin.fill").help("Temporarily pinned to this group")
                  }
                  if kind != "select", engine.avoidedPolicies.contains(member) {
                    Text("Avoided").font(.caption).foregroundStyle(.secondary)
                  }
                  if let delay = engine.policyLatencies[member] {
                    Text(delay).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                  }
                }
                .padding(.horizontal, 10)
                .frame(height: 34)
                .background(
                  current == member ? Color.accentColor.opacity(0.11) : .clear,
                  in: RoundedRectangle(cornerRadius: 7)
                )
                .contentShape(Rectangle())
              }
              .buttonStyle(.plain)
              .help(kind == "select" ? "Select \(member)" : "Temporarily pin \(member)")
              .contextMenu {
                Button("Test Policy") { test(member) }.disabled(!mayTest(member))
                if kind != "select" {
                  Divider()
                  Button("Pin Temporarily") { select(name, member) }
                  if engine.automaticOverrides[name] != nil {
                    Button("Resume Automatic Selection") { select(name, "") }
                  }
                  let avoided = engine.avoidedPolicies.contains(member)
                  Button(
                    avoided ? "Stop Avoiding in Automatic Groups" : "Avoid in Automatic Groups"
                  ) {
                    Task {
                      do { try await engine.setAvoidance(member, avoided: !avoided) } catch {
                        engine.error = error.localizedDescription
                      }
                    }
                  }
                }
              }
              .disabled(!engine.running || engine.busy)
            }
          }
        }
        .overlay {
          if visible.isEmpty {
            GlassEmptyState(
              icon: "magnifyingglass", title: all.isEmpty ? "No members" : "No matching nodes")
          }
        }
      }
      .id(name)
    }
    .padding(16)
    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
  }
  private func testGroup(_ name: String) {
    guard mayTest(name) else { return }
    let groupMembers = members(name)
    testing.insert(name)
    for member in groupMembers where member != "REJECT" {
      engine.policyLatencies[member] = "Testing…"
    }
    Task {
      defer { testing.remove(name) }
      await engine.testGroupLatencies(name, members: groupMembers)
    }
  }
  private func select(_ group: String, _ member: String) {
    Task {
      do { try await engine.select(group: group, policy: member) }
      catch { engine.error = error.localizedDescription }
    }
  }
  private func mayTest(_ name: String) -> Bool {
    engine.running && !engine.busy && !testing.contains(name) && name != "REJECT"
  }
  private func test(_ name: String) {
    guard mayTest(name) else { return }
    Task {
      do {
        try await probeLatency(name)
      } catch {
        engine.error = error.localizedDescription
      }
    }
  }
  private func testAll(_ names: [String]) {
    let targets = names.filter(mayTest)
    guard !targets.isEmpty else { return }
    Task {
      await withTaskGroup(of: Void.self) { group in
        for name in targets {
          group.addTask { @MainActor in
            try? await probeLatency(name)
          }
        }
      }
    }
  }
  private func probeLatency(_ name: String) async throws {
    guard mayTest(name) else { return }
    testing.insert(name)
    engine.policyLatencies[name] = "Testing…"
    defer { testing.remove(name) }
    do {
      let delay = try await engine.measurePolicyLatency(name)
      engine.policyLatencies[name] = "\(delay) ms"
    } catch {
      engine.policyLatencies[name] = "Failed"
      throw error
    }
  }
  private func remove(_ row: ProfileEntry) {
    Task {
      do {
        try await engine.apply(ProfileDocument(engine.source).update(section: row.section, original: row, value: nil))
      } catch { engine.error = error.localizedDescription }
    }
  }
}

/// Structured editors keep names stable when editing so rules and nested groups
/// continue to reference the same policy.
struct PolicyEditor: View {
  @Environment(\.colorScheme) private var scheme
  @ObservedObject var engine: Engine
  let request: ProfileEditRequest
  @Environment(\.dismiss) private var dismiss
  @State private var originalName: String
  @State private var name: String
  @State private var type: String
  @State private var host: String
  @State private var port: String
  @State private var options: String
  @State private var members: [String]
  @State private var selectedMember: String?
  @State private var message = ""
  private var group: Bool { request.section == "Proxy Group" }
  init(engine: Engine, request: ProfileEditRequest) {
    self.engine = engine
    self.request = request
    _originalName = State(initialValue: engine.profileName)
    let group = request.section == "Proxy Group"
    let assignment = request.entry?.assignment
    let fields =
      assignment?.value.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
      ?? []
    _name = State(initialValue: assignment?.name ?? "")
    _type = State(initialValue: fields.first ?? (group ? "select" : "http"))
    _host = State(initialValue: !group && fields.count > 1 ? fields[1] : "")
    _port = State(initialValue: !group && fields.count > 2 ? fields[2] : "")
    let parameters =
      group ? fields.dropFirst().filter { $0.contains("=") } : Array(fields.dropFirst(3))
    _options = State(initialValue: parameters.joined(separator: ", "))
    _members = State(initialValue: group ? fields.dropFirst().filter { !$0.contains("=") } : [])
  }
  private var choices: [String] {
    ((type == "smart" ? [] : ["DIRECT", "REJECT"])
      + (engine.profile.policies + (type == "smart" ? [] : engine.profile.groups)).compactMap { $0["name"] as? String })
      .filter { $0 != name && !members.contains($0) }
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Text((request.entry == nil ? "Add " : "Edit ") + (group ? "Policy Group" : "Proxy Policy"))
        .font(.title2.bold())
      Form {
        TextField("Name", text: $name).disabled(request.entry != nil)
        Picker("Type", selection: $type) {
          ForEach(
            group
              ? ["select", "url-test", "fallback", "load-balance", "smart"]
              : [
                "http", "https", "socks5", "socks5-tls", "ss", "trojan", "hysteria2", "anytls",
                "vmess", "vless", "tuic", "tuic-v5", "snell", "ssh", "h2-connect",
              ], id: \.self
          ) { Text($0) }
        }
        if !group {
          TextField("Server", text: $host, prompt: Text("proxy.example.test"))
          TextField("Port", text: $port, prompt: Text("8080"))
        }
        if !group || type != "select" {
          TextField(
            "Parameters", text: $options,
            prompt: Text(
              group
                ? "url=…, interval=600"
                : type == "ssh" ? "username=…, private-key=…, server-fingerprint=…" : "key=value, …"
            ), axis: .vertical
          )
          .font(.system(.body, design: .monospaced)).lineLimit(1...4)
        }
      }
      if group {
        HStack {
          Text("Members").font(.headline)
          Spacer()
          GlassTextMenu(title: "Add Member", systemImage: "plus") {
            ForEach(choices, id: \.self) { member in
              Button(member) {
                members.append(member)
                selectedMember = member
              }
            }
          }
          .disabled(choices.isEmpty)
        }
        List(members, id: \.self, selection: $selectedMember) { Text($0) }
          .scrollContentBackground(.hidden)
          .frame(height: 145)
          .glassSurface(cornerRadius: 10, level: .inset)
        GlassActionBar {
          Button {
            if let selectedMember {
              members.removeAll { $0 == selectedMember }
              self.selectedMember = nil
            }
          } label: {
            Image(systemName: "minus")
          }
          .buttonStyle(GlassButtonStyle(iconOnly: true))
          .disabled(selectedMember == nil)
          Button {
            move(-1)
          } label: {
            Image(systemName: "chevron.up")
          }
          .buttonStyle(GlassButtonStyle(iconOnly: true))
          .disabled(!canMove(-1))
          Button {
            move(1)
          } label: {
            Image(systemName: "chevron.down")
          }
          .buttonStyle(GlassButtonStyle(iconOnly: true))
          .disabled(!canMove(1))
        }
      }
      if !message.isEmpty {
        Text(message)
          .foregroundStyle(GlassPalette.danger(dark: scheme == .dark))
          .textSelection(.enabled)
      }
      GlassActionBar {
        Spacer()
        Button("Cancel") { dismiss() }
          .buttonStyle(GlassButtonStyle(prominence: .standard))
          .keyboardShortcut(.cancelAction)
        Button("Save") { Task { await save() } }
          .buttonStyle(GlassButtonStyle(prominence: .accent))
          .keyboardShortcut(.defaultAction)
          .disabled(engine.busy)
      }
    }.padding(22).frame(width: 480)
  }
  private func canMove(_ offset: Int) -> Bool {
    guard let selectedMember, let i = members.firstIndex(of: selectedMember) else { return false }
    return members.indices.contains(i + offset)
  }
  private func move(_ offset: Int) {
    guard canMove(offset), let selectedMember, let i = members.firstIndex(of: selectedMember) else {
      return
    }
    members.swapAt(i, i + offset)
  }
  private func save() async {
    do {
      guard engine.profileName == originalName else {
        throw AppError("The active profile has changed. Reopen the editor.")
      }
      let key = name.trimmingCharacters(in: .whitespacesAndNewlines)
      guard !key.isEmpty, !key.contains(where: { ",=\n\r".contains($0) }),
        !["DIRECT", "REJECT", "GLOBAL"].contains(key)
      else { throw AppError("Enter a unique policy name.") }
      var fields = [type]
      if group {
        guard !members.isEmpty else { throw AppError("Choose at least one member.") }
        fields += members
      } else {
        guard !host.isEmpty, !host.contains(where: { $0 == "," || $0.isWhitespace }),
          let number = UInt16(port), number > 0
        else { throw AppError("Enter a valid server and port.") }
        fields += [host, port]
      }
      let params = options.trimmingCharacters(in: .whitespacesAndNewlines)
      if (!group || type != "select") && !params.isEmpty { fields.append(params) }
      let line = key + " = " + fields.joined(separator: ", ")
      let text = try ProfileDocument(engine.source).update(
        section: request.section, original: request.entry, value: line)
      try await engine.apply(text)
      dismiss()
    } catch { message = error.localizedDescription }
  }
}
