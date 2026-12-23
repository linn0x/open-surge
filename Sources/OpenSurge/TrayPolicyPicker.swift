import AppKit
import SwiftUI

private struct TrayPolicyGroup: Identifiable {
  let name: String
  let type: String
  let members: [String]
  var id: String { name }
  var isAutomatic: Bool { type != "select" }

  static func groups(in profile: Profile, global: Bool) -> [Self] {
    let groups = profile.groups.compactMap { fields -> Self? in
      guard let name = fields["name"] as? String, let type = fields["type"] as? String else { return nil }
      return Self(name: name, type: type, members: fields["proxies"] as? [String] ?? [])
    }
    guard global else { return groups }
    let members = ["DIRECT", "REJECT"] + profile.policies.compactMap { $0["name"] as? String } + groups.map(\.name)
    return [Self(name: "GLOBAL", type: "select", members: members)] + groups
  }
}

struct TrayPolicyPicker: View {
  @ObservedObject var engine: Engine
  @FocusState private var searchFocused: Bool
  @State private var groupName: String?
  @State private var updating = false
  @State private var failure: String?

  var body: some View {
    let groups = TrayPolicyGroup.groups(in: engine.profile, global: engine.mode == "global")
    let group = groups.first { $0.name == groupName } ?? groups.first
    HStack(spacing: 0) {
      VStack(alignment: .leading, spacing: 2) {
        Text("Groups").font(.headline).padding(.horizontal, 16).padding(.top, 14)
        Text(modeLabel(engine.mode)).font(.caption).foregroundStyle(.secondary)
          .padding(.horizontal, 16).padding(.bottom, 8)
        List(selection: Binding(get: { group?.name }, set: { groupName = $0 })) {
          ForEach(groups) { item in
            VStack(alignment: .leading, spacing: 3) {
              Text(item.name).fontWeight(.medium)
              if engine.running, let current = engine.groupSelections[item.name], !current.isEmpty {
                Text(current).font(.caption).foregroundStyle(.secondary).help(current)
              }
            }
            .lineLimit(1)
            .padding(.vertical, 3)
            .help(item.name)
            .tag(item.name)
          }
        }
        .listStyle(.inset)
        .scrollContentBackground(.hidden)
        .accessibilityLabel("Proxy groups")
      }
      .frame(width: 150)
      .background(.bar)
      Divider()
      if let group {
        TrayPolicyMembers(engine: engine, group: group, searchFocused: $searchFocused, updating: updating) { member in
          select(member, in: group)
        }
      } else {
        ContentUnavailableView("No proxy groups", systemImage: "arrow.triangle.branch",
                               description: Text("The active profile has no policy groups."))
      }
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
    .onKeyPress(keys: ["f"]) { press in
      guard press.modifiers == .command else { return .ignored }
      searchFocused = true
      return .handled
    }
    .task(id: engine.running) { if engine.running { await engine.loadGroups() } }
    .safeAreaInset(edge: .bottom, spacing: 0) {
      if let failure {
        HStack {
          Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
          Text(failure).font(.callout)
          Spacer()
          Button { self.failure = nil } label: { Image(systemName: "xmark") }
            .buttonStyle(.plain).accessibilityLabel("Dismiss error")
        }
        .padding(10).background(.regularMaterial)
      }
    }
  }

  private func select(_ member: String, in group: TrayPolicyGroup) {
    guard engine.running, !engine.busy, !updating else { return }
    failure = nil
    updating = true
    Task {
      defer { updating = false }
      do { try await engine.select(group: group.name, policy: member) }
      catch { failure = "\(group.name) — \(error.localizedDescription)" }
    }
  }
}

private struct TrayPolicyMembers: View {
  @ObservedObject var engine: Engine
  let group: TrayPolicyGroup
  var searchFocused: FocusState<Bool>.Binding
  let updating: Bool
  let select: (String) -> Void

  @State private var query = ""
  @State private var highlighted: String?

  private var current: String? { engine.running ? engine.groupSelections[group.name] : nil }
  private var pinned: String? { engine.running ? engine.automaticOverrides[group.name] : nil }
  private var canChange: Bool { engine.running && !engine.busy && !updating }

  var body: some View {
    let terms = query.split(whereSeparator: \.isWhitespace)
    let matches = terms.isEmpty ? group.members : group.members.filter { member in
      terms.allSatisfy { member.localizedCaseInsensitiveContains(String($0)) }
    }
    VStack(alignment: .leading, spacing: 0) {
      VStack(alignment: .leading, spacing: 8) {
        HStack {
          Text(group.name).font(.title2.weight(.semibold)).lineLimit(1).help(group.name)
          Spacer()
          if updating { ProgressView().controlSize(.small) }
          if pinned != nil {
            Button("Resume Automatic") { select("") }.disabled(!canChange)
          }
        }
        if !engine.running {
          Text("Start the proxy to change policies.")
            .font(.callout).foregroundStyle(.secondary)
        } else if group.isAutomatic {
          Text(pinned == nil ? "Automatic · Choose a policy to pin it temporarily." : "Temporarily pinned to \(pinned ?? "")")
            .font(.callout).foregroundStyle(.secondary).lineLimit(2).help(pinned ?? "Automatic")
        } else {
          Text(current ?? "Manual selection")
            .font(.callout).foregroundStyle(.secondary).lineLimit(1)
            .accessibilityLabel("Current policy: \(current ?? "Unknown")")
        }
        HStack(spacing: 6) {
          Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
          TextField("Find a policy", text: $query)
            .textFieldStyle(.plain)
            .focused(searchFocused)
            .onKeyPress(keys: [.upArrow, .downArrow], phases: [.down, .repeat]) { press in
              guard !matches.isEmpty, (NSApp.keyWindow?.firstResponder as? NSTextView)?.hasMarkedText() != true
              else { return .ignored }
              let direction = press.key == .downArrow ? 1 : -1
              let index = highlighted.flatMap { matches.firstIndex(of: $0) } ?? (direction > 0 ? -1 : matches.count)
              highlighted = matches[min(max(index + direction, 0), matches.count - 1)]
              return .handled
            }
            .onSubmit { if canChange, let member = highlighted ?? matches.first { select(member) } }
          if !query.isEmpty {
            Button { query = ""; searchFocused.wrappedValue = true } label: {
              Image(systemName: "xmark.circle.fill")
            }
            .buttonStyle(.plain).foregroundStyle(.secondary).accessibilityLabel("Clear search")
          }
        }
        .padding(.horizontal, 8).frame(height: 29)
        .background(.quaternary, in: RoundedRectangle(cornerRadius: 7))
      }
      .padding(14)
      Divider()
      if matches.isEmpty {
        ContentUnavailableView(query.isEmpty ? "No policies" : "No matching policies", systemImage: "magnifyingglass")
      } else {
        ScrollViewReader { scroll in
          ScrollView {
            LazyVStack(spacing: 1) {
              ForEach(matches, id: \.self) { member in
                Button {
                  highlighted = member
                  select(member)
                } label: {
                  HStack(spacing: 8) {
                    Image(systemName: pinned == member ? "pin.fill" : "checkmark")
                      .foregroundStyle(Color.accentColor)
                      .opacity(current == member || pinned == member ? 1 : 0)
                      .frame(width: 16)
                    Text(member).lineLimit(1)
                    Spacer()
                    if let delay = engine.policyLatencies[member] {
                      Text(delay).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    }
                  }
                  .padding(.horizontal, 8).frame(minHeight: 29)
                  .background(highlighted == member ? Color.accentColor.opacity(0.13) : .clear,
                              in: RoundedRectangle(cornerRadius: 5))
                  .contentShape(Rectangle())
                }
                .buttonStyle(.plain).disabled(!canChange)
                .accessibilityLabel(member)
                .accessibilityValue(pinned == member ? "Pinned" : current == member ? "Current" : "")
                .help(group.isAutomatic ? "Temporarily pin to \(member)" : "Select \(member)")
                .id(member)
              }
            }
            .padding(6)
          }
          .onChange(of: highlighted, initial: true) { previous, name in
            if let name { scroll.scrollTo(name, anchor: previous == nil ? .center : nil) }
          }
        }
      }
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    .onChange(of: [engine.profileName, group.name], initial: true) { _, _ in
      query = ""
      highlighted = current.flatMap { group.members.contains($0) ? $0 : nil } ?? group.members.first
    }
    .task(id: [engine.profileName, group.name]) {
      await Task.yield()
      if !Task.isCancelled { searchFocused.wrappedValue = true }
    }
    .onChange(of: query) { _, _ in
      highlighted = query.isEmpty && matches.contains(current ?? "") ? current : matches.first
    }
    .onChange(of: group.members) { _, _ in
      if !matches.contains(highlighted ?? "") { highlighted = matches.first }
    }
  }
}
