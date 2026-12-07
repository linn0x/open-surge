import SwiftUI

struct DeviceConnectivity: View {
  @ObservedObject var engine: Engine
  let editProfile: () -> Void
  @Environment(\.colorScheme) private var scheme
  @State private var editor: ProfileEditRequest?
  @State private var selected: Int?
  @State private var status: [String: Any] = [:]
  @State private var message = ""

  private var entries: [ProfileEntry] {
    ProfileDocument(engine.source).entries.filter { $0.section == "Open Surge Devices" }
  }

  private func applyBridge(_ name: String) {
    let section = "Open Surge Ponte Bridge"
    let document = ProfileDocument(engine.source)
    let previous = document.entries.first { $0.section == section && $0.assignment?.name == "hostname-proxy" }
    Task {
      do {
        let source = try document.update(section: section, original: previous, value: name.isEmpty ? nil : "hostname-proxy = " + name)
        try await engine.apply(source)
        message = ""
      } catch { message = error.localizedDescription }
    }
  }

  private func sectionCard<Content: View>(
    _ title: String,
    @ViewBuilder content: () -> Content
  ) -> some View {
    VStack(alignment: .leading, spacing: 10) {
      Text(title)
        .font(.system(size: 14, weight: .semibold))
      content()
    }
    .padding(16)
    .frame(maxWidth: .infinity, alignment: .leading)
    .glassSurface(cornerRadius: 14, level: .card)
  }

  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 14) {
        sectionCard("Surge Ponte") {
          LabeledContent("This device", value: status["localDevice"] as? String ?? Host.current().localizedName ?? "Mac")
          LabeledContent("iCloud registration and sharing", value: "Managed in the original Surge app")
          Picker("Remote .sgponte hostnames", selection: Binding(
            get: { engine.profile.ponteHostnameBridge ?? "" }, set: { applyBridge($0) }
          )) {
            Text("Disabled").tag("")
            ForEach(engine.profile.ponteBridgePolicies, id: \.self) { name in Text(name).tag(name) }
          }.disabled(engine.busy)
          if let bridge = status["vendorBridge"] as? [String: Any], let endpoint = bridge["endpoint"] as? String {
            LabeledContent("Configured Surge listener", value: endpoint)
          }
          ForEach(engine.profile.ponteDeviceBridges.keys.sorted(), id: \.self) { key in
            LabeledContent("DEVICE:" + key, value: engine.profile.ponteDeviceBridges[key] ?? "")
          }
          GlassActionBar {
            Button("Edit bridge policies…", action: editProfile)
              .buttonStyle(GlassButtonStyle())
            Button("Open original Surge") {
              if let app = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.nssurge.surge-mac") {
                NSWorkspace.shared.open(app)
              } else { message = "The original Surge app is not installed." }
            }
            .buttonStyle(GlassButtonStyle())
          }
          Text("Choose the loopback HTTP or SOCKS5 policy for your signed-in Surge app. It resolves remote device names and establishes the Ponte connection.")
            .font(.caption).foregroundStyle(.secondary)
          if let relay = engine.profile.ponteClientProxy { LabeledContent("Client relay", value: relay) }
          if !engine.profile.ponteServerProxies.isEmpty {
            LabeledContent("Server relays", value: engine.profile.ponteServerProxies.joined(separator: ", "))
          }
        }
        sectionCard("Self-managed devices") {
          LabeledContent("Mutual TLS listener", value: status["listener"] as? String ?? (engine.running ? "Disabled" : "Engine stopped"))
          Table(entries, selection: $selected) {
            TableColumn("Device") { row in Text(row.assignment?.name ?? "") }
            TableColumn("TLS endpoint") { row in Text(row.assignment?.value.components(separatedBy: ",").first ?? "") }
          }
          .alternatingRowBackgrounds(.enabled)
          .scrollContentBackground(.hidden)
          .frame(minHeight: 100)
          .glassSurface(cornerRadius: 10, level: .inset)
          HStack {
            GlassActionBar {
              Button("Add…") { editor = ProfileEditRequest("Open Surge Devices") }
                .buttonStyle(GlassButtonStyle())
              Button("Edit…") {
                if let row = entries.first(where: { $0.id == selected }) {
                  editor = ProfileEditRequest("Open Surge Devices", entry: row)
                }
              }
              .buttonStyle(GlassButtonStyle())
              .disabled(selected == nil)
              Button("Remove") {
                guard let row = entries.first(where: { $0.id == selected }) else { return }
                Task {
                  do {
                    let source = try ProfileDocument(engine.source).update(section: row.section, original: row, value: nil)
                    try await engine.apply(source)
                    selected = nil
                  } catch { message = error.localizedDescription }
                }
              }
              .buttonStyle(GlassButtonStyle(prominence: .destructive))
              .disabled(selected == nil)
            }
            Spacer()
            Button("Edit server and relay settings…", action: editProfile)
              .buttonStyle(GlassButtonStyle())
          }.disabled(engine.busy)
        }
        Text("A registered peer accepts TCP connections at <name>.opensurge-device or through its DEVICE:<name> policy. Both ends verify certificates.")
          .font(.caption).foregroundStyle(.secondary)
        if !message.isEmpty {
          Text(message).foregroundStyle(GlassPalette.danger(dark: scheme == .dark))
        }
      }.frame(maxWidth: .infinity, alignment: .leading)
    }
    .sheet(item: $editor) { ProfileEntryEditor(engine: engine, request: $0) }
    .task(id: engine.running) {
      status = [:]
      guard engine.running else { return }
      while !Task.isCancelled {
        do {
          status = try await engine.api("/device-connectivity")
        } catch { message = error.localizedDescription }
        try? await Task.sleep(nanoseconds: 2_000_000_000)
      }
    }
  }
}
