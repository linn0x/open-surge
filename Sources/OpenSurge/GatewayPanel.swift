import SwiftUI

struct GatewayPanel: View {
  struct Lease: Identifiable {
    let id, client, host, mac, state, expires: String
    init?(_ json: [String: Any]) {
      guard let ip = json["address"] as? String else { return nil }
      id = ip
      client = json["client"] as? String ?? ""
      host = json["host"] as? String ?? ""
      mac = json["mac"] as? String ?? ""
      state = json["state"] as? String ?? ""
      expires = json["expires"] as? String ?? ""
    }
  }
  @Environment(\.colorScheme) private var scheme
  @ObservedObject var engine: Engine
  @State private var packetPath = ""
  @State private var packetLeases: [Lease] = []
  @State private var showPacketLeases = false
  @State private var leases: [Lease] = []
  @State private var endpoint = ""
  @State private var mode = "isolated"
  @State private var interface = ""
  @State private var subnet = ""
  @State private var first = ""
  @State private var last = ""
  @State private var router = ""
  @State private var dns = ""
  @State private var reserved = ""
  @State private var confirmLAN = false
  @State private var activeInterface = ""
  @State private var pending = false
  @State private var message = ""
  @State private var policy: [String: Int] = [:]
  @Environment(\.dismiss) private var dismiss
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Text("Gateway Mode").font(.title2.bold())
      HStack {
        VStack(alignment: .leading) {
          Text("IPv4 Packet Gateway").fontWeight(.semibold)
          Text(
            packetPath.isEmpty
              ? "Route TCP and UDP from a local virtual network through the active proxy policy."
              : packetPath
          )
          .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
        }
        Spacer()
        Button(packetPath.isEmpty ? "Start Gateway" : "Stop Gateway") {
          Task { await changePackets() }
        }
        .buttonStyle(GlassButtonStyle())
        .disabled(pending || engine.busy)
      }
      Divider()
      Text("DHCP Server").fontWeight(.semibold)
      GlassSegmentedPill(options: ["isolated", "lan"], selection: $mode) {
        $0 == "isolated" ? "Isolated Loopback" : "LAN Interface"
      }
      .disabled(!endpoint.isEmpty || pending)
      if mode == "isolated" {
        Text(
          "Offers IPv4 leases to local UDP clients on 127.0.0.1. The local test pool is 192.0.2.10–192.0.2.199."
        ).foregroundStyle(.secondary)
      } else if endpoint.isEmpty {
        Text(
          "The advertised router provides IP forwarding. Choose an existing gateway for this LAN."
        ).foregroundStyle(.secondary)
        Form {
          TextField("Interface", text: $interface, prompt: Text("en0"))
          TextField("Assigned server IPv4 / prefix", text: $subnet, prompt: Text("192.168.20.1/24"))
          HStack {
            TextField("First address", text: $first)
            TextField("Last address", text: $last)
          }
          TextField("Router (optional)", text: $router)
          TextField("DNS servers (comma-separated)", text: $dns)
          TextField("Reserved addresses (comma-separated)", text: $reserved)
        }.disabled(pending)
      }
      HStack {
        Label(
          endpoint.isEmpty
            ? "Stopped" : (activeInterface.isEmpty ? endpoint : activeInterface + " · UDP 67"),
          systemImage: "circle.fill"
        ).labelStyle(StatusStyle(active: !endpoint.isEmpty))
        Spacer()
        if let seconds = policy["default-lease-time"], !endpoint.isEmpty {
          Text("Default lease · \(seconds) s").foregroundStyle(.secondary)
        }
        Button(endpoint.isEmpty ? "Start Server" : "Stop Server") {
          if !endpoint.isEmpty {
            Task { await action("stop") }
          } else if mode == "lan" {
            confirmLAN = true
          } else {
            Task { await action("start") }
          }
        }
        .buttonStyle(GlassButtonStyle())
        .disabled(
          pending || engine.busy
            || (endpoint.isEmpty && mode == "lan" && [interface, subnet, first, last].contains("")))
      }
      if !packetPath.isEmpty {
        GlassSegmentedPill(options: [false, true], selection: $showPacketLeases) {
          $0 ? "Packet Gateway Leases" : "DHCP Server Leases"
        }
      }
      Table(showPacketLeases && !packetPath.isEmpty ? packetLeases : leases) {
        TableColumn("Address", value: \.id)
        TableColumn("Client") { Text($0.host.isEmpty ? $0.client : $0.host) }
        TableColumn("MAC", value: \.mac)
        TableColumn("State", value: \.state)
        TableColumn("Expires") { row in
          if let date = Self.date(row.expires) {
            Text(date, format: .dateTime.month().day().hour().minute().second())
          }
        }
      }
      .scrollContentBackground(.hidden)
      .alternatingRowBackgrounds(.enabled)
      .overlay {
        let activeLeases = showPacketLeases && !packetPath.isEmpty ? packetLeases : leases
        if activeLeases.isEmpty {
          GlassEmptyState(icon: "network", title: "No active leases")
        }
      }
      .glassSurface(cornerRadius: 10, level: .card)
      if !message.isEmpty {
        Text(message)
          .foregroundStyle(GlassPalette.danger(dark: scheme == .dark))
          .textSelection(.enabled)
      }
      GlassActionBar {
        GlassTextMenu(title: "Test Client") {
          Button("Acquire Lease") { Task { await action("client/acquire") } }
          Button("Renew Lease") { Task { await action("client/renew") } }
          Button("Release Lease") { Task { await action("client/release") } }
        }
        .disabled(endpoint.isEmpty || pending || !activeInterface.isEmpty)
        Spacer()
        Button("Done") { dismiss() }
          .buttonStyle(GlassButtonStyle(prominence: .accent))
          .keyboardShortcut(.defaultAction)
      }
    }.padding(20).frame(width: 720, height: mode == "lan" ? 690 : 525)
      .confirmationDialog("Start DHCP on " + interface + "?", isPresented: $confirmLAN) {
        Button("Start DHCP on " + interface) { Task { await action("lan") } }
        Button("Cancel", role: .cancel) {}
      } message: {
        Text(
          "This will offer IPv4 configuration to clients on this interface. Start it only on a network where this Mac is the designated DHCP server."
        )
      }.task(id: engine.running) {
        if !engine.running {
          endpoint = ""
          packetPath = ""
          leases = []
          return
        }
        while !Task.isCancelled {
          if !pending {
            do {
              let json = try await engine.api("/gateway/dhcp")
              let packet = try await engine.api("/gateway/packets")
              if !Task.isCancelled && !pending {
                update(json)
                packetPath = packet["path"] as? String ?? ""
                packetLeases = (packet["leases"] as? [[String: Any]] ?? []).compactMap(Lease.init)
              }
            } catch { if !Task.isCancelled { message = error.localizedDescription } }
          }
          do { try await Task.sleep(for: .seconds(2)) } catch { return }
        }
      }
  }
  private static func date(_ input: String) -> Date? {
    let parser = ISO8601DateFormatter()
    parser.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return parser.date(from: input) ?? ISO8601DateFormatter().date(from: input)
  }
  private func update(_ json: [String: Any]) {
    endpoint = json["endpoint"] as? String ?? ""
    activeInterface = json["interface"] as? String ?? ""
    if !endpoint.isEmpty { mode = activeInterface.isEmpty ? "isolated" : "lan" }
    leases = (json["leases"] as? [[String: Any]] ?? []).compactMap(Lease.init)
    policy = json["policy"] as? [String: Int] ?? [:]
    if let error = json["error"] as? String { message = error }
  }
  private func changePackets() async {
    guard !pending else { return }
    pending = true
    defer { pending = false }
    message = ""
    if !engine.running { await engine.start() }
    guard engine.running else {
      message = engine.error ?? engine.status
      return
    }
    do {
      let operation = packetPath.isEmpty ? "start" : "stop"
      let result = try await engine.api("/gateway/packets/" + operation, method: "POST")
      packetPath = result["path"] as? String ?? ""
      packetLeases = (result["leases"] as? [[String: Any]] ?? []).compactMap(Lease.init)
      showPacketLeases = !packetPath.isEmpty
    } catch { message = error.localizedDescription }
  }
  private func action(_ path: String) async {
    guard !pending else { return }
    pending = true
    defer { pending = false }
    message = ""
    if !engine.running { await engine.start() }
    guard engine.running else {
      message = engine.error ?? engine.status
      return
    }
    var body: [String: Any]? = nil
    if path == "lan" {
      func addresses(_ input: String) -> [String] {
        input.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
      }
      body = [
        "interface": interface, "server": subnet, "first": first, "last": last,
        "dns": addresses(dns), "reserved": addresses(reserved),
      ]
      if !router.isEmpty { body?["router"] = router }
    }
    do { update(try await engine.api("/gateway/dhcp/" + path, method: "POST", body: body)) } catch {
      message = error.localizedDescription
    }
  }
}
