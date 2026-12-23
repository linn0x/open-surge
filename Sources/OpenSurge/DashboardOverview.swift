import SwiftUI

struct DashboardOverview: View {
  @ObservedObject var engine: Engine
  @ObservedObject var enhanced: EnhancedModeController
  let selectedHost: String
  let showActive: () -> Void
  let showTraffic: () -> Void

  var body: some View {
    GeometryReader { geo in
      let wide = geo.size.width >= 800
      HStack(spacing: wide ? 18 : 10) {
        VStack(alignment: .leading, spacing: 5) {
          HStack(spacing: 6) {
            Circle().fill(engine.running ? Color.green : Color.secondary).frame(width: 8, height: 8)
            Text(engine.running ? (enhanced.active ? "Enhanced Mode" : "Engine running") : "Engine stopped")
              .font(.system(size: 13, weight: .semibold))
          }
          Text(modeLabel(engine.mode)).foregroundStyle(.secondary).font(.caption)
        }.frame(width: 132, alignment: .leading)
        Divider()
        Button(action: showTraffic) {
          HStack(spacing: wide ? 20 : 12) {
            speed("Download", "arrow.down", engine.live.downHistory, .teal, wide)
            speed("Upload", "arrow.up", engine.live.upHistory, .blue, wide)
          }.contentShape(Rectangle())
        }.buttonStyle(.plain).help("View traffic statistics")
        Divider()
        Button(action: showActive) {
          VStack(alignment: .leading, spacing: 3) {
            Text("Active").font(.caption).foregroundStyle(.secondary)
            Text(engine.live.connections.count.formatted()).font(.system(size: 17, weight: .semibold))
          }.frame(minWidth: 52).contentShape(Rectangle())
        }.buttonStyle(.plain).help("Show all active connections")
        RouteCheckButton(engine: engine, host: selectedHost, expanded: wide)
      }
      .lineLimit(1).monospacedDigit()
      .padding(.vertical, 10).padding(.horizontal, 16)
      .frame(width: geo.size.width, height: geo.size.height)
      .glassSurface(cornerRadius: 15, level: .card)
    }
    .frame(height: 64)
    .padding(.horizontal, 12).padding(.top, 10)
  }

  private func speed(_ title: String, _ icon: String, _ history: [Int64], _ color: Color, _ graph: Bool) -> some View {
    HStack(spacing: 6) {
      VStack(alignment: .leading, spacing: 3) {
        HStack(spacing: 3) {
          Image(systemName: icon).foregroundStyle(color)
          Text(title).foregroundStyle(.secondary)
        }.font(.caption)
        Text(engine.running ? sizeText(history.last ?? 0) + "/s" : "—")
          .font(.system(size: 16, weight: .semibold)).minimumScaleFactor(0.75)
      }.layoutPriority(1)
      if graph {
        MiniGraph(values: engine.running ? history : [], color: color)
          .frame(maxWidth: 100, maxHeight: 34).accessibilityHidden(true)
      }
    }.frame(maxWidth: .infinity, alignment: .leading)
  }
}

struct RouteCheckButton: View {
  @ObservedObject var engine: Engine
  var host = ""
  var expanded = false
  @State private var showing = false

  var body: some View {
    Button { showing = true } label: {
      HStack(spacing: 5) {
        Image(systemName: "point.3.connected.trianglepath.dotted")
        if expanded { Text("Check Route") }
      }
    }
    .buttonStyle(GlassButtonStyle(iconOnly: !expanded))
    .accessibilityLabel("Check Route").help("Preview routing for a domain or IP")
    .disabled(!engine.running)
    .popover(isPresented: $showing) { RoutePreview(engine: engine, host: host) }
  }
}

private struct RoutePreview: View {
  let engine: Engine
  @State var host: String
  @State private var result = ""
  @State private var checking = false
  @State private var network = "tcp"

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Text("Route Preview").font(.headline)
      HStack {
        GlassSearchField(placeholder: "Domain or IP", text: $host).onSubmit(check)
        Picker("Network", selection: $network) {
          Text("TCP").tag("tcp")
          Text("UDP").tag("udp")
        }.labelsHidden().frame(width: 74)
        Button("Check", action: check).keyboardShortcut(.defaultAction)
          .disabled(host.isEmpty)
      }.disabled(checking)
      if !result.isEmpty {
        ScrollView { Text(result).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
          .frame(height: 138)
      }
      Text("Port 443 · Preview and latest matching flow. No DNS lookup.").font(.caption).foregroundStyle(.secondary)
    }
    .padding(18).frame(width: 410)
    .onChange(of: host) { result = "" }
    .onChange(of: network) { result = "" }
  }

  private func check() {
    guard !checking, !host.isEmpty else { return }
    checking = true
    Task {
      defer { checking = false }
      do {
        let response = try await engine.api("/v1/rules/explain", method: "POST",
          body: ["host": host.trimmingCharacters(in: .whitespacesAndNewlines), "network": network])
        result = LocalControl.routeSummary(response)
      } catch { result = error.localizedDescription }
    }
  }
}
