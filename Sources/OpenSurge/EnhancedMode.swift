import AppKit
import Foundation
import NetworkExtension
import Security
import SwiftUI
import SystemExtensions

@MainActor final class EnhancedModeController: NSObject, ObservableObject {
  static let providerID = "net.opensurge.mac.proxy-extension"
  @Published private(set) var active = false
  @Published private(set) var busy = false
  @Published private(set) var awaitingApproval = false
  @Published private(set) var status = "Developer-signed extension required"
  let available: Bool
  let dns: EnhancedDNSController
  @Published private(set) var dnsLeaseReady = false
  private var leaseProbe: Task<Void, Never>?
  private var manager: NETransparentProxyManager?
  private var observer: NSObjectProtocol?
  private var activeObserver: NSObjectProtocol?
  private var request: OSSystemExtensionRequest?
  private var propertiesRequest: OSSystemExtensionRequest?
  private var activation: CheckedContinuation<Void, Error>?
  private var generation = UUID()

  static var approvalSettingsURLs: [URL] {
    var candidates: [String] = []
    if #available(macOS 15.0, *) {
      candidates.append(
        "x-apple.systempreferences:com.apple.ExtensionsPreferences?extensionPointIdentifier=com.apple.system_extension.network_extension"
      )
      candidates.append("x-apple.systempreferences:com.apple.LoginItems-Settings.extension")
    }
    candidates.append("x-apple.systempreferences:com.apple.preference.security?General")
    return candidates.compactMap(URL.init(string:))
  }

  override init() {
    let path = Bundle.main.bundleURL.appendingPathComponent(
      "Contents/Library/SystemExtensions/" + Self.providerID + ".systemextension")
    var hasDNS = false
    if let task = SecTaskCreateFromSelf(nil) {
      let entitlement =
        SecTaskCopyValueForEntitlement(
          task, "com.apple.developer.networking.networkextension" as CFString, nil) as? [String]
      hasDNS = entitlement?.contains("dns-proxy-systemextension") == true
      available =
        entitlement?.contains("app-proxy-provider-systemextension") == true
        && FileManager.default.fileExists(atPath: path.path)
    } else {
      available = false
    }
    dns = EnhancedDNSController(available: available && hasDNS)
    super.init()
    if available {
      status = "Disabled"
      Task { try? await self.loadManager() }
      refreshExtensionState()
      activeObserver = NotificationCenter.default.addObserver(
        forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main
      ) { [weak self] _ in
        Task { @MainActor in self?.refreshExtensionState() }
      }
    }
  }
  deinit {
    if let observer { NotificationCenter.default.removeObserver(observer) }
    if let activeObserver { NotificationCenter.default.removeObserver(activeObserver) }
  }
  func refreshExtensionState() {
    guard available else { return }
    let propReq = OSSystemExtensionRequest.propertiesRequest(
      forExtensionWithIdentifier: Self.providerID, queue: .main)
    propertiesRequest = propReq
    propReq.delegate = self
    OSSystemExtensionManager.shared.submitRequest(propReq)
  }
  func openApprovalSettings() {
    for url in Self.approvalSettingsURLs {
      if NSWorkspace.shared.open(url) { return }
    }
  }
  private func loadManager() async throws {
    let all = try await NETransparentProxyManager.loadAllFromPreferences()
    guard
      let own = all.first(where: {
        ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
          == Self.providerID
      })
    else { return }
    observe(own)
  }
  private func observe(_ value: NETransparentProxyManager) {
    if let observer { NotificationCenter.default.removeObserver(observer) }
    manager = value
    observer = NotificationCenter.default.addObserver(
      forName: .NEVPNStatusDidChange, object: value.connection, queue: .main
    ) { [weak self] _ in
      Task { @MainActor in self?.readStatus() }
    }
    readStatus()
  }
  private func readStatus() {
    let value = manager?.connection.status
    active = value == .connected
    if active, let session = manager?.connection as? NETunnelProviderSession {
      refreshLease(session)
    } else {
      leaseProbe?.cancel()
      leaseProbe = nil
      dnsLeaseReady = false
    }
    if active { awaitingApproval = false }
    switch value {
    case .connected: status = "Enabled"
    case .connecting, .reasserting: status = "Connecting…"
    case .disconnecting: status = "Disconnecting…"
    default:
      status = awaitingApproval ? "Awaiting macOS approval" : "Disabled"
    }
  }
  private func refreshLease(_ session: NETunnelProviderSession) {
    leaseProbe?.cancel()
    leaseProbe = Task { [weak self, weak session] in
      for interval in [0, 250, 750, 2000] {
        if interval > 0 { try? await Task.sleep(for: .milliseconds(interval)) }
        guard !Task.isCancelled, let self, let session, self.active, self.manager?.connection === session else { return }
        try? session.sendProviderMessage(Data("virtual-dns".utf8)) { [weak self, weak session] response in
          Task { @MainActor in
            guard let self, let session, self.active, self.manager?.connection === session else { return }
            self.dnsLeaseReady = response == Data([1])
          }
        }
      }
    }
  }

  func updateGuard(_ enabled: Bool) async throws {
    guard let connection = manager?.connection else { return }
    if connection.status == .disconnected || connection.status == .invalid { return }
    guard connection.status == .connected, let session = connection as? NETunnelProviderSession else {
      throw AppError("Wait for Enhanced Mode to finish connecting.")
    }
    let (results, reply) = AsyncStream<Bool>.makeStream()
    let message = Data((enabled ? "guard-on" : "guard-off").utf8)
    try session.sendProviderMessage(message) { response in
      reply.yield(response == message)
      reply.finish()
    }
    let timer = Task {
      try await Task.sleep(for: .seconds(3))
      reply.finish()
    }
    defer { timer.cancel() }
    for await ok in results where ok && manager?.connection === session && session.status == .connected { return }
    throw AppError("Enhanced Mode did not confirm the change. Check the installed extension version.")
  }

  func enable(port: Int, flowToken: String, failClosed: Bool) async throws {
    guard available else { return }
    let wasAwaitingApproval = awaitingApproval
    guard !busy || wasAwaitingApproval else { return }
    if wasAwaitingApproval {
      openApprovalSettings()
    }
    if request != nil {
      generation = UUID()
      self.request = nil
      activation?.resume(throwing: CancellationError())
      activation = nil
    }
    busy = true
    defer { busy = false }
    let generation = self.generation
    if !wasAwaitingApproval {
      status = "Requesting system extension…"
    }
    do {
      try await withCheckedThrowingContinuation {
        (continuation: CheckedContinuation<Void, Error>) in
        let item = OSSystemExtensionRequest.activationRequest(
          forExtensionWithIdentifier: Self.providerID, queue: .main)
        activation = continuation
        request = item
        item.delegate = self
        OSSystemExtensionManager.shared.submitRequest(item)
      }
      guard self.generation == generation else { throw CancellationError() }
      awaitingApproval = false
      try await loadManager()
      guard self.generation == generation else { throw CancellationError() }
      let value = manager ?? NETransparentProxyManager()
      let config = NETunnelProviderProtocol()
      config.providerBundleIdentifier = Self.providerID
      config.serverAddress = "127.0.0.1"
      config.providerConfiguration = ["proxyPort": port, "virtualDNS": true, "failClosed": failClosed]
      value.protocolConfiguration = config
      value.localizedDescription = "Open Surge Enhanced Mode"
      value.isEnabled = true
      try await value.saveToPreferences()
      try await value.loadFromPreferences()
      guard self.generation == generation else { throw CancellationError() }
      observe(value)
      try value.connection.startVPNTunnel(options: ["enhancedFlowToken": flowToken as NSString])
      dns.renew(port: port, token: flowToken)
      readStatus()
    } catch {
      if self.generation == generation, !(error is CancellationError) {
        status = error.localizedDescription
        refreshExtensionState()
      }
      throw error
    }
  }
  func stop() {
    generation = UUID()
    if request != nil {
      self.request = nil
      activation?.resume(throwing: CancellationError())
      activation = nil
    }
    busy = false
    // Keep the user's DNS provider selection. The transparent provider closes
    // its lease on disconnect, and the DNS provider forwards original answers.
    manager?.connection.stopVPNTunnel()
    if available {
      readStatus()
      refreshExtensionState()
    }
  }
  private func finish(_ item: OSSystemExtensionRequest, _ result: Result<Void, Error>) {
    guard request === item else { return }
    request = nil
    let continuation = activation
    activation = nil
    if case .success = result {
      awaitingApproval = false
    }
    continuation?.resume(with: result)
  }
}
extension EnhancedModeController: @preconcurrency OSSystemExtensionRequestDelegate {
  func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
    guard self.request === request else { return }
    awaitingApproval = true
    busy = false
    status = "Awaiting macOS approval"
  }
  func request(
    _ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]
  ) {
    guard propertiesRequest === request else { return }
    propertiesRequest = nil
    let hasEnabled = properties.contains { $0.isEnabled && !$0.isAwaitingUserApproval }
    let needsApproval = properties.contains { $0.isAwaitingUserApproval }
    if hasEnabled {
      awaitingApproval = false
      Task { try? await self.loadManager() }
      readStatus()
    } else if needsApproval {
      awaitingApproval = true
      status = "Awaiting macOS approval"
    } else if !active && self.request == nil {
      awaitingApproval = false
      readStatus()
    }
  }
  func request(
    _ request: OSSystemExtensionRequest,
    actionForReplacingExtension existing: OSSystemExtensionProperties,
    withExtension ext: OSSystemExtensionProperties
  ) -> OSSystemExtensionRequest.ReplacementAction { .replace }
  func request(
    _ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result
  ) {
    if result == .completed {
      finish(request, .success(()))
    } else {
      finish(request, .failure(AppError("Restart macOS to finish enabling the system extension.")))
    }
  }
  func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
    if propertiesRequest === request {
      propertiesRequest = nil
      return
    }
    finish(request, .failure(error))
  }
}

@MainActor
func setEnhancedMode(_ on: Bool, engine: Engine, controller: EnhancedModeController) {
  Task {
    if on {
      if !engine.running { await engine.start() }
      guard engine.running, let token = engine.enhancedFlowToken else { return }
      do { try await controller.enable(port: engine.port, flowToken: token, failClosed: engine.udpProtection == .guarded) }
      catch is CancellationError {}
      catch { engine.error = error.localizedDescription }
    } else {
      controller.stop()
    }
  }
}

struct OverviewStatusRow: View {
  let text: String
  let dotColor: Color

  var body: some View {
    HStack(spacing: 6) {
      Circle()
        .fill(dotColor)
        .frame(width: glassStatusDotSize, height: glassStatusDotSize)
      Text(text)
        .font(.system(size: 11.5, weight: .medium))
        .lineLimit(1)
    }
  }
}

struct EnhancedModeCard: View {
  @ObservedObject var engine: Engine
  @ObservedObject var controller: EnhancedModeController
  @Environment(\.colorScheme) private var scheme
  @State private var showRoutes = false
  private var held: Bool { controller.active && !engine.running && engine.udpProtection == .guarded }
  private var statusText: String {
    if held { return "Core offline · Traffic blocked" }
    return controller.available ? controller.status : "Signing required"
  }
  private var statusHelp: String {
    if held { return "Turn Enhanced Mode off and back on to reconnect. Protection pauses while off." }
    return controller.available
      ? controller.status
      : "Developer-signed system extension required for Enhanced Mode"
  }
  private var statusColor: Color {
    let dark = scheme == .dark
    if held { return GlassPalette.warning(dark: dark) }
    if controller.active { return GlassPalette.success(dark: dark) }
    return controller.available ? GlassPalette.warning(dark: dark) : GlassPalette.inactive(dark: dark)
  }

  var body: some View {
    Surface {
      VStack(alignment: .leading, spacing: 8) {
        HStack {
          Text("Enhanced Mode").fontWeight(.semibold)
          Spacer()
          Toggle(
            "Enhanced Mode",
            isOn: Binding(
              get: { controller.active },
              set: { on in
                setEnhancedMode(on, engine: engine, controller: controller)
              })
          ).labelsHidden().toggleStyle(.switch).controlSize(.small).disabled(
            !controller.available || (controller.busy && !controller.awaitingApproval)
              || engine.busy)
        }
        EnhancedDNSRow(engine: engine, controller: controller, dns: controller.dns)
        Spacer(minLength: 0)
        HStack(spacing: 6) {
          OverviewStatusRow(text: statusText, dotColor: statusColor)
            .help(statusHelp)
          Spacer()
          if controller.awaitingApproval {
            Button("Open Settings…") { controller.openApprovalSettings() }
              .buttonStyle(GlassButtonStyle(prominence: .accent, size: .compact))
          }
          Button("Selected Hosts…") { showRoutes = true }
            .buttonStyle(GlassButtonStyle(size: .compact))
        }
      }
    }.frame(minHeight: 128).sheet(isPresented: $showRoutes) {
      SystemRoutesView(engine: engine, authorization: engine.routeAuthorization)
    }
  }
}

private struct EnhancedDNSRow: View {
  @ObservedObject var engine: Engine
  @ObservedObject var controller: EnhancedModeController
  @ObservedObject var dns: EnhancedDNSController
  @State private var confirm = false

  var body: some View {
    HStack {
      Text("Virtual DNS").font(.callout)
      Spacer()
      if dns.enabled {
        Text(controller.active && controller.dnsLeaseReady ? "Configured" : "Pass-through")
          .font(.caption).foregroundStyle(.secondary)
      }
      Toggle("Virtual DNS", isOn: Binding(get: { dns.enabled }, set: { value in
        if value { confirm = true } else { dns.disable() }
      })).labelsHidden().toggleStyle(.switch).controlSize(.small)
        .disabled(dns.busy || (!dns.enabled && (!controller.active || !controller.dnsLeaseReady || !engine.running)))
    }
    .help("Use DNS answers to retain domain names for routing in Enhanced Mode.")
    .alert("Use Open Surge for DNS?", isPresented: $confirm) {
      Button("Cancel", role: .cancel) {}
      Button("Enable Virtual DNS") {
        guard controller.active, controller.dnsLeaseReady, let token = engine.enhancedFlowToken else { return }
        dns.enable(port: engine.port, token: token)
      }
    } message: {
      Text("macOS allows one DNS proxy at a time. Enabling Open Surge replaces any currently enabled DNS proxy. Queries use the resolver chosen by macOS.")
    }
    if let message = dns.message {
      Text(message).font(.caption).foregroundStyle(.red).lineLimit(2).help(message)
    }
  }
}
