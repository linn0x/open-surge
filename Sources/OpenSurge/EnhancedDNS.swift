import CryptoKit
import Foundation
import NetworkExtension

/// Network Extension preferences are asynchronous read/modify/write transactions.
/// Serialize refresh, opt-in and explicit disable so a late save cannot undo a later user choice.
@MainActor final class EnhancedDNSController: ObservableObject {
  @Published private(set) var enabled = false
  @Published private(set) var busy = false
  @Published private(set) var message: String?
  private var pending: Task<Void, Never>?
  private var observer: NSObjectProtocol?
  private let available: Bool
  private var writes = 0

  init(available: Bool) {
    self.available = available
    guard available else { return }
    observer = NotificationCenter.default.addObserver(
      forName: .NEDNSProxyConfigurationDidChange, object: nil, queue: .main
    ) { [weak self] _ in Task { @MainActor in self?.refresh() } }
    refresh()
  }

  deinit { if let observer { NotificationCenter.default.removeObserver(observer) } }

  enum Intent { case refresh, enable, renew, disable }
  static func key(_ token: String) -> Data {
    Data(HMAC<SHA256>.authenticationCode(for: Data("dns-rewrite-v1".utf8),
                                         using: SymmetricKey(data: Data(token.utf8))))
  }
  static func shouldWrite(_ intent: Intent, own: Bool, enabled: Bool, sameSession: Bool) -> Bool {
    switch intent {
    case .refresh: return false
    case .disable: return own && enabled
    case .renew: return own && enabled && !sameSession
    case .enable: return !own || !enabled || !sameSession
    }
  }

  static func configuredProtocol(from existing: NEDNSProxyProviderProtocol?, enabled: Bool,
                                 port: Int, key: Data) throws -> NEDNSProxyProviderProtocol {
    // loadFromPreferences reads the caller's preferences. On first use macOS
    // can return an empty protocol object before a provider has been selected.
    if existing?.providerBundleIdentifier != EnhancedModeController.providerID {
      if let identifier = existing?.providerBundleIdentifier, !identifier.isEmpty {
        throw AppError("The DNS configuration belongs to \(identifier). Review the DNS proxy in System Settings.")
      }
      guard !enabled, existing?.providerConfiguration?.isEmpty != false, existing?.serverAddress?.isEmpty != false else {
        throw AppError("An existing DNS configuration has no provider identifier. Review the DNS proxy in System Settings.")
      }
    }
    let config = existing?.copy() as? NEDNSProxyProviderProtocol ?? NEDNSProxyProviderProtocol()
    config.providerBundleIdentifier = EnhancedModeController.providerID
    var options = config.providerConfiguration ?? [:]
    options["proxyPort"] = port
    options["rewriteKey"] = key
    config.providerConfiguration = options
    config.serverAddress = "Open Surge DNS"
    return config
  }

  func refresh() { enqueue(.refresh) }
  func disable() { enqueue(.disable) }
  func renew(port: Int, token: String) { enqueue(.renew, port: port, key: Self.key(token)) }
  func enable(port: Int, token: String) { enqueue(.enable, port: port, key: Self.key(token)) }

  private func enqueue(_ intent: Intent, port: Int = 0, key: Data = Data()) {
    guard available else { return }
    if intent != .refresh { writes += 1; busy = true; message = nil }
    let previous = pending
    pending = Task { [weak self] in
      await previous?.value
      guard let self else { return }
      defer {
        if intent != .refresh { self.writes -= 1; self.busy = self.writes != 0 }
      }
      do {
        let manager = NEDNSProxyManager.shared()
        try await manager.loadFromPreferences()
        let own = manager.providerProtocol?.providerBundleIdentifier == EnhancedModeController.providerID
        self.enabled = own && manager.isEnabled
        let options = manager.providerProtocol?.providerConfiguration
        let same = options?["proxyPort"] as? Int == port && options?["rewriteKey"] as? Data == key
        guard Self.shouldWrite(intent, own: own, enabled: self.enabled, sameSession: same) else { return }
        if intent == .disable {
          manager.isEnabled = false
        } else {
          let config = try Self.configuredProtocol(from: manager.providerProtocol, enabled: manager.isEnabled,
                                                   port: port, key: key)
          manager.localizedDescription = "Open Surge Virtual DNS"
          manager.providerProtocol = config
          manager.isEnabled = true
        }
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        self.enabled = manager.isEnabled && manager.providerProtocol?.providerBundleIdentifier == EnhancedModeController.providerID
      } catch {
        if intent != .refresh { self.message = error.localizedDescription }
      }
    }
  }
}
