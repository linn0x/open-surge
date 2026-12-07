import Foundation
import Security
import ServiceManagement
import SystemConfiguration
import SystemProxySupport

@MainActor final class SystemProxy: ObservableObject {
  @Published private(set) var enabled: Bool
  private let defaults: UserDefaults
  private let key = "systemProxyBackup"
  private let hasManagedHelper: Bool
  private var legacyAuthorization: AuthorizationRef?
  private var openedApprovalSettings = false
  private var automaticRestoreError: Error?

  init(defaults: UserDefaults = .standard) {
    self.defaults = defaults
    let helperPlist = Bundle.main.bundleURL.appendingPathComponent("Contents/Library/LaunchDaemons")
      .appendingPathComponent(ProxyHelperIdentity.plist)
    hasManagedHelper = FileManager.default.fileExists(atPath: helperPlist.path)
    enabled = defaults.data(forKey: key) != nil || (hasManagedHelper && ProxyPreferences.owned(by: getuid()))
  }

  deinit {
    if let legacyAuthorization { AuthorizationFree(legacyAuthorization, []) }
  }

  func restoreAutomatically(port: Int) throws {
    guard enabled else { return }
    if let automaticRestoreError { throw automaticRestoreError }
    do { try set(false, port: port, automatic: true) }
    catch { automaticRestoreError = error; throw error }
  }

  func set(_ on: Bool, port: Int, skipProxy: [String] = []) throws {
    try set(on, port: port, skipProxy: skipProxy, automatic: false)
  }

  static func registeredStatus(read: () -> SMAppService.Status, register: () throws -> Void) throws -> SMAppService.Status {
    let initial = read()
    // A fresh install can return .notFound when Background Task Management
    // has read the embedded plist but has no registration record yet.
    guard initial == .notRegistered || initial == .notFound else { return initial }
    do {
      try register()
    } catch {
      let current = read()
      if current == .enabled || current == .requiresApproval { return current }
      let cause = error as NSError
      if cause.domain == "SMAppServiceErrorDomain" {
        // On macOS 26 and later register() can also report EPERM while
        // the system's "Background Items Added" approval is pending.
        if cause.code == kSMErrorLaunchDeniedByUser || cause.code == EPERM { return .requiresApproval }
        if cause.code == kSMErrorAlreadyRegistered { return current }
      }
      throw error
    }
    return read()
  }

  private func set(_ on: Bool, port: Int, skipProxy: [String] = [], automatic: Bool) throws {
    if !automatic { automaticRestoreError = nil }
    guard enabled != on else { return }
    guard (1...65535).contains(port) else { throw AppError("Invalid system proxy port.") }
    if !hasManagedHelper || (!on && defaults.data(forKey: key) != nil) {
      // Old backups are user-writable. Only the original, explicitly authorized
      // preferences session can restore them, never the privileged helper.
      try legacySet(on, port: port, skipProxy: skipProxy)
      if !hasManagedHelper || on || !ProxyPreferences.owned(by: getuid()) { return }
    }
    defer { enabled = ProxyPreferences.owned(by: getuid()) }
    let requirement = try ProxyHelperIdentity.requirement(for: ProxyHelperIdentity.service)
    let service = SMAppService.daemon(plistName: ProxyHelperIdentity.plist)
    switch try Self.registeredStatus(read: { service.status }, register: { try service.register() }) {
    case .enabled:
      openedApprovalSettings = false
    case .requiresApproval:
      if !automatic && !openedApprovalSettings {
        openedApprovalSettings = true
        SMAppService.openSystemSettingsLoginItems()
      }
      throw AppError("Allow Open Surge under System Settings → General → Login Items & Extensions, then try System Proxy again.")
    case .notRegistered, .notFound:
      throw AppError("The helper registration is pending. Check System Settings → General → Login Items & Extensions, then try System Proxy again.")
    @unknown default:
      throw AppError("macOS returned an unknown status for the network settings helper.")
    }
    let connection = NSXPCConnection(machServiceName: ProxyHelperIdentity.service, options: .privileged)
    connection.setCodeSigningRequirement(requirement)
    connection.remoteObjectInterface = NSXPCInterface(with: ProxyHelperProtocol.self)
    connection.resume()
    defer { connection.invalidate() }
    var failure: Error?
    guard let helper = connection.synchronousRemoteObjectProxyWithErrorHandler({ failure = $0 }) as? ProxyHelperProtocol else {
      throw AppError("Could not contact the Open Surge network settings helper.")
    }
    let exceptions = try JSONEncoder().encode(skipProxy)
    helper.setEnabled(on, port: port, exceptions: exceptions) { if let message = $0 { failure = AppError(message) } }
    if let failure { throw failure }
  }

  private func legacySet(_ on: Bool, port: Int, skipProxy: [String]) throws {
    let saved: [String: ProxyBackup]
    if on { saved = [:] }
    else {
      guard let data = defaults.data(forKey: key) else { throw AppError("Missing proxy backup.") }
      saved = try JSONDecoder().decode([String: ProxyBackup].self, from: data)
    }
    if legacyAuthorization == nil {
      guard AuthorizationCreate(nil, nil, [], &legacyAuthorization) == errAuthorizationSuccess else {
        throw AppError("Unable to authorize network preferences.")
      }
    }
    guard let legacyAuthorization else { throw AppError("Unable to authorize network preferences.") }
    try ProxyPreferences.withLock(authorization: legacyAuthorization) { prefs in
      let backup = try ProxyPreferences.update(on, port: port, exceptions: skipProxy, restoring: saved, in: prefs)
      if on {
        defaults.set(try JSONEncoder().encode(backup), forKey: key)
        enabled = true
      }
      guard SCPreferencesCommitChanges(prefs) else {
        if on { defaults.removeObject(forKey: key); enabled = false }
        throw AppError("macOS declined the network preference change.")
      }
      guard SCPreferencesApplyChanges(prefs) else {
        throw AppError("Could not apply the network change. Use System Proxy to restore settings.")
      }
      if !on { defaults.removeObject(forKey: key); enabled = false }
    }
  }
}
