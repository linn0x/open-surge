import Foundation
import Security
import SystemConfiguration

public struct ProxyPreferenceError: LocalizedError {
  public let errorDescription: String?
  public init(_ description: String) { errorDescription = description }
}

// The field names also decode backups made by releases before the managed helper.
public struct ProxyBackup: Codable {
  public let applied: [String: String]
  public let original: [String: String]
  public let protocolEnabled: Bool
  public let originalExceptions: [String]?
  public let appliedExceptions: [String]?
}

public enum ProxyPreferences {
  // Stored in the same protected network preferences as the configured services.
  // A user-writable snapshot must never supply restoration values to the daemon.
  private static let ownershipKey = "net.opensurge.mac.system-proxy.owner" as CFString
  private struct Ownership: Codable {
    let uid: uid_t
    let services: [String: ProxyBackup]
  }

  static func expected(port: Int) -> [String: String] {
    ["ProxyAutoConfigEnable": "0", "ProxyAutoDiscoveryEnable": "0",
     "HTTPEnable": "1", "HTTPProxy": "127.0.0.1", "HTTPPort": String(port),
     "HTTPSEnable": "1", "HTTPSProxy": "127.0.0.1", "HTTPSPort": String(port),
     "SOCKSEnable": "1", "SOCKSProxy": "127.0.0.1", "SOCKSPort": String(port)]
  }

  private static func put(_ key: String, _ value: String?, into options: inout [String: Any]) {
    guard let value else { options.removeValue(forKey: key); return }
    if key.hasSuffix("Port") || key.hasSuffix("Enable") {
      options[key] = Int(value)
    } else {
      options[key] = value
    }
  }

  static func enable(_ options: inout [String: Any], wasEnabled: Bool, port: Int, exceptions: [String]) -> ProxyBackup {
    let applied = expected(port: port)
    let original = applied.keys.reduce(into: [String: String]()) { result, key in
      result[key] = options[key].map { String(describing: $0) }
    }
    let backup = ProxyBackup(applied: applied, original: original, protocolEnabled: wasEnabled,
                             originalExceptions: options["ExceptionsList"] as? [String],
                             appliedExceptions: exceptions.isEmpty ? nil : exceptions)
    for (key, value) in applied { put(key, value, into: &options) }
    if !exceptions.isEmpty { options["ExceptionsList"] = exceptions }
    return backup
  }

  // Another app or the user may have changed a proxy since enable. Restore
  // a protocol's host, port and switch only while we still own all three.
  static func restore(_ options: inout [String: Any], backup: ProxyBackup) -> Bool {
    var fullyOwned = true
    for keys in [["HTTPEnable", "HTTPProxy", "HTTPPort"], ["HTTPSEnable", "HTTPSProxy", "HTTPSPort"],
                 ["SOCKSEnable", "SOCKSProxy", "SOCKSPort"], ["ProxyAutoConfigEnable"], ["ProxyAutoDiscoveryEnable"]] {
      guard keys.allSatisfy({ backup.applied[$0] != nil }) else { continue }
      if keys.allSatisfy({ options[$0].map { String(describing: $0) } == backup.applied[$0] }) {
        for key in keys { put(key, backup.original[key], into: &options) }
      } else {
        fullyOwned = false
      }
    }
    if let appliedExceptions = backup.appliedExceptions {
      if options["ExceptionsList"] as? [String] == appliedExceptions {
        options["ExceptionsList"] = backup.originalExceptions
      } else {
        fullyOwned = false
      }
    }
    return fullyOwned && !backup.protocolEnabled
  }

  public static func withLock<T>(authorization: AuthorizationRef?, perform: (SCPreferences) throws -> T) throws -> T {
    let prefs: SCPreferences?
    if let authorization {
      prefs = SCPreferencesCreateWithAuthorization(nil, "Open Surge" as CFString, nil, authorization)
    } else {
      prefs = SCPreferencesCreate(nil, "Open Surge" as CFString, nil)
    }
    guard let prefs, SCPreferencesLock(prefs, false) else {
      throw ProxyPreferenceError(String(cString: SCErrorString(SCError())))
    }
    defer { SCPreferencesUnlock(prefs) }
    return try perform(prefs)
  }

  public static func update(_ on: Bool, port: Int, exceptions: [String], restoring saved: [String: ProxyBackup],
                            in prefs: SCPreferences) throws -> [String: ProxyBackup] {
    let services: [SCNetworkService]?
    if on {
      guard let current = SCNetworkSetCopyCurrent(prefs) else { throw ProxyPreferenceError("No active network location.") }
      services = SCNetworkSetCopyServices(current) as? [SCNetworkService]
    } else {
      services = SCNetworkServiceCopyAll(prefs) as? [SCNetworkService]
    }
    guard let services else { throw ProxyPreferenceError("Could not read network services.") }
    var backups = saved
    for service in services {
      guard let id = SCNetworkServiceGetServiceID(service) as String?,
            let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies) else { continue }
      var options = SCNetworkProtocolGetConfiguration(proto) as? [String: Any] ?? [:]
      if on {
        guard SCNetworkServiceGetEnabled(service) else { continue }
        backups[id] = enable(&options, wasEnabled: SCNetworkProtocolGetEnabled(proto), port: port, exceptions: exceptions)
        guard SCNetworkProtocolSetEnabled(proto, true) else { throw ProxyPreferenceError("Could not enable proxy settings.") }
      } else if let backup = backups[id] {
        if restore(&options, backup: backup) && !SCNetworkProtocolSetEnabled(proto, false) {
          throw ProxyPreferenceError("Could not restore the previous network protocol state.")
        }
      } else {
        continue
      }
      guard SCNetworkProtocolSetConfiguration(proto, options as CFDictionary) else {
        throw ProxyPreferenceError("Could not update network service settings.")
      }
    }
    guard !on || !backups.isEmpty else { throw ProxyPreferenceError("No configurable network service found.") }
    return backups
  }

  private static func ownership(_ prefs: SCPreferences) throws -> Ownership? {
    guard let value = SCPreferencesGetValue(prefs, ownershipKey) else { return nil }
    guard let data = value as? Data else { throw ProxyPreferenceError("Unrecognized system proxy backup.") }
    return try PropertyListDecoder().decode(Ownership.self, from: data)
  }

  public static func owned(by uid: uid_t) -> Bool {
    guard let prefs = SCPreferencesCreate(nil, "Open Surge" as CFString, nil),
          let owner = try? ownership(prefs) else { return false }
    return owner.uid == uid
  }

  public static func setManaged(_ on: Bool, port: Int, exceptions: [String], uid: uid_t) throws {
    try withLock(authorization: nil) { prefs in
      try setManaged(on, port: port, exceptions: exceptions, uid: uid, in: prefs)
    }
  }

  static func setManaged(_ on: Bool, port: Int, exceptions: [String], uid: uid_t, in prefs: SCPreferences,
                         commit: (SCPreferences) -> Bool = SCPreferencesCommitChanges,
                         apply: (SCPreferences) -> Bool = SCPreferencesApplyChanges) throws {
    guard (1...65535).contains(port), exceptions.count <= 4096,
          exceptions.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 1024 && !$0.contains("\0") }) else {
      throw ProxyPreferenceError("Invalid system proxy port or exceptions.")
    }
    let previous = try ownership(prefs)
    if let previous, previous.uid != uid {
      throw ProxyPreferenceError("Another user is managing the system proxy.")
    }
    if on && previous != nil {
      // The caller may have lost the reply after commit. Retain the first backup.
      guard apply(prefs) else { throw ProxyPreferenceError("Could not apply network settings.") }
      return
    }
    if !on && previous == nil { return }
    let backups = try update(on, port: port, exceptions: exceptions, restoring: previous?.services ?? [:], in: prefs)
    if on {
      let data = try PropertyListEncoder().encode(Ownership(uid: uid, services: backups))
      guard SCPreferencesSetValue(prefs, ownershipKey, data as CFData) else {
        throw ProxyPreferenceError("Could not preserve the original proxy settings.")
      }
    }
    guard commit(prefs), apply(prefs) else {
      throw ProxyPreferenceError("Could not commit and apply the network settings. Retry to restore the system proxy.")
    }
    if !on {
      // Keep the backup until both commit and publication succeeded.
      guard SCPreferencesRemoveValue(prefs, ownershipKey), commit(prefs) else {
        throw ProxyPreferenceError("Could not finish restoring the system proxy.")
      }
    }
  }
}
