import Foundation
import Security
import SystemConfiguration

@MainActor final class SystemProxy: ObservableObject {
  private struct Backup: Codable {
    let applied: [String: String]
    let original: [String: String]
    let protocolEnabled: Bool
    let originalExceptions: [String]?
    let appliedExceptions: [String]?
  }
  @Published private(set) var enabled: Bool
  private let key = "systemProxyBackup"
  init() { enabled = UserDefaults.standard.data(forKey: "systemProxyBackup") != nil }

  func set(_ on: Bool, port: Int, skipProxy: [String] = []) throws {
    if enabled == on { return }
    var auth: AuthorizationRef?
    guard AuthorizationCreate(nil, nil, [], &auth) == errAuthorizationSuccess, let auth else {
      throw AppError("Unable to authorize network preferences.")
    }
    defer { AuthorizationFree(auth, []) }
    guard
      let prefs = SCPreferencesCreateWithAuthorization(nil, "Open Surge" as CFString, nil, auth),
      SCPreferencesLock(prefs, true)
    else { throw AppError(String(cString: SCErrorString(SCError()))) }
    defer { SCPreferencesUnlock(prefs) }
    guard let current = SCNetworkSetCopyCurrent(prefs),
      let services = SCNetworkSetCopyServices(current) as? [SCNetworkService]
    else {
      throw AppError("No active network location.")
    }
    let expected = [
      "ProxyAutoConfigEnable": "0", "ProxyAutoDiscoveryEnable": "0",
      "HTTPEnable": "1", "HTTPProxy": "127.0.0.1", "HTTPPort": "\(port)",
      "HTTPSEnable": "1", "HTTPSProxy": "127.0.0.1", "HTTPSPort": "\(port)",
      "SOCKSEnable": "1", "SOCKSProxy": "127.0.0.1", "SOCKSPort": "\(port)",
    ]
    let saved: [String: Backup]
    if on {
      saved = [:]
    } else {
      guard let data = UserDefaults.standard.data(forKey: key) else {
        throw AppError("Missing proxy backup.")
      }
      saved = try JSONDecoder().decode([String: Backup].self, from: data)
    }
    var backup = saved
    let targetServices =
      on ? services : (SCNetworkServiceCopyAll(prefs) as? [SCNetworkService] ?? services)
    for service in targetServices {
      guard let id = SCNetworkServiceGetServiceID(service) as String?,
        let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies)
      else { continue }
      var options = SCNetworkProtocolGetConfiguration(proto) as? [String: Any] ?? [:]
      func string(_ k: String) -> String? { options[k].map { String(describing: $0) } }
      func put(_ k: String, _ value: String?) {
        guard let value else {
          options.removeValue(forKey: k)
          return
        }
        if k.hasSuffix("Port") || k.hasSuffix("Enable") {
          options[k] = Int(value)
        } else {
          options[k] = value
        }
      }
      if on {
        guard SCNetworkServiceGetEnabled(service) else { continue }
        let prior = expected.keys.reduce(into: [String: String]()) { $0[$1] = string($1) }
        let priorExceptions = options["ExceptionsList"] as? [String]
        let nextExceptions: [String]? = skipProxy.isEmpty ? nil : skipProxy
        backup[id] = Backup(
          applied: expected, original: prior, protocolEnabled: SCNetworkProtocolGetEnabled(proto),
          originalExceptions: priorExceptions, appliedExceptions: nextExceptions)
        for (k, v) in expected { put(k, v) }
        if let nextExceptions { options["ExceptionsList"] = nextExceptions }
        guard SCNetworkProtocolSetEnabled(proto, true) else {
          throw AppError("Could not enable proxy settings.")
        }
      } else if let previous = backup[id] {
        var fullyOwned = true
        for prefix in ["HTTP", "HTTPS", "SOCKS"] {
          let keys = [prefix + "Enable", prefix + "Proxy", prefix + "Port"]
          if keys.allSatisfy({ string($0) == previous.applied[$0] }) {
            keys.forEach { put($0, previous.original[$0]) }
          } else {
            fullyOwned = false
          }
        }
        for key in ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"]
        where previous.applied[key] != nil {
          if string(key) == previous.applied[key] {
            put(key, previous.original[key])
          } else {
            fullyOwned = false
          }
        }
        if let appliedExceptions = previous.appliedExceptions {
          if (options["ExceptionsList"] as? [String]) == appliedExceptions {
            if let orig = previous.originalExceptions {
              options["ExceptionsList"] = orig
            } else {
              options.removeValue(forKey: "ExceptionsList")
            }
          } else {
            fullyOwned = false
          }
        }
        if fullyOwned && !previous.protocolEnabled {
          guard SCNetworkProtocolSetEnabled(proto, false) else {
            throw AppError("Could not restore network settings.")
          }
        }
      } else {
        continue
      }
      guard SCNetworkProtocolSetConfiguration(proto, options as CFDictionary) else {
        throw AppError("Could not update network service settings.")
      }
    }
    guard !backup.isEmpty else { throw AppError("No configurable network service found.") }
    if on {
      UserDefaults.standard.set(try JSONEncoder().encode(backup), forKey: key)
      enabled = true
    }
    guard SCPreferencesCommitChanges(prefs) else {
      if on {
        UserDefaults.standard.removeObject(forKey: key)
        enabled = false
      }
      throw AppError("macOS declined the network preference change.")
    }
    guard SCPreferencesApplyChanges(prefs) else {
      throw AppError("Could not apply the network change. Use System Proxy to restore settings.")
    }
    if !on {
      UserDefaults.standard.removeObject(forKey: key)
      enabled = false
    }
  }
}
