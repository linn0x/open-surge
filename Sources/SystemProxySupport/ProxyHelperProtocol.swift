import Foundation
import Security

@objc public protocol ProxyHelperProtocol {
  func setEnabled(_ on: Bool, port: Int, exceptions: Data, reply: @escaping (String?) -> Void)
}

public enum ProxyHelperIdentity {
  public static let service = "net.opensurge.mac.system-proxy-helper"
  public static let host = "net.opensurge.mac"
  public static let plist = service + ".plist"

  public static func requirement(for identifier: String) throws -> String {
    var code: SecCode?
    var staticCode: SecStaticCode?
    var info: CFDictionary?
    guard [service, host].contains(identifier), SecCodeCopySelf([], &code) == errSecSuccess, let code,
          SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
          SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
          let team = (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String,
          team.utf8.count == 10, team.utf8.allSatisfy({ (65...90).contains($0) || (48...57).contains($0) }) else {
      throw ProxyPreferenceError("The network settings helper requires a Developer ID signed build.")
    }
    return "anchor apple generic and identifier \"\(identifier)\" and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"\(team)\" and !(entitlement[\"com.apple.security.get-task-allow\"] exists)"
  }
}
