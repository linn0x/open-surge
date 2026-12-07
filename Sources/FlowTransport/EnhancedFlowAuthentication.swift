import CryptoKit
import Darwin
import Foundation

/// Process metadata attached by the transparent provider to one SOCKS association.
public struct EnhancedFlowAuthentication: Sendable {
  let key: SymmetricKey
  let identity: Data

  public init(token: String, sourceAppAuditToken: Data?, signingIdentifier: String) throws {
    guard UUID(uuidString: token) != nil else { throw FlowError("Invalid enhanced mode session.") }
    key = SymmetricKey(data: Data(token.utf8))
    func field(_ value: String?, limit: Int) -> Data {
      guard let value, value.utf8.count <= limit,
            !value.unicodeScalars.contains(where: { $0.properties.generalCategory == .control })
      else { return Data() }
      return Data(value.utf8)
    }
    let path = field(Self.executablePath(for: sourceAppAuditToken), limit: 4096)
    let signingID = field(signingIdentifier, limit: 1024)
    var frame = Data([1, UInt8(path.count >> 8), UInt8(truncatingIfNeeded: path.count),
                      UInt8(signingID.count >> 8), UInt8(truncatingIfNeeded: signingID.count)])
    frame.append(path)
    frame.append(signingID)
    identity = frame
  }

  init(dnsKey: Data) throws {
    guard dnsKey.count == 32 else { throw FlowError("Invalid DNS session key.") }
    key = SymmetricKey(data: dnsKey)
    identity = Data([1, 0, 0, 0, 0])
  }

  static func executablePath(for data: Data?) -> String? {
    guard let data, data.count == MemoryLayout<audit_token_t>.size else { return nil }
    var token = data.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
    // libproc checks the PID version in the full kernel token before returning a path.
    var path = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
    let length = Int(proc_pidpath_audittoken(&token, &path, UInt32(path.count)))
    guard length > 0, length <= path.count, path[0] == UInt8(ascii: "/") else { return nil }
    return String(bytes: path.prefix(length), encoding: .utf8)
  }
}
