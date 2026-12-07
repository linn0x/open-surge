import CryptoKit
import Foundation

struct ScriptPanelCache: Codable {
  var content: [String: [String: String]]
  var updated: [String: Date]

  static func file(directory: URL, profile: String, definitions: [String: [String: String]]) -> URL
  {
    let data =
      (try? JSONSerialization.data(withJSONObject: definitions, options: .sortedKeys)) ?? Data()
    let hash = SHA256.hash(data: Data(profile.utf8) + Data([0]) + data)
    let key = hash.compactMap { String(format: "%02x", $0) }.joined()
    return directory.appendingPathComponent(".panel-cache").appendingPathComponent(key + ".json")
  }

  static func load(_ file: URL) -> Self {
    guard let data = try? Data(contentsOf: file),
      let cache = try? JSONDecoder().decode(Self.self, from: data)
    else {
      return Self(content: [:], updated: [:])
    }
    return cache
  }

  func write(_ file: URL) throws {
    try FileManager.default.createDirectory(
      at: file.deletingLastPathComponent(), withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700])
    try JSONEncoder().encode(self).write(to: file, options: .atomic)
  }
}
