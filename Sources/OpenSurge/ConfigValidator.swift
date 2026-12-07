import Foundation

enum ConfigValidator {
  static func checkProfile(at source: URL, applicationDirectory: URL, helperDirectory: URL? = nil) throws -> Profile {
    let document = try ModuleCatalog.validationDocument(file: source, applicationDirectory: applicationDirectory)
    let profile = try document.parsed()
    try checkProfile(profile, document: document, directory: source.deletingLastPathComponent(), helperDirectory: helperDirectory)
    return profile
  }

  static func checkProfile(_ profile: Profile, document: ProfileSource, directory: URL,
                           helperDirectory: URL? = nil) throws {
    let control = profile.httpAPI?.port ?? 19090
    let core = try profile.config(
      port: control == 16152 ? 16153 : 16152, controller: control,
      secret: profile.httpAPI?.key ?? UUID().uuidString, mode: "rule",
      profileDirectory: directory)
    guard let helpers = helperDirectory ?? Bundle.main.executableURL?.resolvingSymlinksInPath().deletingLastPathComponent() else {
      throw AppError("Cannot locate the Open Surge executable.")
    }
    do {
      try check(core: core, debug: JSONSerialization.data(withJSONObject: profile.debugSettings),
        coreBinary: helpers.appendingPathComponent("open-surge-core"),
        debugBinary: helpers.appendingPathComponent("debug-proxy"))
    } catch { throw document.validationError(error, profile: profile) }
  }

  static func run(_ data: Data, binary: URL, arguments: [String]) throws {
    let manager = FileManager.default
    let directory = manager.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try manager.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? manager.removeItem(at: directory) }
    let file = directory.appendingPathComponent("config.json")
    try data.write(to: file)
    let validator = Process()
    let output = Pipe()
    validator.executableURL = binary
    validator.arguments = arguments + [file.path]
    validator.standardOutput = output
    validator.standardError = output
    try validator.run()
    let message = output.fileHandleForReading.readDataToEndOfFile()
    validator.waitUntilExit()
    guard validator.terminationStatus == 0 else {
      throw AppError(String(decoding: message, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
    }
  }

  static func check(core: Data, debug: Data, coreBinary: URL, debugBinary: URL) throws {
    try run(debug, binary: debugBinary, arguments: ["--check"])
    try run(core, binary: coreBinary, arguments: ["-t", "-f"])
  }
}
