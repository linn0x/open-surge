import SwiftUI

struct HTTPRecord: Identifiable {
  let id = UUID(), time = Date()
  let method, url, status, details: String
}
extension Engine {
  var debugBinary: URL {
    helperDirectory.appendingPathComponent("debug-proxy")
  }
  func startDebugger() async {
    guard !busy, !debugStarting, debugTask == nil else { return }
    await beginDebugger()
  }
  func restartDebugger() async {
    stopDebugger()
    await beginDebugger()
  }
  private func beginDebugger() async {
    guard !debugStarting, debugTask == nil else { return }
    debugStarting = true
    if !running && !busy { await start() }
    guard running else {
      debugStarting = false
      return
    }
    let child = Process()
    let input = Pipe()
    let output = Pipe()
    let port = self.port == 65535 ? self.port - 1 : self.port + 1
    let reservation = UUID().uuidString
    debugListenerID = reservation
    do {
      _ = try await api("/debug-listener/" + reservation, method: "PUT", body: ["port": port])
      guard running, debugListenerID == reservation else {
        _ = try? await api("/debug-listener/" + reservation, method: "DELETE")
        return
      }
    } catch {
      if debugListenerID == reservation { stopDebugger(); self.error = error.localizedDescription }
      return
    }
    let config = profile.debugSettings.merging([
      "Upstream": self.port, "Port": port, "Directory": folder.path, "Capture": true,
      "SkipVerify": profile.mitmSkipServerCertVerify,
    ]) { _, new in new }
    child.executableURL = debugBinary
    child.standardInput = input
    child.standardOutput = output
    output.fileHandleForReading.readabilityHandler = { [weak self, weak child] stream in
      let data = stream.availableData
      if data.isEmpty {
        stream.readabilityHandler = nil
        return
      }
      Task { @MainActor in
        guard let self, let child, self.debugTask === child else { return }
        self.readDebugger(data)
      }
    }
    child.terminationHandler = { [weak self] child in
      Task { @MainActor in
        guard let self, self.debugTask === child else { return }
        self.releaseDebugListener()
        self.debugTask = nil
        self.debugInput = nil
        self.debugPort = nil
        self.debugStarting = false
        if child.terminationStatus != 0 && self.error == nil {
          self.error =
            "The HTTP debug listener could not start on port \(port). Check the port and rewrite expressions."
        }
      }
    }
    do {
      var line = try JSONSerialization.data(withJSONObject: config)
      line.append(10)
      try child.run()
      debugTask = child
      debugInput = input
      debugBytes = Data()
      try input.fileHandleForWriting.write(contentsOf: line)
    } catch {
      stopDebugger()
      self.error = error.localizedDescription
    }
  }
  private func readDebugger(_ data: Data) {
    debugBytes.append(data)
    while let newline = debugBytes.firstIndex(of: 10) {
      let object =
        (try? JSONSerialization.jsonObject(with: debugBytes[..<newline])) as? [String: Any] ?? [:]
      debugBytes.removeSubrange(...newline)
      switch object["Kind"] as? String {
      case "ready":
        debugPort = object["Port"] as? Int
        debugStarting = false
      case "error": error = object["Details"] as? String
      case "request":
        live.transactions.insert(
          HTTPRecord(
            method: object["Method"] as? String ?? "", url: object["URL"] as? String ?? "",
            status: object["Status"] as? String ?? "", details: object["Details"] as? String ?? ""),
          at: 0)
        if live.transactions.count > 250 { live.transactions.removeLast() }
      default: break
      }
    }
  }
  private func releaseDebugListener() {
    guard let id = debugListenerID else { return }
    debugListenerID = nil
    if running { Task { _ = try? await api("/debug-listener/" + id, method: "DELETE") } }
  }
  func stopDebugger() {
    try? debugInput?.fileHandleForWriting.close()
    if let child = debugTask, child.isRunning { child.waitUntilExit() }
    releaseDebugListener()
    debugTask = nil
    debugInput = nil
    debugPort = nil
    debugStarting = false
  }
  func exportCA() throws {
    let panel = NSSavePanel()
    panel.nameFieldStringValue = "Open Surge Local Debug CA.cer"
    guard panel.runModal() == .OK, let destination = panel.url else { return }
    try FileManager.default.createDirectory(
      at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let child = Process()
    let output = Pipe()
    child.executableURL = debugBinary
    child.arguments = ["--export-ca", folder.path]
    child.standardOutput = output
    try child.run()
    let publicCert = output.fileHandleForReading.readDataToEndOfFile()
    child.waitUntilExit()
    guard child.terminationStatus == 0,
      publicCert.starts(with: Data("-----BEGIN CERTIFICATE-----".utf8))
    else {
      throw AppError("Could not export the public CA certificate.")
    }
    try publicCert.write(to: destination, options: .atomic)
  }
  func exportHAR(records: [HTTPRecord]) throws {
    let panel = NSSavePanel()
    panel.nameFieldStringValue = "Open Surge Capture.har"
    guard panel.runModal() == .OK, let destination = panel.url else { return }
    let data = try Self.harData(records: records)
    try data.write(to: destination, options: .atomic)
  }
  static func harData(records: [HTTPRecord]) throws -> Data {
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.4"
    let entries: [[String: Any]] = records.reversed().map { record in
      let sections = record.details.components(separatedBy: "\n\n")
      let headerLines = sections.first?.components(separatedBy: "\n") ?? []
      var headers: [[String: String]] = []
      var mimeType = ""
      var redirectURL = ""
      for line in headerLines where !line.isEmpty {
        if let colon = line.firstIndex(of: ":") {
          let name = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
          let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
          headers.append(["name": name, "value": value])
          if name.caseInsensitiveCompare("Content-Type") == .orderedSame { mimeType = value }
          if name.caseInsensitiveCompare("Location") == .orderedSame { redirectURL = value }
        }
      }
      let bodyText = sections.count > 1 ? sections.dropFirst().joined(separator: "\n\n") : ""
      let queryString: [[String: String]] = (URLComponents(string: record.url)?.queryItems ?? []).map {
        ["name": $0.name, "value": $0.value ?? ""]
      }
      let statusCode = Int(record.status) ?? 0
      let statusText = statusCode > 0 ? HTTPURLResponse.localizedString(forStatusCode: statusCode) : ""
      var content: [String: Any] = [
        "size": bodyText.utf8.count,
        "mimeType": mimeType,
      ]
      if !bodyText.isEmpty { content["text"] = bodyText }
      return [
        "startedDateTime": formatter.string(from: record.time),
        "time": 0,
        "request": [
          "method": record.method,
          "url": record.url,
          "httpVersion": "HTTP/1.1",
          "cookies": [] as [[String: Any]],
          "headers": [] as [[String: Any]],
          "queryString": queryString,
          "headersSize": -1,
          "bodySize": -1,
        ] as [String: Any],
        "response": [
          "status": statusCode,
          "statusText": statusText,
          "httpVersion": "HTTP/1.1",
          "cookies": [] as [[String: Any]],
          "headers": headers,
          "content": content,
          "redirectURL": redirectURL,
          "headersSize": -1,
          "bodySize": bodyText.utf8.count,
        ] as [String: Any],
        "cache": [:] as [String: Any],
        "timings": ["send": 0, "wait": 0, "receive": 0],
      ]
    }
    let root: [String: Any] = [
      "log": [
        "version": "1.2",
        "creator": ["name": "Open Surge", "version": version],
        "entries": entries,
      ] as [String: Any]
    ]
    return try JSONSerialization.data(
      withJSONObject: root, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
  }
}
struct DebugSwitch: View {
  @ObservedObject var engine: Engine
  var body: some View {
    VStack(alignment: .leading, spacing: 8) {
      Toggle(
        "HTTP Debug Proxy",
        isOn: Binding(
          get: { engine.debugPort != nil },
          set: { on in
            if on { Task { await engine.startDebugger() } } else { engine.stopDebugger() }
          })
      ).toggleStyle(.switch).disabled(engine.busy || engine.debugStarting)
      if let port = engine.debugPort {
        Text(verbatim: "HTTP proxy   127.0.0.1:\(port)").textSelection(.enabled).font(
          .system(.caption, design: .monospaced))
      } else {
        Text("Start this listener and use its address in the client you want to debug.").font(
          .caption
        ).foregroundStyle(.secondary)
      }
    }
  }
}
