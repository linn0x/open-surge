import Observation
import UserNotifications
import AppKit
import Darwin
import Foundation
import Network

struct Connection: Identifiable {
  let id, host, endpointHost, process, source, policy, rule, network: String
  let start, end, status, failure, sourcePort, destinationIP, inboundType: String
  let upload, download: Int64
  init(_ json: [String: Any]) {
    let m = json["metadata"] as? [String: Any] ?? [:]
    id = json["id"] as? String ?? ""
    let domain = m["host"] as? String ?? ""
    let address = domain.isEmpty ? (m["destinationIP"] as? String ?? "") : domain
    endpointHost = address.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
    host = address + ":" + (m["destinationPort"] as? String ?? "")
    start = json["start"] as? String ?? ""
    end = json["end"] as? String ?? ""
    status = json["status"] as? String ?? ""
    failure = json["error"] as? String ?? ""
    sourcePort = m["sourcePort"] as? String ?? ""
    destinationIP = m["destinationIP"] as? String ?? ""
    inboundType = m["type"] as? String ?? ""
    source = m["sourceIP"] as? String ?? ""
    process = m["process"] as? String ?? ""
    policy = (json["chains"] as? [String] ?? []).joined(separator: " ← ")
    rule = [json["rule"], json["rulePayload"]].compactMap { $0 as? String }.filter { !$0.isEmpty }
      .joined(separator: " ")
    network = m["network"] as? String ?? ""
    upload = json["upload"] as? Int64 ?? 0
    download = json["download"] as? Int64 ?? 0
  }
}
struct Entry: Identifiable {
  let id = UUID()
  let time = Date()
  let text: String
}
func sizeText(_ n: Int64) -> String {
  let formatter = ByteCountFormatter()
  formatter.countStyle = .decimal
  formatter.zeroPadsFractionDigits = false
  return n == 0 ? "0 B" : formatter.string(fromByteCount: n)
}

private struct ControllerRejection: LocalizedError {
  let errorDescription: String?
}
// SwiftUI observes individual high-frequency values only where they are displayed.
@MainActor @Observable final class LiveActivity {
  var entries: [Entry] = []
  var captures: [Entry] = []
  var connections: [Connection] = []
  var hits: [Int: Int] = [:]
  var upload: Int64 = 0
  var download: Int64 = 0
  var upHistory: [Int64] = []
  var downHistory: [Int64] = []
  var traffic: TrafficHistory
  var transactions: [HTTPRecord] = []

  init(folder: URL) { traffic = TrafficHistory(folder: folder) }
}

enum UDPProtection: String, CaseIterable {
  case rules, strict, guarded

  var title: String {
    switch self {
    case .rules: return "Follow rules"
    case .strict: return "Block UDP/443"
    case .guarded: return "Prevent direct fallback"
    }
  }
  var detail: String {
    switch self {
    case .rules: return "Use the Block QUIC module below to reject recognized QUIC in rule mode."
    case .strict: return "Reject UDP/443 for every destination and mode, including ordinary UDP."
    case .guarded: return "Allow direct UDP only via an explicit non-final DIRECT rule. If the core exits unexpectedly, Enhanced Mode stays connected and blocks captured traffic until you turn it off."
    }
  }
}

@MainActor final class Engine: ObservableObject {
  let routeAuthorization = SystemRouteAuthorization()
  let enhanced = EnhancedModeController()
  let live: LiveActivity
  @Published var running = false
  @Published private(set) var udpProtection: UDPProtection = .rules
  private var pendingUDP: (id: String, value: String, reply: AsyncStream<Bool>.Continuation)?

  func receiveUDPResult(id: String, value: String, ok: Bool) {
    guard let pendingUDP, pendingUDP.id == id, pendingUDP.value == value else { return }
    pendingUDP.reply.yield(ok)
    pendingUDP.reply.finish()
  }

  private func applyUDPToCore(_ value: UDPProtection) async throws {
    guard let pipe = lifePipe?.fileHandleForWriting else { throw AppError("Engine unavailable.") }
    let id = UUID().uuidString
    let bytes = try JSONEncoder().encode(["id": id, "udpProtection": value.rawValue]) + Data([10])
    let (results, reply) = AsyncStream<Bool>.makeStream()
    pendingUDP = (id, value.rawValue, reply)
    defer { pendingUDP = nil; reply.finish() }
    moduleReplies.async {
      do { try pipe.write(contentsOf: bytes) } catch { reply.finish() }
    }
    let timer = Task {
      try await Task.sleep(for: .seconds(5))
      reply.finish()
    }
    defer { timer.cancel() }
    for await ok in results where ok { return }
    throw AppError("The engine did not confirm the UDP protection change.")
  }

  func setUDPProtection(_ value: UDPProtection) async throws {
    guard value != udpProtection else { return }
    guard !busy, !enhanced.busy, running || !enhanced.active else {
      throw AppError("Wait for the engine and Enhanced Mode to finish changing state.")
    }
    let previous = udpProtection
    let session = generation
    busy = true
    defer { busy = false }
    if running {
      let changeGuard = (value == .guarded) != (previous == .guarded)
      var sent = false
      do {
        if changeGuard { try await enhanced.updateGuard(value == .guarded) }
        try checkGeneration(session)
        sent = true
        try await applyUDPToCore(value)
        try checkGeneration(session)
      } catch {
        if session == generation {
          // A lost acknowledgement can follow a successful switch. The
          // ordered parent pipe makes a compensating command unambiguous.
          if changeGuard { try? await enhanced.updateGuard(previous == .guarded) }
          if sent && session == generation {
            do { try await applyUDPToCore(previous) }
            catch {
              if session == generation { stop(unexpected: true); onUnexpectedExit?() }
              throw AppError("The engine could not confirm UDP protection. Restart the engine.")
            }
          }
        }
        throw error
      }
    }
    defaults.set(value.rawValue, forKey: "udpProtection")
    udpProtection = value
  }
  @Published var busy = false
  @Published var error: String?
  @Published var status = "Engine stopped"
  @Published private(set) var profile: Profile
  @Published private(set) var source: String
  @Published private(set) var profileIncludes: [URL] = []
  @Published private(set) var profileName: String
  @Published private(set) var profileNames: [String]
  @Published private(set) var profileSources: [String: URL]
  @Published private(set) var modules = ModuleCatalog.initial
  private let subscriptionDownload: ((URL) async throws -> String)?
  private let subscriptions: ProfileSubscriptions
  private var resourceURLs: [URL] {
    Array(profileSources.values) + profileIncludes + modules.entries.compactMap(\.source)
  }
  private var subscriptionBodies: [String: String] = [:]
  @Published private(set) var updatingGeoIP = false
  private var geoIPTimer: Task<Void, Never>?
  private var subscriptionTimer: Task<Void, Never>?
  private var refreshSchedule = UUID()
  let profiles: ProfileStore
  @Published private(set) var port: Int
  @Published private(set) var mode: String
  @Published var captureEnabled = true
  @Published var automaticOverrides: [String: String] = [:]
  @Published var avoidedPolicies: Set<String> = []
  @Published var groupSelections: [String: String] = [:]
  @Published var policyLatencies: [String: String] = [:]
  @Published private(set) var profileWarnings: [String] = []
  @Published var network = "Offline"
  @Published var latency: Int?
  @Published var probing = false
  @Published var externalAddress = "—"
  @Published var lookingUpAddress = false
  var onWillStop: (() -> Void)?
  var onUnexpectedExit: (() -> Void)?
  var debugListenerID: String?
  @Published var debugPort: Int?
  @Published var debugStarting = false
  var debugTask: Process?
  var debugInput: Pipe?
  var debugBytes = Data()
  let folder: URL
  let helperDirectory: URL
  private let defaults: UserDefaults
  var coreProcessIdentifier: Int32? { task?.processIdentifier }
  private var task: Process?
  let moduleReplies = DispatchQueue(label: "net.opensurge.module-replies")
  func activeModuleSession(_ id: UUID) -> Bool { generation == id }
  private var lifePipe: Pipe?
  private var timer: Task<Void, Never>?
  private var generation = UUID()
  private var downloads: [String: UUID] = [:]
  private var controller = 0
  private var token = ""
  private(set) var enhancedFlowToken: String?
  private var noticeID = 0
  private var remainder = Data()
  private var lastSample: (Date, Int64, Int64)?
  private let pathMonitor = NWPathMonitor()
  private let session: URLSession

  init(
    profileDirectory: URL? = nil,
    helperDirectory: URL = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS"),
    defaults: UserDefaults = .standard,
    subscriptionDownload: ((URL) async throws -> String)? = nil
  ) {
    self.defaults = defaults
    self.subscriptionDownload = subscriptionDownload
    self.helperDirectory = helperDirectory
    let config = URLSessionConfiguration.ephemeral
    config.connectionProxyDictionary = ["HTTPEnable": 0, "HTTPSEnable": 0, "SOCKSEnable": 0]
    config.timeoutIntervalForRequest = 3
    session = URLSession(configuration: config)
    folder =
      profileDirectory
      ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
      .appendingPathComponent("Open Surge", isDirectory: true)
    live = LiveActivity(folder: folder)
    let store = ProfileStore(directory: folder)
    subscriptions = ProfileSubscriptions(folder: folder, binary: helperDirectory.appendingPathComponent("open-surge-core"), download: subscriptionDownload ?? RemoteProfile.downloadSubscription)
    profiles = store
    let selected = store.selected()
    profileName = selected
    let names = store.names()
    profileNames = names
    profileSources = store.remoteSources(for: names)
    let initial = (try? store.text(for: selected)) ?? Profile.initial
    do {
      let catalog = try ModuleCatalog.load(store.directory)
      modules = catalog
      let document = try catalog.apply(to: store.document(for: selected, contents: initial))
      let ready = try subscriptions.cached(document, root: store.url(for: selected), origin: store.remoteSource(for: selected))
      let parsed = ready.profile
      subscriptionBodies = ready.bodies
      profile = parsed
      profileWarnings = parsed.warnings
      source = document.text
      profileIncludes = document.includedFiles
    } catch {
      source = initial
      let fallback = try! Profile(Profile.initial)
      profile = fallback
      profileWarnings = fallback.warnings
      self.error = error.localizedDescription
    }
    udpProtection = UDPProtection(rawValue: defaults.string(forKey: "udpProtection") ?? "") ?? .rules
    let savedPort = defaults.integer(forKey: "proxyPort")
    port = (1...65535).contains(savedPort) ? savedPort : 16152
    mode = defaults.string(forKey: "outboundMode") ?? "rule"
    pathMonitor.pathUpdateHandler = { [weak self] path in
      let name =
        path.status != .satisfied
        ? "Offline"
        : path.usesInterfaceType(.wifi)
          ? "Wi-Fi" : path.usesInterfaceType(.wiredEthernet) ? "Ethernet" : "Connected"
      Task { @MainActor in
        guard let self else { return }
        self.network = name
        if self.running { _ = try? await self.api("/scripts/network-changed", method: "POST") }
      }
    }
    pathMonitor.start(queue: DispatchQueue(label: "net.opensurge.path"))
    scheduleSubscriptionRefresh()
  }

  var binary: URL { helperDirectory.appendingPathComponent("open-surge-core") }
  private func prepare() throws {
    try FileManager.default.createDirectory(
      at: folder, withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700])
  }
  private func save(_ data: Data, to name: String) throws {
    let file = folder.appendingPathComponent(name)
    try data.write(to: file, options: .atomic)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
  }
  private func availablePort(_ requested: Int) throws -> Int {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { throw AppError("Unable to open a local socket.") }
    defer { close(fd) }
    // Match the core listener so recently closed flows do not block a restart.
    var reuse: Int32 = 1
    guard setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout.size(ofValue: reuse))) == 0
    else { throw AppError("Unable to configure the local socket.") }
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    addr.sin_port = in_port_t(requested).bigEndian
    var length = socklen_t(MemoryLayout.size(ofValue: addr))
    let result = withUnsafeMutablePointer(to: &addr) { ptr in
      ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { p in
        guard bind(fd, p, length) == 0, listen(fd, 1) == 0 else { return -1 as Int32 }
        return getsockname(fd, p, &length)
      }
    }
    guard result == 0 else {
      throw AppError("Port \(requested) is unavailable. Change the port in More.")
    }
    return Int(UInt16(bigEndian: addr.sin_port))
  }
  func setPort(_ newPort: Int) throws {
    guard !running && !busy, (1024...65535).contains(newPort) else {
      throw AppError("Stop the engine and choose a port from 1024 to 65535.")
    }
    _ = try availablePort(newPort)
    port = newPort
    defaults.set(port, forKey: "proxyPort")
  }
  func api(_ path: String, method: String = "GET", body: [String: Any]? = nil,
           timeout: TimeInterval? = nil) async throws
    -> [String: Any]
  {
    try await request(path, method: method, body: body, timeout: timeout) { $0 }
  }

  private func request<T>(_ path: String, method: String = "GET", body: [String: Any]? = nil,
                          timeout: TimeInterval? = nil, decode: @Sendable ([String: Any]) throws -> T) async throws -> T {
    guard let url = URL(string: "http://127.0.0.1:\(controller)" + path) else {
      throw AppError("Invalid API path.")
    }
    let generation = self.generation
    var req = URLRequest(url: url)
    if path == "/v1/modules" || path == "/modules/update" { req.timeoutInterval = 125 }
    if path=="/scripts/run" || path.hasPrefix("/v1/scripting/") { req.timeoutInterval = 65 }
    if let timeout { req.timeoutInterval = timeout }
    req.httpMethod = method
    req.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
    if let body {
      req.setValue("application/json", forHTTPHeaderField: "Content-Type")
      req.httpBody = try JSONSerialization.data(withJSONObject: body)
    }
    let (data, response) = try await session.data(for: req)
    let result = try await Self.decodeResponse(data, response: response, decode: decode)
    try checkGeneration(generation)
    return result
  }

  nonisolated private static func decodeResponse<T>(_ data: Data, response: URLResponse,
                                                    decode: @Sendable ([String: Any]) throws -> T) async throws -> T {
    try Task.checkCancellation()
    let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
    guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
      let message = object["message"] as? String ?? "The engine rejected the request."
      if let status = (response as? HTTPURLResponse)?.statusCode, (400..<500).contains(status) {
        throw ControllerRejection(errorDescription: message)
      }
      throw AppError(message)
    }
    return try decode(object)
  }
  private func checkGeneration(_ expected: UUID) throws {
    guard generation == expected else {
      throw AppError("The engine session changed. Retry the operation.")
    }
  }

  func recentHistory(after cursor: String) async throws -> (cursor: String, rows: [Connection]?) {
    let encoded = cursor.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? ""
    return try await request("/history?cursor=" + encoded) { info in
      let next = info["cursor"] as? String ?? ""
      if !cursor.isEmpty, next == cursor, info["unchanged"] as? Bool == true {
        return (next, nil)
      }
      guard let rows = info["connections"] as? [[String: Any]] else {
        throw AppError("Invalid connection history response.")
      }
      return (next, rows.map(Connection.init))
    }
  }
  private func invalidateSession() {
    pendingUDP?.reply.finish()
    generation = UUID()
    downloads.removeAll()
  }
  private func validatedSubscriptions(_ document: ProfileSource, name: String, force: Bool, active: Bool) async throws -> (PreparedPolicies, Data) {
    let root = try profiles.url(for: name)
    let origin = profiles.remoteSource(for: name)
    var attempted: PreparedPolicies?
    func validate(_ ready: PreparedPolicies) async throws -> Data {
      let debug = try JSONSerialization.data(withJSONObject: ready.profile.debugSettings)
      do { return try await validatedConfig(for: ready.profile, debug: debug, active: active) }
      catch { throw document.validationError(error, profile: ready.profile) }
    }
    do {
      let ready = try await subscriptions.prepare(document, root: root, origin: origin, force: force)
      attempted = ready
      return (ready, try await validate(ready))
    } catch {
      // A usable resource in isolation may be invalid in this group (for example,
      // its underlying proxy can form a cycle). Keep the last accepted snapshot.
      var previous = try subscriptions.cached(document, root: root, origin: origin)
      guard !previous.bodies.isEmpty, previous.profile.policyPaths.allSatisfy({ previous.bodies[$0.group] != nil }),
        attempted?.bodies != previous.bodies else { throw error }
      try Task.checkCancellation()
      previous.profile.warnings.append("The new policy subscription was invalid. The last saved nodes are still in use.")
      return (previous, try await validate(previous))
    }
  }

  func start() async {
    guard task == nil, !busy else { return }
    if enhanced.active && udpProtection == .guarded {
      error = "Turn off Enhanced Mode to release the traffic block, then enable it again to reconnect."
      return
    }
    invalidateSession()
    let generation = self.generation
    busy = true
    defer { busy = false }
    do {
      modules = try ModuleCatalog.load(profiles.directory)
      let file = try profiles.url(for: profileName)
      let raw = try profiles.text(for: profileName)
      var requiredUpdate: String?
      if let managed = ManagedSubscription(raw), managed.strict,
         let updated = try? file.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate,
         Date().timeIntervalSince(updated) >= Double(managed.interval) {
        requiredUpdate = try await downloadProfile(from: managed.url, download: subscriptionDownload)
        try checkGeneration(generation)
      }
      let document = try modules.apply(to: profiles.document(for: profileName, contents: requiredUpdate))
      let resources: PreparedPolicies
      if try document.parsed().policyPaths.isEmpty && requiredUpdate == nil {
        resources = try subscriptions.cached(document, root: profiles.url(for: profileName), origin: profiles.remoteSource(for: profileName))
      } else {
        (resources, _) = try await validatedSubscriptions(document, name: profileName, force: false, active: false)
        try checkGeneration(generation)
        try await subscriptions.store.commit(resources.candidates)
      }
      try checkGeneration(generation)
      if let requiredUpdate { try profiles.save(requiredUpdate, named: profileName) }
      profile = resources.profile
      subscriptionBodies = resources.bodies
      profileWarnings = profile.warnings
      source = document.text
      profileIncludes = document.includedFiles
      try prepare()
      _ = try availablePort(port)
      controller = try availablePort(profile.httpAPI?.port ?? 0)
      token = profile.httpAPI?.key ?? UUID().uuidString
      guard controller != port else { throw AppError("Choose separate ports for the API and the proxy.") }
      try save(
        try profile.config(port: port, controller: controller, secret: token, mode: mode,
                           profileDirectory: profiles.directory, resourceURLs: resourceURLs),
        to: "engine.json")
      guard FileManager.default.isExecutableFile(atPath: binary.path) else {
        throw AppError("Build and run the bundled Open Surge.app.")
      }
      let child = Process()
      let output = Pipe()
      let lifetime = Pipe()
      // EOF on the parent pipe also shuts down the core if the UI crashes.
      child.executableURL = binary
      let protectionOptions = udpProtection == .rules ? [] : ["-udp-protection", udpProtection.rawValue]
      child.arguments = protectionOptions + ["-parent-stdin", "-enhanced-flow-token-stdin", "-module-bridge", "-d", folder.path, "-f",
                         folder.appendingPathComponent("engine.json").path]
      let modulePipe = Pipe()
      let moduleFrames = ModuleFrames()
      child.standardOutput = modulePipe
      modulePipe.fileHandleForReading.readabilityHandler = { [weak self, weak child] reader in
        let data = reader.availableData
        if data.isEmpty { reader.readabilityHandler = nil; return }
        for packet in moduleFrames.consume(data) {
          Task { @MainActor in
            guard let self, let child, self.task === child else { return }
            await self.respondToModuleCommand(packet, pipe: lifetime.fileHandleForWriting, session: generation)
          }
        }
      }
      child.standardError = output
      child.standardInput = lifetime
      let stream = output.fileHandleForReading
      stream.readabilityHandler = { [weak self, weak child] handle in
        let data = handle.availableData
        if data.isEmpty {
          handle.readabilityHandler = nil
          return
        }
        Task { @MainActor in
          if let child, self?.task === child { self?.readLog(data) }
        }
      }
      child.terminationHandler = { [weak self] child in
        Task { @MainActor in
          if self?.task === child {
            self?.stop(unexpected: true)
            self?.onUnexpectedExit?()
            self?.status = "Engine exited (\(child.terminationStatus))"
          }
        }
      }
      try child.run()
      task = child
      lifePipe = lifetime
      let flowToken = UUID().uuidString
      // The core consumes this fixed-length preamble before reading bridge replies.
      try lifetime.fileHandleForWriting.write(contentsOf: Data(flowToken.utf8))
      enhancedFlowToken = flowToken
      remainder.removeAll()
      noticeID = 0
      var ready = false
      for _ in 0..<50 {
        if (try? await api("/version")) != nil {
          ready = true
          break
        }
        guard child.isRunning else { break }
        try await Task.sleep(nanoseconds: 100_000_000)
      }
      guard ready, task === child else {
        throw AppError("Engine did not start. See More → Event Log.")
      }
      lastSample = (Date(), 0, 0)
      running = true
      scheduleGeoIPRefresh()
      scheduleSubscriptionRefresh()
      status = "HTTP & SOCKS5 on 127.0.0.1:\(port)"
      await loadGroups()
      try checkGeneration(generation)
      Task { @MainActor [weak self] in
        guard let self, self.running, self.generation == generation else { return }
        async let p: Void = self.probe(reportError: false)
        async let a: Void = self.lookupExternalAddress(reportError: false)
        _ = await (p, a)
      }
      timer = Task { [weak self] in
        while !Task.isCancelled {
          await self?.sample()
          try? await Task.sleep(nanoseconds: 750_000_000)
        }
      }
    } catch {
      stop(unexpected: true)
      self.error = error.localizedDescription
    }
  }

  func stop(unexpected: Bool = false) {
    geoIPTimer?.cancel()
    geoIPTimer = nil
    onWillStop?()
    routeAuthorization.cancelPrompt()
    if !unexpected || udpProtection != .guarded { enhanced.stop() }
    enhancedFlowToken = nil
    invalidateSession()
    stopDebugger()
    live.traffic.flush()
    timer?.cancel()
    timer = nil
    try? lifePipe?.fileHandleForWriting.close()
    lifePipe = nil
    if let child = task, child.isRunning { child.waitUntilExit() }
    task = nil
    running = false
    probing = false
    lookingUpAddress = false
    latency = nil
    externalAddress = "—"
    status = "Engine stopped"
    live.connections = []
    lastSample = nil
    live.upHistory = []
    live.downHistory = []
  }

  func refreshProfileNames() {
    profileNames = profiles.names()
    profileSources = profiles.remoteSources(for: profileNames)
  }

  func switchProfile(to name: String) async throws {
    let document = try profiles.document(for: name)
    try await applyProfile(document, named: name, persist: nil)
  }

  func createProfile(name: String, text: String, remoteSource: URL? = nil) async throws {
    guard !busy else { throw AppError("Engine operation in progress.") }
    let normalized = Profile.normalize(text)
    if remoteSource != nil || ManagedSubscription(normalized) != nil, ProfileSource.containsInclude(normalized) {
      throw AppError("A downloaded profile cannot include local files.")
    }
    let document = try ProfileSource(file: profiles.url(for: name), contents: normalized)
    _ = try document.parsed()
    try profiles.save(normalized, named: name, creating: true)
    do {
      try profiles.setRemoteSource(ManagedSubscription(normalized)?.url ?? remoteSource, for: name)
      try await switchProfile(to: name)
    } catch {
      if (try? profiles.text(for: name)) == normalized {
        try? FileManager.default.removeItem(at: profiles.url(for: name))
        try? profiles.setRemoteSource(nil, for: name)
      }
      refreshProfileNames()
      throw error
    }
  }

  func trashProfile(_ name: String) throws {
    guard !busy, name != profileName, name != ProfileStore.defaultName else {
      throw AppError("Select a different profile before removing this one.")
    }
    try FileManager.default.trashItem(at: profiles.url(for: name), resultingItemURL: nil)
    try profiles.setRemoteSource(nil, for: name)
    downloads[name] = nil
    refreshProfileNames()
  }

  func apply(_ input: String) async throws {
    guard profileIncludes.isEmpty else {
      throw AppError(
        "This profile uses detached sections. Use Edit Profile → Save as Snapshot to edit an independent copy."
      )
    }
    let raw: String
    if modules.entries.contains(where: \.enabled) {
      let base = try profiles.document(for: profileName)
      let effective = try modules.apply(to: base)
      guard effective.text == source else { throw AppError("A module changed. Reopen the profile.") }
      raw = try modules.baseEdit(input, base: base, effective: effective, file: profiles.url(for: profileName))
    } else { raw = Profile.normalize(input) }
    try await applyBaseProfile(raw)
  }

  func applyBaseProfile(_ raw: String) async throws {
    try await applyProfile(profiles.document(for: profileName, contents: raw), named: profileName, persist: raw)
  }

  func changeModules(_ next: ModuleCatalog, from original: ModuleCatalog) async throws {
    guard modules == original else { throw AppError("The module list changed. Reopen the editor.") }
    try await applyProfile(profiles.document(for: profileName), named: profileName, persist: nil, moduleCandidate: next)

  }

  private func applyProfile(_ base: ProfileSource, named name: String, persist: String?, moduleCandidate: ModuleCatalog? = nil, forceResources: Bool = false, onlyIfChanged: Bool = false)
    async throws
  {
    let document = try (moduleCandidate ?? modules).apply(to: base)
    let text = document.text
    guard !busy else { throw AppError("Engine operation in progress.") }
    busy = true
    defer { busy = false }
    try prepare()
    let generation = self.generation
    let (ready, config) = try await validatedSubscriptions(document, name: name, force: forceResources, active: running)
    try checkGeneration(generation)
    let candidate = ready.profile
    if onlyIfChanged && ready.bodies == subscriptionBodies && text == source {
      try await subscriptions.store.commit(ready.candidates)
      profileWarnings = candidate.warnings
      return
    }
    let debugConfig = try JSONSerialization.data(
      withJSONObject: candidate.debugSettings, options: .sortedKeys)
    let activeDebugConfig = try JSONSerialization.data(
      withJSONObject: profile.debugSettings, options: .sortedKeys)
    let needsDebugRestart = debugTask != nil && debugConfig != activeDebugConfig
    if running && candidate.httpAPI != profile.httpAPI {
      throw AppError("Stop the proxy before changing the HTTP API listener or its key.")
    }
    try checkGeneration(generation)
    do {
      if running {
        _ = try await api(
          "/configs?force=true", method: "PUT",
          body: ["payload": String(decoding: config, as: UTF8.self)])
        try checkGeneration(generation)
      }
      try await subscriptions.store.commit(ready.candidates)
      try checkGeneration(generation)
      // Editing an active file and selecting a different file are disjoint.
      // The native helper acknowledges the change before this atomic durable write.
      if let moduleCandidate {
        try moduleCandidate.save(profiles.directory)
      } else if let persist {
        try profiles.save(persist, named: name)
        downloads[name] = nil
      } else if profileName != name {
        try profiles.select(name)
      }
    } catch let error as ControllerRejection {
      // This controller returns 4xx before publishing its candidate configuration.
      throw error
    } catch {
      // A timeout may follow a successful server-side reload. Stopping the helper
      // makes the durable, previously selected configuration authoritative again.
      if running && self.generation == generation {
        stop(unexpected: true)
        onUnexpectedExit?()
      }
      throw error
    }
    if let moduleCandidate { modules = moduleCandidate }
    profileName = name
    refreshProfileNames()
    source = text
    profileIncludes = document.includedFiles
    profile = candidate
    subscriptionBodies = ready.bodies
    scheduleGeoIPRefresh()
    scheduleSubscriptionRefresh()
    profileWarnings = candidate.warnings
    policyLatencies = [:]
    live.hits = [:]
    if running { await loadGroups() }
    if needsDebugRestart { await restartDebugger() }
  }

  private func beginDownload(_ name: String) throws -> UUID {
    guard !busy else { throw AppError("Engine operation in progress.") }
    let id = UUID()
    downloads[name] = id
    return id
  }
  private func finishDownload(_ name: String, id: UUID) {
    if downloads[name] == id { downloads[name] = nil }
  }
  private func checkDownload(_ name: String, id: UUID) throws {
    guard downloads[name] == id else {
      throw AppError("The download was superseded. Refresh the profile again.")
    }
  }

  func importRemoteProfile(
    name: String, source: URL, download: ((URL) async throws -> String)? = nil
  ) async throws {
    let id = try beginDownload(name)
    defer { finishDownload(name, id: id) }
    let text = try await downloadProfile(from: source, download: download)
    try checkDownload(name, id: id)
    try await createProfile(name: name, text: text, remoteSource: source)
  }

  func refreshRemoteProfile(
    _ name: String, download: ((URL) async throws -> String)? = nil
  ) async throws {
    guard let remote = profiles.remoteSource(for: name) else {
      throw AppError("This profile has no download URL.")
    }
    let original = try profiles.text(for: name)
    let id = try beginDownload(name)
    defer { finishDownload(name, id: id) }
    let text = try await downloadProfile(from: remote, download: download)
    guard !ProfileSource.containsInclude(text) else {throw AppError("A downloaded profile cannot include local files.")}
    try checkDownload(name, id: id)
    guard !busy else { throw AppError("Engine operation in progress.") }
    guard profiles.remoteSource(for: name) == remote, try profiles.text(for: name) == original
    else {
      throw AppError("The profile changed during the download. Refresh it again.")
    }
    if name == profileName {
      try await applyProfile(profiles.document(for: name, contents: text), named: name, persist: text, forceResources: true)
    } else {
      busy = true
      defer { busy = false }
      let generation = self.generation
      let document = try modules.apply(to: profiles.document(for: name, contents: text))
      let (ready, _) = try await validatedSubscriptions(document, name: name, force: true, active: false)
      try checkGeneration(generation)
      try await subscriptions.store.commit(ready.candidates)
      try checkGeneration(generation)
      try profiles.save(text, named: name)
    }
  }

  private func downloadProfile(from url: URL, download: ((URL) async throws -> String)?) async throws -> String {
    func read(_ target: URL) async throws -> RemoteProfile.Document {
      if let download { return try await RemoteProfile.Document(text: download(target), url: target) }
      return try await RemoteProfile.subscriptionDocument(target)
    }
    let downloaded = try await read(url)
    let document = try RemoteProfile.Document(text: SubscriptionImport.unwrapped(downloaded.text), url: downloaded.url)
    let expanded = try await RemoteProfileIncludes.expand(document, requested: url, download: read)
    return try await importText(expanded)
  }

  func importText(_ raw: String) async throws -> String {
    let executable = binary
    return try await Task.detached { try SubscriptionImport.profile(raw, binary: executable) }.value
  }

  private func scheduleGeoIPRefresh() {
    geoIPTimer?.cancel()
    guard running, !profile.disableGeoIPUpdates, profile.mayUseCountryDatabase else { return }
    geoIPTimer = Task { @MainActor [weak self] in
      while !Task.isCancelled {
        var delay: UInt64 = 6 * 3600
        if let self {
          let database = GeoIPCountryDatabase(folder: self.folder, source: self.profile.geoIPSource)
          if database.isDue() {
            if self.busy || self.updatingGeoIP { delay = 2 }
            else {
              do { try await self.updateGeoIP() }
              catch { if !Task.isCancelled { self.readLog(Data(("GeoIP update: " + error.localizedDescription + "\n").utf8)) } }
            }
          }
        } else { return }
        do { try await Task.sleep(nanoseconds: delay * 1_000_000_000) } catch { return }
      }
    }
  }

  func updateGeoIP() async throws {
    guard !updatingGeoIP else { throw AppError("A GeoIP update is already running.") }
    let database = GeoIPCountryDatabase(folder: folder, source: profile.geoIPSource)
    let lock = try database.beginUpdate()
    defer { close(lock) }
    updatingGeoIP = true
    defer { updatingGeoIP = false }
    let session = generation, name = profileName, executable = binary
    let revision: Int?
    if running {
      let config = try await api("/configs")
      guard let currentRevision = config["revision"] as? Int else {
        throw AppError("The running core does not support GeoIP updates.")
      }
      revision = currentRevision
    } else { revision = nil }
    let candidate = try await Task.detached { try database.stage(binary: executable) }.value
    try Task.checkCancellation()
    try checkGeneration(session)
    guard profileName == name, profile.geoIPSource == database.customSource, !busy else {
      throw AppError("The profile changed during the GeoIP update. Retry the update.")
    }
    busy = true
    defer { busy = false }
    let updateCore = running && profile.mayUseCountryDatabase
    do {
      if updateCore, let revision {
        try await selectCountryDatabase(candidate, revision: revision, session: session)
        try checkGeneration(session)
      }
      try database.publish(candidate)
    } catch let error as ControllerRejection { throw error }
    catch {
      if updateCore && running && generation == session { stop(unexpected: true); onUnexpectedExit?() }
      throw error
    }
    readLog(Data("Country GeoIP database updated.\n".utf8))
  }

  private func selectCountryDatabase(_ file: URL, revision: Int, session: UUID) async throws {
    do {
      _ = try await api("/geoip/country", method: "PUT", body: ["path": file.path, "revision": revision],
                        timeout: 120)
    } catch let error as ControllerRejection { throw error }
    catch {
      try checkGeneration(session)
      // The core may have switched before its acknowledgment reached us.
      let observed = try await api("/configs")
      if observed["revision"] as? Int == revision + 1,
         observed["geoip-country-database"] as? String == file.path { return }
      if let newer = observed["revision"] as? Int, newer > revision {
        throw ControllerRejection(errorDescription: "The active configuration changed during the GeoIP update.")
      }
      throw error
    }
  }

  func refreshSubscriptions() async throws {
    try await applyProfile(profiles.document(for: profileName), named: profileName, persist: nil,
                          forceResources: true, onlyIfChanged: true)
  }

  private func scheduleSubscriptionRefresh() {
    subscriptionTimer?.cancel()
    let ticket = UUID()
    refreshSchedule = ticket
    let remote = profiles.remoteSource(for: profileName)
    let seconds = ManagedSubscription(source)?.interval ?? 86_400
    let resourceInterval = profile.policyPaths.filter { $0.updateInterval > 0 }.map(\.updateInterval).min()
    guard remote != nil || resourceInterval != nil else { return }
    let delay = min(remote == nil ? Int.max : seconds, resourceInterval ?? Int.max, Int(Int32.max))
    subscriptionTimer = Task { @MainActor [weak self] in
      do { try await Task.sleep(nanoseconds: UInt64(delay) * 1_000_000_000) } catch { return }
      guard let self, self.refreshSchedule == ticket else { return }
      if !self.busy {
        do {
          let path = try self.profiles.url(for: self.profileName)
          let updated = try path.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate ?? .distantPast
          if remote != nil && Date().timeIntervalSince(updated) >= Double(seconds) {
            try await self.refreshRemoteProfile(self.profileName)
          } else if resourceInterval != nil {
            try await self.applyProfile(self.profiles.document(for: self.profileName), named: self.profileName,
                                        persist: nil, onlyIfChanged: true)
          }
        } catch { self.readLog(Data(("Subscription refresh failed: " + error.localizedDescription + "\n").utf8)) }
      }
      if self.refreshSchedule == ticket { self.scheduleSubscriptionRefresh() }
    }
  }

  private func validatedConfig(for candidate: Profile, debug: Data, active: Bool) async throws -> Data {
    let validationPort = candidate.httpAPI?.port ?? 0
    let config = try candidate.config(
      port: port, controller: active ? controller : validationPort,
      secret: active ? token : (candidate.httpAPI?.key ?? UUID().uuidString), mode: mode,
      profileDirectory: profiles.directory, resourceURLs: resourceURLs)
    let coreExecutable = binary
    let debugExecutable = debugBinary
    try await Task.detached {
      try ConfigValidator.check(core: config, debug: debug, coreBinary: coreExecutable, debugBinary: debugExecutable)
    }.value
    return config
  }

  func setMode(_ value: String) async throws {
    if running { _ = try await api("/configs", method: "PATCH", body: ["mode": value]) }
    mode = value
    defaults.set(value, forKey: "outboundMode")
  }
  func select(group: String, policy: String) async throws {
    let name = group.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? ""
    _ = try await api("/proxies/" + name, method: "PUT", body: ["name": policy])
    await loadGroups()
  }
  func setAvoidance(_ member: String, avoided: Bool) async throws {
    _ = try await api("/v1/policies/avoided", method: "POST", body: ["policy_name": member, "avoided": avoided])
    await loadGroups()
  }
  func resetRuleCounters() {
    guard running else { live.hits = [:]; return }
    Task {
      do {
        _ = try await api("/rules/reset", method: "POST")
        live.hits = [:]
      } catch { self.error = error.localizedDescription }
    }
  }
  @MainActor func measurePolicyLatency(_ name: String) async throws -> Int {
    let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
    guard let encoded = name.addingPercentEncoding(withAllowedCharacters: allowed) else {
      throw AppError("Invalid policy name.")
    }
    let smart = profile.groups.first { $0["name"] as? String == name && $0["type"] as? String == "smart" }
    let budget = Profile.probeRequestBudget(members: smart?["proxies"] as? [String] ?? [name],
      policies: profile.policies, global: profile.testTimeout, group: smart != nil)
    let reply = try await api("/proxies/\(encoded)/delay", timeout: budget)
    guard let delay = reply["delay"] as? Int else { throw AppError("No latency measurement returned.") }
    return delay
  }
  @MainActor func testPolicy(_ name: String) async {
    guard running, name != "REJECT" else { return }
    let generation = self.generation
    policyLatencies[name] = "Testing…"
    do {
      let delay = try await measurePolicyLatency(name)
      guard self.generation == generation else { return }
      policyLatencies[name] = "\(delay) ms"
    } catch {
      if self.generation == generation {
        policyLatencies[name] = "Failed"
      }
    }
  }
  @MainActor func testGroupLatencies(_ name: String, members: [String]) async {
    guard running else { return }
    let generation = self.generation
    for member in members where member != "REJECT" {
      policyLatencies[member] = "Testing…"
    }
    do {
      let budget = Profile.probeRequestBudget(members: members, policies: profile.policies,
        global: profile.testTimeout, group: true)
      let result = try await api(
        "/v1/policy_groups/test", method: "POST", body: ["group_name": name],
        timeout: budget)
      guard self.generation == generation else { return }
      if let delays = result["delays"] as? [String: Int] {
        for member in members {
          if let ms = delays[member], ms >= 0 {
            policyLatencies[member] = "\(ms) ms"
          } else {
            policyLatencies[member] = "Failed"
          }
        }
      } else if let available = result["available"] as? [String] {
        let availableSet = Set(available)
        for member in members {
          policyLatencies[member] = availableSet.contains(member) ? "Available" : "Failed"
        }
      } else {
        throw AppError("Missing group test results.")
      }
    } catch {
      if self.generation == generation {
        for member in members where policyLatencies[member] == "Testing…" {
          policyLatencies[member] = "Failed"
        }
        self.error = error.localizedDescription
      }
    }
  }
  func loadGroups() async {
    guard let result = try? await api("/proxies"),
      let proxies = result["proxies"] as? [String: [String: Any]]
    else { return }
    let selections = proxies.compactMapValues { $0["now"] as? String }
    if selections != groupSelections { groupSelections = selections }
    let overrides: [String: String] = proxies.compactMapValues { fields in
      guard let name = fields["pinned"] as? String, !name.isEmpty else { return nil }
      return name
    }
    if overrides != automaticOverrides { automaticOverrides = overrides }
    let avoided = Set(proxies.keys.filter { proxies[$0]?["avoided"] as? Bool == true })
    if avoided != avoidedPolicies { avoidedPolicies = avoided }
  }
  private func sample() async {
    guard let (info, rows) = try? await request("/connections", decode: { response in
      var metadata = response
      let connections = metadata.removeValue(forKey: "connections") as? [[String: Any]] ?? []
      return (metadata, connections.map(Connection.init))
    }), running, !Task.isCancelled else { return }
    for item in info["scriptNotices"] as? [[String: Any]] ?? [] {
      guard let id = item["id"] as? Int, id > noticeID else { continue }
      noticeID = id
      let note = UNMutableNotificationContent()
      note.title = item["title"] as? String ?? "Open Surge"
      note.subtitle = item["subtitle"] as? String ?? ""
      note.body = item["body"] as? String ?? ""
      let request = UNNotificationRequest(identifier: UUID().uuidString, content: note, trigger: nil)
      Task {
        let center = UNUserNotificationCenter.current()
        if (try? await center.requestAuthorization(options: [.alert])) == true {
          try? await center.add(request)
        }
      }
    }
    if let current = info["mode"] as? String, mode != current {
      mode = current
      defaults.set(current, forKey: "outboundMode")
    }
    if let choices = info["selections"] as? [String: String], choices != groupSelections { groupSelections = choices }
    if !busy, let counts = info["ruleHits"] as? [Int] {
      let active = profile.rules.filter { $0.enabled }
      if active.count == counts.count {
        live.hits = Dictionary(uniqueKeysWithValues: zip(active, counts).map { ($0.0.id, $0.1) })
      }
    }
    live.connections = rows
    live.upload = info["uploadTotal"] as? Int64 ?? 0
    live.download = info["downloadTotal"] as? Int64 ?? 0
    let now = Date()
    if let (previous, u, d) = lastSample {
      live.traffic.record(up: max(0, live.upload - u), down: max(0, live.download - d), at: now)
      let dt = max(0.01, now.timeIntervalSince(previous))
      live.upHistory = Array((live.upHistory + [Int64(Double(max(0, live.upload - u)) / dt)]).suffix(60))
      live.downHistory = Array((live.downHistory + [Int64(Double(max(0, live.download - d)) / dt)]).suffix(60))
    }
    lastSample = (now, live.upload, live.download)
  }
  private func readLog(_ data: Data) {
    remainder.append(data)
    var newEntries: [Entry] = []
    var newCaptures: [Entry] = []
    while let newline = remainder.firstIndex(of: 10) {
      let line = String(decoding: remainder[..<newline], as: UTF8.self)
      remainder.removeSubrange(...newline)
      var message = line
      if let marker = line.range(of: "msg=\"") {
        message = String(line[marker.upperBound...])
        if message.last == "\"" { message.removeLast() }
      }
      let entry = Entry(text: message)
      newEntries.append(entry)
      if captureEnabled && (message.contains("[TCP]") || message.contains("[UDP]")) {
        newCaptures.append(entry)
      }
    }
    if !newEntries.isEmpty {
      live.entries.insert(contentsOf: newEntries.reversed(), at: 0)
      if live.entries.count > 600 { live.entries.removeLast(live.entries.count - 600) }
    }
    if !newCaptures.isEmpty {
      live.captures.insert(contentsOf: newCaptures.reversed(), at: 0)
      if live.captures.count > 500 { live.captures.removeLast(live.captures.count - 500) }
    }
  }
  func lookupExternalAddress(reportError: Bool = true) async {
    guard running, !lookingUpAddress else { return }
    let generation = self.generation
    lookingUpAddress = true
    defer { if self.generation == generation { lookingUpAddress = false } }
    let cfg = URLSessionConfiguration.ephemeral
    cfg.connectionProxyDictionary = [
      "HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": port,
      "HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": port,
    ]
    cfg.timeoutIntervalForRequest = 6
    let client = URLSession(configuration: cfg)
    defer { client.finishTasksAndInvalidate() }
    do {
      let (data, response) = try await client.data(
        from: URL(string: "https://www.cloudflare.com/cdn-cgi/trace")!)
      guard (response as? HTTPURLResponse)?.statusCode == 200,
        let address = String(decoding: data, as: UTF8.self)
          .split(separator: "\n").first(where: { $0.hasPrefix("ip=") })?.dropFirst(3)
      else { throw AppError("External IP lookup failed.") }
      if self.generation == generation { externalAddress = String(address) }
    } catch {
      if self.generation == generation && reportError { self.error = error.localizedDescription }
    }
  }
  func probe(reportError: Bool = true) async {
    guard running, !probing else { return }
    let generation = self.generation
    probing = true
    defer { if self.generation == generation { probing = false } }
    let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
    let rawURL = profile.internetTestURL.isEmpty
      ? "https://www.apple.com/library/test/success.html" : profile.internetTestURL
    let encodedURL = rawURL.addingPercentEncoding(withAllowedCharacters: allowed)
      ?? "https%3A%2F%2Fwww.apple.com%2Flibrary%2Ftest%2Fsuccess.html"
    do {
      let reply = try await api("/proxies/DIRECT/delay?timeout=2500&url=\(encodedURL)")
      latency = reply["delay"] as? Int
    } catch {
      guard self.generation == generation else { return }
      latency = nil
      if reportError { self.error = error.localizedDescription }
    }
  }
}
