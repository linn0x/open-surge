import FlowTransport
import Foundation
import Network
import NetworkExtension

private final class FlowSession {
  let flow: NEAppProxyFlow
  let relay: SOCKSFlow
  let ends = FlowCloseState()
  init(_ flow: NEAppProxyFlow, _ relay: SOCKSFlow) {
    self.flow = flow
    self.relay = relay
  }
  func endRead(_ error: Error? = nil) { ends.close(.read) { flow.closeReadWithError(error) } }
  func endWrite(_ error: Error? = nil) { ends.close(.write) { flow.closeWriteWithError(error) } }
  func close(_ error: Error? = nil) {
    ends.close(.relay) { relay.close() }
    endRead(error)
    endWrite(error)
  }
  func open() async throws {
    try await withCheckedThrowingContinuation { (reply: CheckedContinuation<Void, Error>) in
      do {
        try ends.beginOpen {
          flow.open(withLocalEndpoint: nil) { error in
            if let error { reply.resume(throwing: error) } else { reply.resume() }
          }
        }
      } catch { reply.resume(throwing: error) }
    }
  }
}

@objc(OpenSurgeTransparentProvider)
final class OpenSurgeTransparentProvider: NETransparentProxyProvider {
  private var port: UInt16 = 0
  private var flowToken: String?
  private var dnsLease: SOCKSFlow?
  private var leaseReady = false
  private var sessions: [ObjectIdentifier: FlowSession] = [:]
  private var accepting = false
  private var failClosed = false
  private var stopping = false
  private var pendingStops: [() -> Void] = []
  private var pendingStart: UUID?
  private let lock = NSLock()

  override func startProxy(
    options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void
  ) {
    guard let config = protocolConfiguration as? NETunnelProviderProtocol,
      let number = config.providerConfiguration?["proxyPort"] as? Int,
      let p = UInt16(exactly: number), p > 0
    else {
      completionHandler(FlowError("Invalid core proxy port."))
      return
    }
    guard let token = options?["enhancedFlowToken"] as? String, UUID(uuidString: token) != nil else {
      completionHandler(FlowError("Enable Enhanced Mode from the running Open Surge application."))
      return
    }
    lock.lock()
    guard !stopping, !accepting, pendingStart == nil else {
      lock.unlock()
      completionHandler(FlowError("Provider is already starting, active, or stopping."))
      return
    }
    let ticket = UUID()
    pendingStart = ticket
    failClosed = config.providerConfiguration?["failClosed"] as? Bool == true
    accepting = false
    lock.unlock()
    let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
    settings.includedNetworkRules = [
      NENetworkRule(
        remoteNetwork: nil, remotePrefix: 0, localNetwork: nil, localPrefix: 0, protocol: .any,
        direction: .outbound)
    ]
    settings.excludedNetworkRules = [("127.0.0.0", 8), ("::1", 128)].map { host, prefix in
      NENetworkRule(
        remoteNetwork: NWHostEndpoint(hostname: host, port: "0"), remotePrefix: prefix,
        localNetwork: nil, localPrefix: 0, protocol: .any, direction: .outbound)
    }
    setTunnelNetworkSettings(settings) { error in
      self.lock.lock()
      let current = self.pendingStart == ticket
      if current {
        self.pendingStart = nil
        self.port = p
        self.flowToken = error == nil ? token : nil
        self.accepting = error == nil
      }
      let lease = current && error == nil && config.providerConfiguration?["virtualDNS"] as? Bool == true
        ? try? SOCKSFlow(proxyPort: p) : nil
      if current {
        self.dnsLease = lease
        self.leaseReady = false
      }
      self.lock.unlock()
      if let lease {
        Task {
          do {
            try await lease.openDNSLease(token: token)
            self.setLeaseReady(lease, true)
            _ = try await lease.read()
          } catch {}
          self.setLeaseReady(lease, false)
          lease.close()
        }
      }
      completionHandler(current ? error : CancellationError())
    }
  }
  private func setLeaseReady(_ lease: SOCKSFlow, _ ready: Bool) {
    lock.lock()
    defer { lock.unlock() }
    if dnsLease === lease { leaseReady = ready }
  }

  override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
    lock.lock()
    let response: Data?
    if messageData == Data("virtual-dns".utf8) {
      response = Data([accepting && leaseReady ? 1 : 0])
    } else if accepting && (messageData == Data("guard-on".utf8) || messageData == Data("guard-off".utf8)) {
      failClosed = messageData == Data("guard-on".utf8)
      response = messageData
    } else {
      response = nil
    }
    lock.unlock()
    completionHandler?(response)
  }

  override func stopProxy(
    with reason: NEProviderStopReason, completionHandler: @escaping () -> Void
  ) {
    lock.lock()
    pendingStops.append(completionHandler)
    guard !stopping else {
      lock.unlock()
      return
    }
    pendingStart = nil
    stopping = true
    accepting = false
    flowToken = nil
    let lease = dnsLease
    dnsLease = nil
    leaseReady = false
    let active = Array(sessions.values)
    sessions.removeAll()
    lock.unlock()
    lease?.close()
    for session in active { session.close() }
    lock.lock()
    stopping = false
    let callbacks = pendingStops
    pendingStops.removeAll()
    lock.unlock()
    callbacks.forEach { $0() }
  }
  private func remove(_ flow: NEAppProxyFlow, _ session: FlowSession) {
    lock.lock()
    let key = ObjectIdentifier(flow)
    if sessions[key] === session { sessions.removeValue(forKey: key) }
    lock.unlock()
  }
  override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
    let source = flow.metaData.sourceAppSigningIdentifier
    // The containing app and its individually signed core/helper executables
    // must reach upstreams without entering their own proxy a second time.
    if [
      "net.opensurge.mac", "net.opensurge.mac.core", "net.opensurge.mac.debug",
      "net.opensurge.mac.proxy-extension", "net.opensurge.mac.snell", "net.opensurge.mac.xray",
    ].contains(source) {
      return false
    }
    guard flow is NEAppProxyTCPFlow || flow is NEAppProxyUDPFlow else { return false }
    let key = ObjectIdentifier(flow)
    lock.lock()
    guard accepting, let token = flowToken, sessions[key] == nil, let relay = try? SOCKSFlow(proxyPort: port) else {
      let block = failClosed
      lock.unlock()
      if block {
        let error = FlowError("Protected proxy unavailable.")
        flow.closeReadWithError(error)
        flow.closeWriteWithError(error)
      }
      return block
    }
    let session = FlowSession(flow, relay)
    sessions[key] = session
    lock.unlock()
    Task {
      do {
        let authentication = try EnhancedFlowAuthentication(token: token,
          sourceAppAuditToken: flow.metaData.sourceAppAuditToken, signingIdentifier: source)
        if let tcp = flow as? NEAppProxyTCPFlow {
          try await forwardTCP(tcp, session, authentication)
        } else if let udp = flow as? NEAppProxyUDPFlow {
          try await forwardUDP(udp, session, authentication)
        }
      } catch { session.close(error) }
      session.close()
      self.remove(flow, session)
    }
    return true
  }
  private func endpoint(_ host: NWHostEndpoint?) throws -> FlowEndpoint {
    guard let host, let port = UInt16(host.port), port > 0 else {
      throw FlowError("Unsupported flow endpoint.")
    }
    return FlowEndpoint(host.hostname, port)
  }
  private func readTCP(_ flow: NEAppProxyTCPFlow) async throws -> Data? {
    try await withCheckedThrowingContinuation { continuation in
      flow.readData { bytes, error in
        if let error {
          continuation.resume(throwing: error)
        } else {
          continuation.resume(returning: bytes)
        }
      }
    }
  }
  private func readUDP(_ flow: NEAppProxyUDPFlow) async throws -> [(Data, FlowEndpoint)] {
    try await withCheckedThrowingContinuation { continuation in
      flow.readDatagrams { datagrams, endpoints, error in
        do {
          if let error { throw error }
          guard let datagrams, let endpoints, datagrams.count == endpoints.count else {
            continuation.resume(returning: [])
            return
          }
          let frames = try zip(datagrams, endpoints).map { data, ep in
            (data, try self.endpoint(ep as? NWHostEndpoint))
          }
          continuation.resume(returning: frames)
        } catch { continuation.resume(throwing: error) }
      }
    }
  }
  private func forwardTCP(_ flow: NEAppProxyTCPFlow, _ session: FlowSession,
                          _ authentication: EnhancedFlowAuthentication) async throws {
    let relay = session.relay
    try await relay.open(destination: endpoint(flow.remoteEndpoint as? NWHostEndpoint),
                         authentication: authentication, remoteHostname: flow.remoteHostname)
    try await session.open()
    try await withThrowingTaskGroup(of: Void.self) { group in
      group.addTask {
        while true {
          guard let bytes = try await self.readTCP(flow), !bytes.isEmpty else {
            try await relay.finishWriting()
            session.endRead()
            return
          }
          try await relay.write(bytes)
        }
      }
      group.addTask {
        while true {
          let bytes = try await relay.read()
          if bytes.isEmpty {
            session.endWrite()
            return
          }
          try await flow.write(bytes)
        }
      }
      do { while (try await group.next()) != nil {} } catch {
        session.close(error)
        throw error
      }
    }
  }
  private func forwardUDP(_ flow: NEAppProxyUDPFlow, _ session: FlowSession,
                          _ authentication: EnhancedFlowAuthentication) async throws {
    let relay = session.relay
    try await relay.open(destination: nil, authentication: authentication)
    try await session.open()
    try await withThrowingTaskGroup(of: Void.self) { group in
      group.addTask {
        while true {
          let frames = try await self.readUDP(flow)
          guard !frames.isEmpty else { return }
          for (data, ep) in frames { try await relay.write(data, to: ep) }
        }
      }
      group.addTask {
        while true {
          let (data, ep) = try await relay.readDatagram()
          try await flow.writeDatagrams(
            [data], sentBy: [NWHostEndpoint(hostname: ep.host, port: String(ep.port))])
        }
      }
      defer {
        session.close()
        group.cancelAll()
      }
      try await group.next()
    }
  }
}
NEProvider.startSystemExtensionMode()
dispatchMain()
