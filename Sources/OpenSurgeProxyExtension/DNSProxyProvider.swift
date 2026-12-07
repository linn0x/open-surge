import FlowTransport
import Foundation
import Network
import NetworkExtension

/// Forward to the resolver and interface selected by macOS. The local core
/// may then replace eligible answers while the transparent provider is live.
@objc(OpenSurgeDNSProvider)
final class OpenSurgeDNSProvider: NEDNSProxyProvider {
  private let lock = NSLock()
  private var accepting = false
  private var rewrite: DNSRewrite?
  private var sessions: [ObjectIdentifier: DNSForwardingSession] = [:]

  override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
    lock.lock()
    rewrite = DNSRewrite(options: options)
    accepting = true
    lock.unlock()
    completionHandler(nil)
  }

  override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
    lock.lock()
    accepting = false
    rewrite = nil
    let live = Array(sessions.values)
    sessions.removeAll()
    lock.unlock()
    live.forEach { $0.close() }
    completionHandler()
  }

  override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
    guard flow is NEAppProxyTCPFlow || flow is NEAppProxyUDPFlow else { return false }
    lock.lock()
    guard accepting else { lock.unlock(); return false }
    let source = flow.metaData.sourceAppSigningIdentifier
    let ownProcess = source == "net.opensurge.mac" || source.hasPrefix("net.opensurge.mac.")
    let session = DNSForwardingSession(flow: flow, rewrite: ownProcess ? nil : rewrite)
    sessions[ObjectIdentifier(flow)] = session
    lock.unlock()
    Task {
      do { try await session.forward() } catch { session.close(error) }
      session.close()
      self.finished(flow)
    }
    return true
  }

  private func finished(_ flow: NEAppProxyFlow) {
    lock.lock()
    sessions.removeValue(forKey: ObjectIdentifier(flow))
    lock.unlock()
  }
}

private final class DNSRewrite: @unchecked Sendable {
  private let lock = NSLock()
  private var retryAt = ContinuousClock.now
  private func canAttempt() -> Bool {
    lock.lock()
    defer { lock.unlock() }
    return .now >= retryAt
  }
  private func temporarilyUnavailable() {
    lock.lock()
    retryAt = .now.advanced(by: .seconds(2))
    lock.unlock()
  }
  let port: UInt16
  let key: Data
  init?(options: [String: Any]?) {
    guard let value = options?["proxyPort"] as? Int, let port = UInt16(exactly: value), port > 0,
          let key = options?["rewriteKey"] as? Data, key.count == 32 else { return nil }
    self.port = port
    self.key = key
  }

  func answer(query: Data, original: Data) async -> Data {
    guard query.count >= 12, original.count >= 12, canAttempt(), let relay = try? SOCKSFlow(proxyPort: port) else { return original }
    do { return try await relay.rewriteDNS(query: query, answer: original, key: key) }
    catch {
      temporarilyUnavailable()
      return original
    }
  }
}

private final class DNSForwardingSession: @unchecked Sendable {
  let flow: NEAppProxyFlow
  let rewrite: DNSRewrite?
  private let lock = NSLock()
  private var closed = false
  private var sockets: [ObjectIdentifier: NWConnection] = [:]
  private static let queue = DispatchQueue(label: "net.opensurge.dns", qos: .userInitiated, attributes: .concurrent)

  init(flow: NEAppProxyFlow, rewrite: DNSRewrite?) { self.flow = flow; self.rewrite = rewrite }

  func close(_ error: Error? = nil) {
    lock.lock()
    guard !closed else { lock.unlock(); return }
    closed = true
    let active = Array(sockets.values)
    sockets.removeAll()
    lock.unlock()
    active.forEach { $0.cancel() }
    flow.closeReadWithError(error)
    flow.closeWriteWithError(error)
  }

  private func connect(_ endpoint: NWHostEndpoint, udp: Bool) throws -> NWConnection {
    guard let port = UInt16(endpoint.port), let nwPort = Network.NWEndpoint.Port(rawValue: port), port > 0 else {
      throw FlowError("Invalid DNS resolver port.")
    }
    var address = endpoint.hostname
    if flow.isBound, let iface = flow.networkInterface {
      address = String(address.prefix(while: { $0 != "%" })) + "%" + String(cString: nw_interface_get_name(iface))
    }
    let host = Network.NWEndpoint.Host(address)
    switch host {
    case .ipv4, .ipv6: break
    default: throw FlowError("Expected a numeric DNS resolver address.")
    }
    let params: NWParameters = udp ? .udp : .tcp
    if #available(macOS 15.0, *), flow.isBound { params.requiredInterface = flow.interface }
    let socket = NWConnection(host: host, port: nwPort, using: params)
    lock.lock()
    defer { lock.unlock() }
    guard !closed else { throw CancellationError() }
    sockets[ObjectIdentifier(socket)] = socket
    if !udp {
      // A removed interface can leave a new NWConnection in .waiting with
      // no error callback. Bound setup without limiting established DNS streams.
      let deadline = DispatchWorkItem { [weak socket] in socket?.cancel() }
      socket.stateUpdateHandler = { state in
        switch state {
        case .ready, .failed, .cancelled: deadline.cancel()
        default: break
        }
      }
      Self.queue.asyncAfter(deadline: .now() + 5, execute: deadline)
    }
    socket.start(queue: Self.queue)
    return socket
  }

  private func release(_ socket: NWConnection) {
    lock.lock()
    sockets.removeValue(forKey: ObjectIdentifier(socket))
    lock.unlock()
    socket.cancel()
  }

  private func send(_ data: Data?, on socket: NWConnection) async throws {
    try await withCheckedThrowingContinuation { (reply: CheckedContinuation<Void, Error>) in
      socket.send(content: data, contentContext: data == nil ? .finalMessage : .defaultMessage,
                  isComplete: true, completion: .contentProcessed { error in
        if let error { reply.resume(throwing: error) } else { reply.resume() }
      })
    }
  }

  private func receive(_ socket: NWConnection, datagram: Bool) async throws -> Data? {
    try await withCheckedThrowingContinuation { reply in
      let completion: @Sendable (Data?, NWConnection.ContentContext?, Bool, NWError?) -> Void = { data, _, _, error in
        if let data, !data.isEmpty { reply.resume(returning: data) }
        else if let error { reply.resume(throwing: error) }
        else { reply.resume(returning: nil) }
      }
      if datagram { socket.receiveMessage(completion: completion) }
      else { socket.receive(minimumIncompleteLength: 1, maximumLength: 65536, completion: completion) }
    }
  }

  func forward() async throws {
    try await withCheckedThrowingContinuation { (reply: CheckedContinuation<Void, Error>) in
      lock.lock()
      defer { lock.unlock() }
      guard !closed else { reply.resume(throwing: CancellationError()); return }
      flow.open(withLocalEndpoint: nil) { error in
        if let error { reply.resume(throwing: error) } else { reply.resume() }
      }
    }
    if let tcp = flow as? NEAppProxyTCPFlow, let endpoint = tcp.remoteEndpoint as? NWHostEndpoint {
      try await forwardTCP(tcp, endpoint: endpoint)
    } else if let udp = flow as? NEAppProxyUDPFlow {
      try await forwardUDP(udp)
    }
  }

  private func forwardUDP(_ udp: NEAppProxyUDPFlow) async throws {
    while true {
      let frames: [(Data, NWHostEndpoint)] = try await withCheckedThrowingContinuation { reply in
        udp.readDatagrams { data, endpoints, error in
          if let error { reply.resume(throwing: error); return }
          guard let data, let endpoints, data.count == endpoints.count else { reply.resume(returning: []); return }
          reply.resume(returning: zip(data, endpoints).compactMap { bytes, endpoint in
            (endpoint as? NWHostEndpoint).map { (bytes, $0) }
          })
        }
      }
      guard !frames.isEmpty else { return }
      try await withThrowingTaskGroup(of: (Data, NWHostEndpoint)?.self) { group in
        var inFlight = 0
        for (query, endpoint) in frames {
          if inFlight == 16 {
            if let response = try await group.next() ?? nil { try await udp.writeDatagrams([response.0], sentBy: [response.1]) }
            inFlight -= 1
          }
          group.addTask {
            guard let socket = try? self.connect(endpoint, udp: true) else { return nil }
            let timeout = DispatchWorkItem { socket.cancel() }
            Self.queue.asyncAfter(deadline: .now() + 5, execute: timeout)
            defer { timeout.cancel(); self.release(socket) }
            do {
              try await self.send(query, on: socket)
              guard let original = try await self.receive(socket, datagram: true) else { return nil }
              let answer = await self.rewrite?.answer(query: query, original: original) ?? original
              return (answer, endpoint)
            } catch { return nil }
          }
          inFlight += 1
        }
        for try await response in group {
          if let response { try await udp.writeDatagrams([response.0], sentBy: [response.1]) }
        }
      }
    }
  }

  private func read(_ tcp: NEAppProxyTCPFlow) async throws -> Data? {
    try await withCheckedThrowingContinuation { reply in
      tcp.readData { data, error in
        if let error { reply.resume(throwing: error) } else { reply.resume(returning: data) }
      }
    }
  }

  private func forwardTCP(_ tcp: NEAppProxyTCPFlow, endpoint: NWHostEndpoint) async throws {
    let socket = try connect(endpoint, udp: false)
    defer { release(socket) }
    let requests = DNSMessageTracker()
    try await withThrowingTaskGroup(of: Bool.self) { group in
      group.addTask {
        var frames = DNSStreamFrames()
        while let data = try await self.read(tcp), !data.isEmpty {
          for message in frames.append(data) { requests.remember(message) }
          try await self.send(data, on: socket)
        }
        try await self.send(nil, on: socket)
        return false
      }
      group.addTask {
        var frames = DNSStreamFrames()
        while let data = try await self.receive(socket, datagram: false) {
          for message in frames.append(data) {
            var answer = message
            if let query = requests.take(for: message), let rewriter = self.rewrite {
              answer = await rewriter.answer(query: query, original: message)
            }
            let length = UInt16(answer.count)
            try await tcp.write(Data([UInt8(length >> 8), UInt8(truncatingIfNeeded: length)]) + answer)
          }
        }
        return true
      }
      do {
        while let eof = try await group.next() {
          if eof { close(); group.cancelAll(); break }
        }
      } catch { close(error); group.cancelAll(); throw error }
    }
  }
}
