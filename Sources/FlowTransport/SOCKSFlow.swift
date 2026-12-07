import CryptoKit
import Foundation
import Network

public struct FlowEndpoint: Equatable, Sendable {
  public let host: String
  public let port: UInt16
  public init(_ host: String, _ port: UInt16) {
    self.host = host
    self.port = port
  }

  fileprivate func appendWire(to bytes: inout Data) throws {
    if let ip = IPv4Address(host) {
      bytes.append(1)
      bytes.append(ip.rawValue)
    } else if let ip = IPv6Address(host) {
      bytes.append(4)
      bytes.append(ip.rawValue)
    } else {
      let name = Data(host.utf8)
      guard !name.isEmpty, name.count <= 255 else {
        throw FlowError("Invalid destination hostname.")
      }
      bytes.append(3)
      bytes.append(UInt8(name.count))
      bytes.append(name)
    }
    bytes.append(UInt8(port >> 8))
    bytes.append(UInt8(truncatingIfNeeded: port))
  }

  fileprivate func wire() throws -> Data {
    var bytes = Data()
    try appendWire(to: &bytes)
    return bytes
  }

  fileprivate static func decode(_ address: Data, kind: UInt8, port: Data) throws -> Self {
    guard port.count == 2 else { throw FlowError("Invalid SOCKS port.") }
    let host: String?
    switch kind {
    case 1: host = IPv4Address(address)?.debugDescription
    case 4: host = IPv6Address(address)?.debugDescription
    case 3: host = String(data: address, encoding: .utf8)
    default: host = nil
    }
    guard let host, !host.isEmpty else { throw FlowError("Invalid SOCKS address.") }
    return Self(host, UInt16(port.first!) << 8 | UInt16(port.last!))
  }
}
public struct FlowError: LocalizedError {
  public let errorDescription: String?
  public init(_ message: String) { errorDescription = message }
}

private final class QueuePool: @unchecked Sendable {
  private let queues = (0..<8).map {
    DispatchQueue(label: "net.opensurge.flow.\($0)", qos: .userInitiated)
  }
  private let lock = NSLock()
  private var index = 0

  func next() -> DispatchQueue {
    lock.lock()
    let q = queues[index]
    index = (index + 1) % queues.count
    lock.unlock()
    return q
  }
}

public final class SOCKSFlow: @unchecked Sendable {
  private static let queuePool = QueuePool()
  private let connection: NWConnection
  private let queue: DispatchQueue = SOCKSFlow.queuePool.next()
  private var relay: (socket: NWConnection, tag: Data)?
  // Protects cancellation racing the completion of the UDP association.
  private let lock = NSLock()
  private var cancelled = false
  public init(proxyPort: UInt16) throws {
    guard let port = NWEndpoint.Port(rawValue: proxyPort), proxyPort > 0 else {
      throw FlowError("Invalid local proxy port.")
    }
    connection = NWConnection(host: "127.0.0.1", port: port, using: .tcp)
  }
  public func close() {
    lock.lock()
    guard !cancelled else {
      lock.unlock()
      return
    }
    cancelled = true
    let relay = self.relay
    lock.unlock()
    relay?.socket.cancel()
    connection.cancel()
  }
  deinit { close() }
  private func datagramConnection() throws -> (socket: NWConnection, tag: Data) {
    lock.lock()
    defer { lock.unlock() }
    guard !cancelled, let relay else { throw FlowError("The UDP relay is closed.") }
    return relay
  }
  private func setRelay(_ value: NWConnection, tag: Data) throws {
    lock.lock()
    defer { lock.unlock() }
    guard !cancelled else {
      value.cancel()
      throw CancellationError()
    }
    relay = (value, tag)
  }
  private func send(_ data: Data?, on socket: NWConnection, end: Bool = false) async throws {
    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
      socket.send(
        content: data, contentContext: end ? .finalMessage : .defaultMessage, isComplete: true,
        completion: .contentProcessed { error in
          if let error { continuation.resume(throwing: error) } else { continuation.resume() }
        })
    }
  }
  private func receive(_ n: Int, atMost: Int) async throws -> Data {
    try await withCheckedThrowingContinuation { continuation in
      connection.receive(minimumIncompleteLength: n, maximumLength: atMost) { data, _, _, error in
        if let data, !data.isEmpty {
          continuation.resume(returning: data)
        } else if let error {
          continuation.resume(throwing: error)
        } else {
          continuation.resume(returning: Data())
        }
      }
    }
  }
  private func exact(_ count: Int) async throws -> Data {
    var out = Data()
    while out.count < count {
      let n = count - out.count
      let part = try await receive(n, atMost: n)
      guard !part.isEmpty else { throw FlowError("Truncated SOCKS reply.") }
      out.append(part)
    }
    return out
  }
  private func authenticate(_ authentication: EnhancedFlowAuthentication?, methods: [UInt8], remoteHostname: String?) async throws -> Data {
    try await send(Data([5, UInt8(methods.count)] + methods), on: connection)
    let response = try await exact(2)
    guard response.first == 5, let method = response.last, methods.contains(method) else {
      throw FlowError("The local proxy rejected authentication.")
    }
    guard let authentication else { return Data() }
    let clientNonce = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    try await send(clientNonce, on: connection)
    let challenge = try await exact(64)
    let transcript = clientNonce + challenge.prefix(32)
    let key = authentication.key
    guard HMAC<SHA256>.isValidAuthenticationCode(challenge.suffix(32),
      authenticating: Data("server".utf8) + transcript, using: key)
    else { throw FlowError("Cannot verify the local enhanced mode session.") }
    var identity = authentication.identity
    if method == 0x81 {
      identity[identity.startIndex] = 2
      let name = remoteHostname?.utf8
      if let name, name.count <= 254 {
        identity.append(UInt8(name.count))
        identity.append(contentsOf: name)
      } else {
        identity.append(0)
      }
    }
    let signature = HMAC<SHA256>.authenticationCode(for: Data("client".utf8) + transcript + identity, using: key)
    try await send(identity + Data(signature), on: connection)
    guard try await exact(2) == Data([1, 0]) else { throw FlowError("The core rejected the flow identity.") }
    return Data(HMAC<SHA256>.authenticationCode(for: Data("udp".utf8) + transcript, using: key).prefix(16))
  }

  public func open(destination: FlowEndpoint?, authentication: EnhancedFlowAuthentication? = nil,
                   remoteHostname: String? = nil) async throws {
    let deadline = DispatchWorkItem { [weak self] in self?.close() }
    queue.asyncAfter(deadline: .now() + 8, execute: deadline)
    defer { deadline.cancel() }
    connection.start(queue: queue)
    do {
      let methods: [UInt8] = authentication == nil ? [0] : (destination != nil ? [0x81, 0x80] : [0x80])
      let datagramTag = try await authenticate(authentication, methods: methods, remoteHostname: remoteHostname)
      let target = destination ?? FlowEndpoint("0.0.0.0", 0)
      var command = Data([5, destination == nil ? 3 : 1, 0])
      try target.appendWire(to: &command)
      try await send(command, on: connection)
      let head = try await exact(4)
      let h0 = head.startIndex
      let reply = head[h0 + 1]
      let atyp = head[h0 + 3]
      guard head[h0] == 5, reply == 0, head[h0 + 2] == 0 else {
        throw FlowError("SOCKS request failed (reply \(reply)).")
      }
      let n: Int
      switch atyp {
      case 1: n = 4
      case 4: n = 16
      case 3: n = Int(try await exact(1).first!)
      default: throw FlowError("Unknown SOCKS address type.")
      }
      let address = try await exact(n)
      let bound = try FlowEndpoint.decode(address, kind: atyp, port: await exact(2))
      if destination == nil {
        guard ["127.0.0.1", "::1"].contains(bound.host),
          let port = NWEndpoint.Port(rawValue: bound.port), bound.port > 0
        else { throw FlowError("The local core returned a non-loopback UDP relay.") }
        let udp = NWConnection(host: NWEndpoint.Host(bound.host), port: port, using: .udp)
        try setRelay(udp, tag: datagramTag)
        udp.start(queue: queue)
        connection.receive(minimumIncompleteLength: 1, maximumLength: 1) { [weak self] _, _, _, _ in
          self?.close()
        }
      }
    } catch {
      close()
      throw error
    }
  }
  /// The core issues virtual DNS answers only while an active transparent
  /// provider holds this authenticated connection. Process death closes it.
  public func openDNSLease(token: String) async throws {
    let auth = try EnhancedFlowAuthentication(token: token, sourceAppAuditToken: nil, signingIdentifier: "")
    let deadline = DispatchWorkItem { [weak self] in self?.close() }
    queue.asyncAfter(deadline: .now() + 2, execute: deadline)
    defer { deadline.cancel() }
    connection.start(queue: queue)
    _ = try await authenticate(auth, methods: [0x81], remoteHostname: nil)
    try await send(Data([5, 0xf0, 0, 1, 0, 0, 0, 0, 0, 0]), on: connection)
    guard try await exact(10) == Data([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]) else {
      throw FlowError("The local core could not enable virtual DNS.")
    }
  }

  /// One query per connection keeps slow or cancelled queries independent.
  public func rewriteDNS(query: Data, answer: Data, key: Data) async throws -> Data {
    guard let q = UInt16(exactly: query.count), q >= 12,
          let a = UInt16(exactly: answer.count), a >= 12 else { return answer }
    let auth = try EnhancedFlowAuthentication(dnsKey: key)
    let deadline = DispatchWorkItem { [weak self] in self?.close() }
    queue.asyncAfter(deadline: .now() + .milliseconds(400), execute: deadline)
    defer { deadline.cancel(); close() }
    connection.start(queue: queue)
    _ = try await authenticate(auth, methods: [0x82], remoteHostname: nil)
    let lengths = Data([UInt8(q >> 8), UInt8(truncatingIfNeeded: q), UInt8(a >> 8), UInt8(truncatingIfNeeded: a)])
    try await send(lengths + query + answer, on: connection)
    let size = try await exact(2)
    let count = Int(size[size.startIndex]) * 256 + Int(size[size.startIndex + 1])
    guard count >= 12 else { return answer }
    return try await exact(count)
  }

  public func write(_ data: Data) async throws { try await send(data, on: connection) }
  public func finishWriting() async throws { try await send(nil, on: connection, end: true) }
  public func read() async throws -> Data { try await receive(1, atMost: 64 * 1024) }
  public func write(_ data: Data, to endpoint: FlowEndpoint) async throws {
    let relay = try datagramConnection()
    var packet = relay.tag
    packet.reserveCapacity(relay.tag.count + 10 + data.count)
    packet.append(contentsOf: [0, 0, 0])
    try endpoint.appendWire(to: &packet)
    packet.append(data)
    try await send(packet, on: relay.socket)
  }
  public func readDatagram() async throws -> (Data, FlowEndpoint) {
    let relay = try datagramConnection()
    while true {
      let data: Data = try await withCheckedThrowingContinuation { continuation in
        relay.socket.receiveMessage { payload, _, _, error in
          if let error {
            continuation.resume(throwing: error)
          } else if let payload {
            continuation.resume(returning: payload)
          } else {
            continuation.resume(throwing: FlowError("UDP association closed."))
          }
        }
      }
      // A malformed or unsupported fragmented packet only affects itself.
      guard data.starts(with: relay.tag) else { continue }
      if let frame = try? Self.decodeDatagram(data.dropFirst(relay.tag.count)) { return frame }
    }
  }
  private static func decodeDatagram(_ data: Data) throws -> (Data, FlowEndpoint) {
    let base = data.startIndex
    guard data.count >= 4,
      data[base] == 0, data[base + 1] == 0, data[base + 2] == 0
    else {
      throw FlowError("Unsupported SOCKS UDP fragment.")
    }
    let kind = data[base + 3]
    var offset = 4
    let count: Int
    switch kind {
    case 1: count = 4
    case 4: count = 16
    case 3:
      guard offset < data.count else { throw FlowError("Missing UDP hostname.") }
      count = Int(data[base + offset])
      offset += 1
    default: throw FlowError("Unknown UDP endpoint.")
    }
    guard data.count >= offset + count + 2 else { throw FlowError("Truncated UDP address.") }
    let addrStart = base + offset
    let portStart = addrStart + count
    let payloadStart = portStart + 2
    let endpoint = try FlowEndpoint.decode(
      data[addrStart..<portStart], kind: kind, port: data[portStart..<payloadStart]
    )
    return (data[payloadStart...], endpoint)
  }
}
