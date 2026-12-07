import Darwin
import FlowTransport
import Foundation
import Network
import XCTest

@testable import OpenSurge

private final class EchoEndpoint: @unchecked Sendable {
  let listener: NWListener
  let udp: Bool
  let queue = DispatchQueue(label: "gateway-test-echo")
  var peers: [NWConnection] = []
  init(udp: Bool) throws {
    self.udp = udp
    let parameters: NWParameters = udp ? .udp : .tcp
    parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
    listener = try NWListener(using: parameters)
  }
  func start() async throws -> UInt16 {
    listener.newConnectionHandler = { c in
      self.peers.append(c)
      c.start(queue: self.queue)
      c.receive(minimumIncompleteLength: 1, maximumLength: 65535) { data, _, _, _ in
        guard let data else { return }
        c.send(content: data, completion: .contentProcessed { _ in if !self.udp { c.cancel() } })
      }
    }
    return try await withCheckedThrowingContinuation { continuation in
      listener.stateUpdateHandler = { state in
        switch state {
        case .ready:
          self.listener.stateUpdateHandler = nil
          continuation.resume(returning: self.listener.port!.rawValue)
        case .failed(let error):
          self.listener.stateUpdateHandler = nil
          continuation.resume(throwing: error)
        default: break
        }
      }
      listener.start(queue: queue)
    }
  }
  func stop() {
    queue.async {
      self.listener.cancel()
      self.peers.forEach { $0.cancel() }
      self.peers = []
    }
  }
}
final class GatewayTests: XCTestCase {
  func testFlowCloseRacesAndLateOpen() throws {
    let state = FlowCloseState()
    let lock = NSLock()
    var count: [FlowCloseState.Part: Int] = [:]
    try state.beginOpen {}
    DispatchQueue.concurrentPerform(iterations: 64) { _ in
      for end in [FlowCloseState.Part.read, .write, .relay] {
        state.close(end) {
          lock.lock()
          count[end, default: 0] += 1
          lock.unlock()
        }
      }
    }
    XCTAssertEqual(count, [.read: 1, .write: 1, .relay: 1])
    XCTAssertThrowsError(try state.beginOpen { XCTFail("closed flow was reopened") })
  }
  func testDHCPProfileParametersReachCore() throws {
    let config = try Profile(
      "[DHCP]\nmin-lease-time = 30\ndefault-lease-time = 60\nmax-lease-time = 120\n[Rule]\nFINAL,DIRECT"
    )
    let core = try config.config(port: 12000, controller: 12001, secret: "test", mode: "rule")
    let json = try XCTUnwrap(JSONSerialization.jsonObject(with: core) as? [String: Any])
    XCTAssertEqual(
      json["dhcp"] as? [String: Int],
      ["min-lease-time": 30, "default-lease-time": 60, "max-lease-time": 120])
    XCTAssertThrowsError(try Profile("[DHCP]\nmax-lease-time = 0\n[Rule]\nFINAL,DIRECT"))
  }
  @MainActor func testExtensionTransportAndGatewayOverRealLoopback() async throws {
    let bundled = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
      .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent(
        "build/Open Surge.app/Contents/MacOS")
    let helpers =
      ProcessInfo.processInfo.environment["OPENSURGE_TEST_HELPERS"].map { URL(fileURLWithPath: $0) }
      ?? bundled
    guard
      FileManager.default.isExecutableFile(
        atPath: helpers.appendingPathComponent("open-surge-core").path)
    else { throw XCTSkip("Build the native core for the transport test.") }
    let name = UUID().uuidString
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(name)
    let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
    let probe = try EchoEndpoint(udp: false)
    let available = try await probe.start()
    probe.listener.cancel()
    while probe.listener.state != .cancelled { try await Task.sleep(for: .milliseconds(5)) }
    defaults.set(Int(available), forKey: "proxyPort")
    let engine = Engine(profileDirectory: dir, helperDirectory: helpers, defaults: defaults)
    defer {
      engine.stop()
      try? FileManager.default.removeItem(at: dir)
      defaults.removePersistentDomain(forName: name)
    }
    await engine.start()
    XCTAssertTrue(engine.running, engine.error ?? engine.status)
    guard engine.running else { return }
    let head = try await engine.api("/gateway/dhcp/start", method: "POST")
    XCTAssertTrue((head["endpoint"] as? String ?? "").hasPrefix("127.0.0.1:"))
    let lease = try await engine.api("/gateway/dhcp/client/acquire", method: "POST")
    XCTAssertEqual((lease["leases"] as? [[String: Any]])?.first?["state"] as? String, "bound")
    _ = try await engine.api("/gateway/dhcp/stop", method: "POST")
    for udp in [false, true] {
      let echo = try EchoEndpoint(udp: udp)
      let port = try await echo.start()
      defer { echo.stop() }
      let dest = FlowEndpoint("127.0.0.1", port)
      let stream = try SOCKSFlow(proxyPort: available)
      let timeout = DispatchWorkItem { stream.close() }
      DispatchQueue.global().asyncAfter(deadline: .now() + 6, execute: timeout)
      defer {
        timeout.cancel()
        stream.close()
      }
      try await stream.open(destination: udp ? nil : dest)
      let bytes = Data("Open Surge transport".utf8)
      if udp {
        try await stream.write(bytes, to: dest)
        let (received, source) = try await stream.readDatagram()
        XCTAssertEqual(received, bytes)
        XCTAssertEqual(source, dest)
      } else {
        try await stream.write(bytes)
        let received = try await stream.read()
        XCTAssertEqual(received, bytes)
      }
    }
  }
}
