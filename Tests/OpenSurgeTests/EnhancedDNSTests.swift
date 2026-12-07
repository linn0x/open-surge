import Darwin
import Foundation
import NetworkExtension
import XCTest
@testable import FlowTransport
@testable import OpenSurge

final class EnhancedDNSTests: XCTestCase {
  func testFragmentedAndPipelinedDNSOverTCP() {
    var frames = DNSStreamFrames()
    XCTAssertEqual(frames.append(Data([0])), [])
    XCTAssertEqual(frames.append(Data([3, 1, 2])), [])
    XCTAssertEqual(frames.append(Data([3, 0, 2, 4, 5])), [Data([1, 2, 3]), Data([4, 5])])
    let tracker = DNSMessageTracker()
    let one = Data([1, 2] + Array(repeating: 0, count: 10))
    let two = Data([2, 3] + Array(repeating: 0, count: 10))
    tracker.remember(one)
    tracker.remember(two)
    XCTAssertEqual(tracker.take(for: two), two)
    XCTAssertEqual(tracker.take(for: one), one)
    XCTAssertNil(tracker.take(for: two))
  }

  @MainActor func testDNSRenewalPreservesExternalAndExplicitDisable() {
    typealias DNS = EnhancedDNSController
    XCTAssertFalse(DNS.shouldWrite(.renew, own: false, enabled: true, sameSession: false))
    XCTAssertFalse(DNS.shouldWrite(.renew, own: true, enabled: false, sameSession: false))
    XCTAssertTrue(DNS.shouldWrite(.renew, own: true, enabled: true, sameSession: false))
    XCTAssertFalse(DNS.shouldWrite(.renew, own: true, enabled: true, sameSession: true))
    XCTAssertFalse(DNS.shouldWrite(.disable, own: false, enabled: true, sameSession: false))
    XCTAssertTrue(DNS.shouldWrite(.disable, own: true, enabled: true, sameSession: true))
    XCTAssertFalse(DNS.shouldWrite(.enable, own: true, enabled: true, sameSession: true))
    XCTAssertTrue(DNS.shouldWrite(.enable, own: true, enabled: false, sameSession: true))
  }

  @MainActor func testFirstEnableAcceptsEmptySystemProtocol() throws {
    let empty = NEDNSProxyProviderProtocol()
    let key = EnhancedDNSController.key("new session")
    for original in [nil, empty] {
      let configured = try EnhancedDNSController.configuredProtocol(from: original, enabled: false, port: 16152, key: key)
      XCTAssertEqual(configured.providerBundleIdentifier, EnhancedModeController.providerID)
      XCTAssertEqual(configured.providerConfiguration?["proxyPort"] as? Int, 16152)
      XCTAssertEqual(configured.providerConfiguration?["rewriteKey"] as? Data, key)
    }
    XCTAssertNil(empty.providerBundleIdentifier)
  }

  @MainActor func testEnablePreservesExistingDNSConfigurations() throws {
    let existing = NEDNSProxyProviderProtocol()
    let key = EnhancedDNSController.key("next session")
    func configure(_ enabled: Bool) throws -> NEDNSProxyProviderProtocol {
      try EnhancedDNSController.configuredProtocol(from: existing, enabled: enabled, port: 16153, key: key)
    }
    XCTAssertThrowsError(try configure(true))
    existing.serverAddress = "resolver.example"
    XCTAssertThrowsError(try configure(false))
    existing.serverAddress = nil
    existing.providerConfiguration = ["managedOption": "saved"]
    XCTAssertThrowsError(try configure(false))
    existing.providerBundleIdentifier = "test.other-provider"
    for enabled in [true, false] {
      XCTAssertThrowsError(try configure(enabled)) { error in
        XCTAssertTrue(error.localizedDescription.contains("test.other-provider"))
      }
    }
    existing.providerBundleIdentifier = EnhancedModeController.providerID
    let renewed = try configure(true)
    XCTAssertEqual(renewed.providerConfiguration?["managedOption"] as? String, "saved")
    XCTAssertEqual(renewed.providerConfiguration?["rewriteKey"] as? Data, key)
    XCTAssertNil(existing.providerConfiguration?["rewriteKey"])
  }

  private func sparePort() throws -> UInt16 {
    var address = sockaddr_in()
    address.sin_family = sa_family_t(AF_INET)
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { throw POSIXError(.EIO) }
    defer { close(fd) }
    var size = socklen_t(MemoryLayout<sockaddr_in>.size)
    try withUnsafeMutablePointer(to: &address) { ptr in
      try ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        guard Darwin.bind(fd, $0, size) == 0, getsockname(fd, $0, &size) == 0 else { throw POSIXError(.EIO) }
      }
    }
    return UInt16(bigEndian: address.sin_port)
  }

  private func aRecord(_ host: String) -> (query: Data, response: Data) {
    var query = Data([0x12,0x34,1,0,0,1,0,0,0,0,0,0])
    for label in host.split(separator: ".") {
      query.append(UInt8(label.utf8.count))
      query.append(contentsOf: label.utf8)
    }
    query.append(contentsOf: [0,0,1,0,1])
    var response = query
    response[2] = 0x81
    response[3] = 0x80
    response[7] = 1
    response.append(contentsOf: [0xc0,12,0,1,0,1,0,0,0,60,0,4,1,1,1,1])
    return (query, response)
  }

  @MainActor func testVirtualDNSLeaseAndAuthenticatedFlowsUsingPackagedCore() async throws {
    let helpers = PackagedCLITests.helpers
    guard FileManager.default.isExecutableFile(atPath: helpers.appendingPathComponent("open-surge-core").path) else {
      throw XCTSkip("Build the core before running the virtual DNS integration test.")
    }
    let id = UUID().uuidString
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(id)
    let defaults = try XCTUnwrap(UserDefaults(suiteName: id))
    let port = try sparePort()
    defaults.set(Int(port), forKey: "proxyPort")
    let engine = Engine(profileDirectory: dir, helperDirectory: helpers, defaults: defaults)
    defer { engine.stop(); defaults.removePersistentDomain(forName: id); try? FileManager.default.removeItem(at: dir) }
    try engine.profiles.save("""
      [General]
      internet-test-url = http://127.0.0.1:1/
      [Rule]
      DOMAIN,one.example,REJECT
      DOMAIN,two.example,REJECT
      FINAL,REJECT
      """, named: ProfileStore.defaultName)
    await engine.start()
    let token = try XCTUnwrap(engine.enhancedFlowToken)
    let auth = try EnhancedFlowAuthentication(token: token, sourceAppAuditToken: nil, signingIdentifier: "fixture.dns")
    let key = EnhancedDNSController.key(token)
    func answer(_ host: String) async throws -> String {
      let pair = aRecord(host)
      let relay = try SOCKSFlow(proxyPort: port)
      let result = try await relay.rewriteDNS(query: pair.query, answer: pair.response, key: key)
      return result.suffix(4).map { String($0) }.joined(separator: ".")
    }

    let before = try await answer("one.example")
    XCTAssertEqual(before, "1.1.1.1")
    let lease = try SOCKSFlow(proxyPort: port)
    defer { lease.close() }
    try await lease.openDNSLease(token: token)
    let first = try await answer("one.example")
    let second = try await answer("two.example")
    XCTAssertTrue(first.hasPrefix("198.19."))
    XCTAssertTrue(second.hasPrefix("198.19."))
    XCTAssertNotEqual(first, second)

    let tcp = try SOCKSFlow(proxyPort: port)
    defer { tcp.close() }
    do {
      try await tcp.open(destination: FlowEndpoint(first, 18001), authentication: auth)
      XCTFail("The domain reject rule must block the test connection.")
    } catch { XCTAssertTrue(error.localizedDescription.contains("SOCKS request failed")) }
    let udp = try SOCKSFlow(proxyPort: port)
    defer { udp.close() }
    try await udp.open(destination: nil, authentication: auth)
    try await udp.write(Data([1]), to: FlowEndpoint(second, 18002))
    var hits: Set<String> = []
    for _ in 0..<50 {
      let history = try await engine.api("/history")["connections"] as? [[String:Any]] ?? []
      for flow in history {
        guard let metadata = flow["metadata"] as? [String:Any], let network = metadata["network"] as? String,
              let name = metadata["host"] as? String, metadata["sourceAppSigningIdentifier"] as? String == "fixture.dns",
              flow["rulePayload"] as? String == name, flow["rule"] as? String == "Domain" else { continue }
        hits.insert(network + "/" + name)
      }
      if hits.count == 2 { break }
      try await Task.sleep(for: .milliseconds(20))
    }
    XCTAssertEqual(hits, ["tcp/one.example", "udp/two.example"])
    lease.close()
    var after = ""
    for _ in 0..<20 {
      after = try await answer("one.example")
      if after == "1.1.1.1" { break }
      try await Task.sleep(for: .milliseconds(20))
    }
    XCTAssertEqual(after, "1.1.1.1")
  }
}
