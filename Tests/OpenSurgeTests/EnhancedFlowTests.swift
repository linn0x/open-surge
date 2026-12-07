import Darwin
import Foundation
import XCTest

@testable import FlowTransport
@testable import OpenSurge

final class EnhancedFlowTests: XCTestCase {
  func testMissingOrMalformedAuditTokenHasNoProcessPath() throws {
    for token in [nil, Data(), Data([0]), Data(repeating: 0, count: MemoryLayout<audit_token_t>.size)] {
      XCTAssertNil(EnhancedFlowAuthentication.executablePath(for: token))
    }
    for id in ["long" + String(repeating: "x", count: 1024), "app\nname"] {
      let auth = try EnhancedFlowAuthentication(token: UUID().uuidString, sourceAppAuditToken: nil, signingIdentifier: id)
      XCTAssertEqual(auth.identity, Data([1, 0, 0, 0, 0]))
    }
    XCTAssertThrowsError(try EnhancedFlowAuthentication(token: "", sourceAppAuditToken: nil, signingIdentifier: "app"))
  }

  @MainActor func testAppIdentityRoutesTCPAndUDPThroughRunningCore() async throws {
    struct Peer: Decodable {
      let tcp, udp, proxy: UInt16
      let token: Data
    }
    let helpers = PackagedCLITests.helpers
    guard FileManager.default.isExecutableFile(atPath: helpers.appendingPathComponent("open-surge-core").path) else {
      throw XCTSkip("Build the local core before testing enhanced mode flow attribution.")
    }
    let child = Process(), lifetime = Pipe(), output = Pipe()
    let fixture = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
      .appendingPathComponent("Fixtures/enhanced_flow_peer.py")
    child.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
    child.arguments = ["-I", "-u", fixture.path, String(TASK_AUDIT_TOKEN)]
    child.standardInput = lifetime
    child.standardOutput = output
    try child.run()
    defer { try? lifetime.fileHandleForWriting.close(); child.waitUntilExit() }
    let peer = try JSONDecoder().decode(Peer.self, from: output.fileHandleForReading.availableData)
    var expected = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
    let size = Int(proc_pidpath(child.processIdentifier, &expected, UInt32(expected.count)))
    XCTAssertGreaterThan(size, 0)
    let childPath = String(decoding: expected.prefix(max(size, 0)), as: UTF8.self)
    XCTAssertEqual(EnhancedFlowAuthentication.executablePath(for: peer.token), childPath)

    let id = UUID().uuidString
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(id)
    let defaults = try XCTUnwrap(UserDefaults(suiteName: id))
    defaults.set(Int(peer.proxy), forKey: "proxyPort")
    let engine = Engine(profileDirectory: dir, helperDirectory: helpers, defaults: defaults)
    defer {
      engine.stop()
      defaults.removePersistentDomain(forName: id)
      try? FileManager.default.removeItem(at: dir)
    }
    XCTAssertThrowsError(try engine.setPort(Int(peer.tcp))) {
      XCTAssertTrue($0.localizedDescription.contains("unavailable"))
    }
    let appID = "test.opensurge.sender"
    func rules(for process: String) -> String {
      "[General]\ninternet-test-url = http://127.0.0.1:\(peer.tcp)/probe\n[Rule]\nPROCESS-NAME,\(process),DIRECT\nFINAL,REJECT"
    }
    func echo(_ port: UInt16, _ auth: EnhancedFlowAuthentication?, datagram: Bool = false, hostname: String? = nil) async throws {
      let flow = try SOCKSFlow(proxyPort: peer.proxy)
      let timeout = DispatchWorkItem { flow.close() }
      DispatchQueue.global().asyncAfter(deadline: .now() + 5, execute: timeout)
      defer { timeout.cancel(); flow.close() }
      let target = FlowEndpoint("127.0.0.1", port), payload = Data([0x42])
      try await flow.open(destination: datagram ? nil : target, authentication: auth, remoteHostname: hostname)
      if datagram {
        try await flow.write(payload, to: target)
        let (bytes, origin) = try await flow.readDatagram()
        XCTAssertEqual(origin, target)
        XCTAssertEqual(bytes, payload)
      } else {
        try await flow.write(payload)
        let bytes = try await flow.read()
        XCTAssertEqual(bytes, payload)
      }
    }
    try engine.profiles.save(rules(for: childPath), named: ProfileStore.defaultName)
    await engine.start()
    guard engine.running else { XCTFail(engine.error ?? engine.status); return }
    let token = try XCTUnwrap(engine.enhancedFlowToken)
    let auth = try EnhancedFlowAuthentication(token: token, sourceAppAuditToken: peer.token, signingIdentifier: appID)
    try await echo(peer.tcp, auth)
    try await echo(peer.udp, auth, datagram: true)
    do {
      try await echo(peer.tcp, nil)
      XCTFail("Ordinary SOCKS should not match the fixture process.")
    } catch {
      XCTAssertTrue(error.localizedDescription.contains("SOCKS request failed"), error.localizedDescription)
    }

    let signingOnly = try EnhancedFlowAuthentication(token: token, sourceAppAuditToken: nil, signingIdentifier: appID)
    try await engine.applyBaseProfile(rules(for: appID))
    try await echo(peer.tcp, signingOnly)
    let coreConfig = try Data(contentsOf: dir.appendingPathComponent("engine.json"))
    XCTAssertNil(coreConfig.range(of: Data(token.utf8)))
    engine.stop()
    XCTAssertNil(engine.enhancedFlowToken)
    await engine.start()
    guard engine.running else { XCTFail(engine.error ?? engine.status); return }
    let nextToken = try XCTUnwrap(engine.enhancedFlowToken)
    XCTAssertNotEqual(token, nextToken)
    do {
      try await echo(peer.tcp, signingOnly)
      XCTFail("An earlier core session should not authenticate.")
    } catch {
      XCTAssertTrue(error.localizedDescription.contains("verify"), error.localizedDescription)
    }
    let fresh = try EnhancedFlowAuthentication(token: nextToken, sourceAppAuditToken: nil, signingIdentifier: appID)
    try await echo(peer.tcp, fresh)
    try await engine.applyBaseProfile("""
      [General]
      internet-test-url = http://127.0.0.1:\(peer.tcp)/probe
      [Rule]
      DOMAIN,allowed.example,DIRECT
      FINAL,REJECT
      """)
    try await echo(peer.tcp, fresh, hostname: "allowed.example")
    do {
      try await echo(peer.tcp, fresh, hostname: "other.example")
      XCTFail("Two names on the same loopback IP must route independently.")
    } catch {
      XCTAssertTrue(error.localizedDescription.contains("SOCKS request failed"), error.localizedDescription)
    }
  }
}
