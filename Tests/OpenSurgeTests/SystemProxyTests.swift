import Foundation
import ServiceManagement
import SystemConfiguration
import XCTest
@testable import OpenSurge
@testable import SystemProxySupport

final class SystemProxyTests: XCTestCase {
  // Exercise SCNetworkService and SCNetworkProtocol against private preference
  // sessions. The fixture persists their staged values without invoking configd.
  private var directory: URL!
  private var path: CFString { directory.appendingPathComponent("network.plist").path as CFString }
  override func setUpWithError() throws {
    directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    let set = "00000000-0000-4000-8000-000000000001"
    let state: [String: Any] = [
      "CurrentSet": "/Sets/" + set,
      "Sets": [set: ["Network": ["Service": ["fixture": ["__LINK__": "/NetworkServices/fixture"]]]]],
      "NetworkServices": ["fixture": [
        "UserDefinedName": "Fixture",
        "Interface": ["DeviceName": "en-test", "Hardware": "Ethernet", "Type": "Ethernet"],
        "Proxies": ["ProxyAutoConfigEnable": 1, "HTTPProxy": "previous.example", "HTTPPort": 3128,
                    "HTTPEnable": 1, "ExceptionsList": ["previous.example"], "Unrelated": true],
      ]],
    ]
    try PropertyListSerialization.data(fromPropertyList: state, format: .xml, options: 0).write(to: URL(fileURLWithPath: path as String))
  }
  override func tearDownWithError() throws { try FileManager.default.removeItem(at: directory) }

  private func session<T>(_ perform: (SCPreferences) throws -> T) throws -> T {
    let prefs = try XCTUnwrap(SCPreferencesCreate(nil, "SystemProxyTests" as CFString, path))
    return try perform(prefs)
  }

  private func save(_ prefs: SCPreferences) -> Bool {
    guard let keys = SCPreferencesCopyKeyList(prefs) as? [String] else { return false }
    var state: [String: Any] = [:]
    for key in keys { state[key] = SCPreferencesGetValue(prefs, key as CFString) }
    do {
      try PropertyListSerialization.data(fromPropertyList: state, format: .xml, options: 0)
        .write(to: URL(fileURLWithPath: path as String), options: .atomic)
      return true
    } catch { XCTFail(error.localizedDescription); return false }
  }

  private func options() throws -> [String: Any] {
    try session { prefs in
      let service = try XCTUnwrap(SCNetworkServiceCopy(prefs, "fixture" as CFString))
      let proto = try XCTUnwrap(SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies))
      return try XCTUnwrap(SCNetworkProtocolGetConfiguration(proto) as? [String: Any])
    }
  }
  private func set(_ on: Bool, uid: uid_t = 501, port: Int = 16152, applyOK: Bool = true) throws {
    try session { prefs in
      try ProxyPreferences.setManaged(on, port: port, exceptions: ["skip.example"], uid: uid,
                                      in: prefs, commit: save, apply: { _ in applyOK })
    }
  }

  func testPersistedBackupAndRetriedRequestsAcrossSessions() throws {
    let original = try options() as NSDictionary
    try set(true)
    var enabled = try options()
    XCTAssertEqual(enabled["HTTPProxy"] as? String, "127.0.0.1")
    XCTAssertEqual(enabled["HTTPPort"] as? Int, 16152)
    XCTAssertEqual(enabled["ExceptionsList"] as? [String], ["skip.example"])
    XCTAssertEqual(enabled["ProxyAutoConfigEnable"] as? Int, 0)
    XCTAssertThrowsError(try set(false, uid: 502))
    try set(true)
    enabled = try options()
    XCTAssertEqual(enabled["SOCKSProxy"] as? String, "127.0.0.1")
    XCTAssertThrowsError(try set(false, applyOK: false))
    try set(false)
    try set(false)
    XCTAssertEqual(try options() as NSDictionary, original)
  }

  func testExternalChangesAndInvalidRequest() throws {
    let original = try options() as NSDictionary
    XCTAssertThrowsError(try set(true, port: 65536))
    XCTAssertEqual(try options() as NSDictionary, original)
    XCTAssertThrowsError(try set(true, applyOK: false))
    try session { prefs in
      let service = try XCTUnwrap(SCNetworkServiceCopy(prefs, "fixture" as CFString))
      let proto = try XCTUnwrap(SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies))
      var changed = try XCTUnwrap(SCNetworkProtocolGetConfiguration(proto) as? [String: Any])
      changed["HTTPProxy"] = "outside.example"
      changed["ExceptionsList"] = ["outside.example"]
      XCTAssertTrue(SCNetworkProtocolSetConfiguration(proto, changed as CFDictionary))
      XCTAssertTrue(save(prefs))
    }
    try set(false)
    let after = try options()
    XCTAssertEqual(after["HTTPProxy"] as? String, "outside.example")
    XCTAssertEqual(after["ExceptionsList"] as? [String], ["outside.example"])
    XCTAssertNil(after["SOCKSProxy"])
    XCTAssertEqual(after["ProxyAutoConfigEnable"] as? Int, 1)
  }

  func testOriginallyDisabledProtocolReturnsToDisabled() throws {
    func protocolForService(_ prefs: SCPreferences) throws -> SCNetworkProtocol {
      let service = try XCTUnwrap(SCNetworkServiceCopy(prefs, "fixture" as CFString))
      return try XCTUnwrap(SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies))
    }
    try session { prefs in
      XCTAssertTrue(SCNetworkProtocolSetEnabled(try protocolForService(prefs), false))
      XCTAssertTrue(save(prefs))
    }
    try set(true)
    try session { prefs in XCTAssertTrue(SCNetworkProtocolGetEnabled(try protocolForService(prefs))) }
    try set(false)
    try session { prefs in XCTAssertFalse(SCNetworkProtocolGetEnabled(try protocolForService(prefs))) }
  }

  func testLegacyBackupCanRestoreWithoutOwningManualChanges() throws {
    let old = Data(#"{"applied":{"HTTPProxy":"127.0.0.1","HTTPPort":"16152","HTTPEnable":"1"},"original":{},"protocolEnabled":false}"#.utf8)
    let backup = try JSONDecoder().decode(ProxyBackup.self, from: old)
    var changed: [String: Any] = ["HTTPProxy": "other.example", "HTTPPort": 16152, "HTTPEnable": 1]
    XCTAssertFalse(ProxyPreferences.restore(&changed, backup: backup))
    XCTAssertEqual(changed["HTTPProxy"] as? String, "other.example")
    var owned: [String: Any] = ["HTTPProxy": "127.0.0.1", "HTTPPort": 16152, "HTTPEnable": 1]
    XCTAssertTrue(ProxyPreferences.restore(&owned, backup: backup))
    XCTAssertTrue(owned.isEmpty)
  }
}

private final class MessageFixture: NSObject, NSXPCListenerDelegate, ProxyHelperProtocol {
  func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
    connection.exportedInterface = NSXPCInterface(with: ProxyHelperProtocol.self)
    connection.exportedObject = self
    connection.resume()
    return true
  }

  func setEnabled(_ on: Bool, port: Int, exceptions: Data, reply: @escaping (String?) -> Void) {
    let decoded = try? JSONDecoder().decode([String].self, from: exceptions)
    reply(on && port == 16152 && decoded == ["*.local"] ? nil : "Rejected test payload")
  }
}

extension SystemProxyTests {
  @MainActor func testFreshInstallRegistersWhenBackgroundItemHasNoRecord() throws {
    for initial: SMAppService.Status in [.notFound, .notRegistered] {
      for result: SMAppService.Status in [.enabled, .requiresApproval, .notFound, .notRegistered] {
        var status = initial
        var registrations = 0
        let outcome = try SystemProxy.registeredStatus(read: { status }, register: {
          registrations += 1
          status = result
        })
        XCTAssertEqual(registrations, 1)
        XCTAssertEqual(outcome, result)
      }
    }
    for initial: SMAppService.Status in [.enabled, .requiresApproval] {
      let unchanged = try SystemProxy.registeredStatus(read: { initial }, register: { XCTFail("Unexpected registration") })
      XCTAssertEqual(unchanged, initial)
    }
  }

  @MainActor func testHelperRegistrationErrorsAndApprovalRace() throws {
    for code in [Int(kSMErrorLaunchDeniedByUser), Int(EPERM)] {
      let denied = NSError(domain: "SMAppServiceErrorDomain", code: code)
      let waiting = try SystemProxy.registeredStatus(read: { .notFound }, register: { throw denied })
      XCTAssertEqual(waiting, .requiresApproval)
    }
    var status = SMAppService.Status.notFound
    let approved = try SystemProxy.registeredStatus(read: { status }, register: {
      status = .enabled
      throw NSError(domain: "SMAppServiceErrorDomain", code: Int(kSMErrorAlreadyRegistered))
    })
    XCTAssertEqual(approved, .enabled)
    let failure = NSError(domain: NSPOSIXErrorDomain, code: Int(kSMErrorLaunchDeniedByUser))
    XCTAssertThrowsError(try SystemProxy.registeredStatus(read: { .notFound }, register: { throw failure })) {
      XCTAssertEqual($0 as NSError, failure)
    }
  }

  func testXPCProtocolTransmitsSuccessAndFailure() throws {
    let fixture = MessageFixture()
    let listener = NSXPCListener.anonymous()
    listener.delegate = fixture
    listener.resume()
    let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
    connection.remoteObjectInterface = NSXPCInterface(with: ProxyHelperProtocol.self)
    connection.resume()
    defer { connection.invalidate(); listener.invalidate() }
    try withExtendedLifetime(fixture) {
      let proxy = try XCTUnwrap(connection.synchronousRemoteObjectProxyWithErrorHandler {
        XCTFail($0.localizedDescription)
      } as? ProxyHelperProtocol)
      let exceptions = try JSONEncoder().encode(["*.local"])
      var replies: [String?] = []
      proxy.setEnabled(true, port: 16152, exceptions: exceptions) { replies.append($0) }
      proxy.setEnabled(false, port: 0, exceptions: exceptions) { replies.append($0) }
      XCTAssertEqual(replies, [nil, "Rejected test payload"])
    }
  }
}
