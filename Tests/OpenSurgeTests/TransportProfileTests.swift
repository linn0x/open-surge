import XCTest

@testable import OpenSurge

final class TransportProfileTests: XCTestCase {
  func testPortForwardingAndH2OptionsReachCoreConfig() throws {
    let profile = try Profile("""
      [Proxy]
      HTTP 2 = h2-connect, proxy.test, 443, username=me, password=test, max-streams=4, udp-relay=true
      [Port Forwarding]
      [::1]:12001 example.test:443 policy=HTTP 2
      127.0.0.1:12002 [2001:db8::2]:443
      [Rule]
      FINAL,DIRECT
      """)
    let bytes = try profile.config(port: 12345, controller: 12346, secret: "test", mode: "rule")
    let config = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
    let forwards = try XCTUnwrap(config["port-forwarding"] as? [[String: String]])
    XCTAssertEqual(forwards, [
      ["listen": "[::1]:12001", "target": "example.test:443", "policy": "HTTP 2"],
      ["listen": "127.0.0.1:12002", "target": "[2001:db8::2]:443"],
    ])
    let proxy = try XCTUnwrap((config["proxies"] as? [[String: Any]])?.first)
    XCTAssertEqual(proxy["type"] as? String, "h2-connect")
    XCTAssertEqual(proxy["max-streams"] as? Int, 4)
    XCTAssertEqual(proxy["udp"] as? Bool, true)
  }

  func testPortForwardingRejectsUnknownPolicy() {
    XCTAssertThrowsError(try Profile("""
      [Port Forwarding]
      127.0.0.1:12001 example.test:443 policy=Missing
      [Rule]
      FINAL,DIRECT
      """))
  }
}

extension TransportProfileTests {
  func testPonteAndManagedDeviceProfiles() throws {
    let profile = try Profile("""
      [Ponte]
      client-proxy-name = DIRECT
      server-proxy-name = DIRECT
      [Open Surge Devices]
      home = home.test:7443, server-name=home.test, ca-file=ca.pem, cert-file=client.pem, key-file=client.key
      [Open Surge Device Server]
      listen = 127.0.0.1:7443
      ca-file = ca.pem
      cert-file = peer.pem
      key-file = peer.key
      [Proxy]
      Snell6 = snell, peer.test, 7444, psk=test-key-for-sn6, version=6, mode=unshaped
      [Proxy Group]
      Devices = select, DEVICE:home
      [Rule]
      DOMAIN,private.test,DEVICE:home
      FINAL,Devices
      """)
    let bytes = try profile.config(port: 18000, controller: 18001, secret: "test", mode: "rule")
    let cfg = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
    XCTAssertEqual((cfg["open-surge-device-server"] as? [String: String])?["endpoint"], "127.0.0.1:7443")
    XCTAssertEqual((cfg["open-surge-devices"] as? [String: [String: String]])?["home"]?["ca-file"], "ca.pem")
    XCTAssertEqual((cfg["ponte"] as? [String: Any])?["client-proxy-name"] as? String, "DIRECT")
    XCTAssertEqual((cfg["proxies"] as? [[String: Any]])?.first?["snell-mode"] as? String, "unshaped")
  }
}

extension TransportProfileTests {
  func testOriginalPonteBridgeUsesNamedLoopbackPolicies() throws {
    let source = """
      [Proxy]
      Original = socks5, 127.0.0.1, 6153, udp-relay=true
      ViaHome = http, ::1, 16152
      [Open Surge Ponte Bridge]
      hostname-proxy = Original
      DEVICE:HomeMac = ViaHome
      [Rule]
      FINAL,DIRECT
      """
    let profile = try Profile(source)
    let data = try profile.config(port: 15152, controller: 15154, secret: "test", mode: "rule")
    let config = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
    let stopped = try profile.config(port: 15152, controller: 0, secret: "test", mode: "rule")
    let offline = try XCTUnwrap(try JSONSerialization.jsonObject(with: stopped) as? [String: Any])
    XCTAssertNil(offline["external-controller"])
    let ponte = try XCTUnwrap(config["ponte"] as? [String: Any])
    XCTAssertEqual(ponte["hostname-bridge"] as? String, "Original")
    XCTAssertEqual(ponte["device-bridges"] as? [String: String], ["homemac": "ViaHome"])
    XCTAssertThrowsError(try Profile(source.replacingOccurrences(of: "127.0.0.1", with: "proxy.test")))
    XCTAssertThrowsError(try Profile(source.replacingOccurrences(of: "16152", with: "6153")))
  }
}
