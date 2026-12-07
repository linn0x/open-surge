import XCTest
@testable import OpenSurge

final class SubscriptionImportTests: XCTestCase {
  func testProxyHandshakeOptionsInNativeAndImportedNodes() throws {
    let rows = """
      SS = ss, edge.test, 8443, encrypt-method=aes-128-gcm, password=sample, tfo=true
      AEAD = vmess, edge.test, 443, username=sample, vmess-aead=true
      Legacy = vmess, edge.test, 443, username=sample, vmess-aead=false, tfo=false
      Existing = vmess, edge.test, 443, username=sample
      """
    let full = "[Proxy]\n" + rows + "\n[Rule]\nFINAL,SS"
    let external = try Profile("[Proxy Group]\nPick = select, policy-path=nodes\n[Rule]\nFINAL,Pick",
                               policyResources: ["Pick": rows])
    for profile in [try Profile(SubscriptionImport.profile(full, binary: unusedBinary)),
                    try Profile(SubscriptionImport.profile(rows, binary: unusedBinary)), external] {
      XCTAssertTrue(profile.warnings.isEmpty, "\(profile.warnings)")
      let data = try profile.config(port: 1234, controller: 0, secret: "", mode: "rule")
      let config = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
      let nodes = try XCTUnwrap(config["proxies"] as? [[String: Any]])
      XCTAssertEqual(nodes.map { $0["name"] as? String }, ["SS", "AEAD", "Legacy", "Existing"])
      XCTAssertEqual(nodes[0]["tfo"] as? Bool, true)
      XCTAssertEqual(nodes[1]["vmess-aead"] as? Bool, true)
      XCTAssertEqual(nodes[2]["vmess-aead"] as? Bool, false)
      XCTAssertEqual(nodes[2]["tfo"] as? Bool, false)
      XCTAssertNil(nodes[3]["vmess-aead"])
      XCTAssertEqual(nodes[3]["alterId"] as? Int, 0)
    }
  }

  func testHandshakeOptionDiagnostics() throws {
    let vm = "[Proxy]\nVM = vmess, edge.test, 443, username=sample, "
    for options in ["tfo=maybe", "vmess-aead=maybe", "vmess-aead=true, vmess-alter-id=1",
                    "vmess-alter-id=3, vmess-aead=true"] {
      XCTAssertThrowsError(try Profile(vm + options + "\n[Rule]\nFINAL,VM"), options)
    }
    let profile = try Profile("""
      [Proxy]
      Quic = hysteria2, edge.test, 443, password=sample, tfo=true
      Inner = http, proxy.test, 80, underlying-proxy=Quic, tfo=true
      [Rule]
      FINAL,Inner
      """)
    XCTAssertEqual(profile.warnings.count, 2)
    XCTAssertTrue(profile.warnings.contains { $0.contains("Quic") && $0.contains("UDP") })
    XCTAssertTrue(profile.warnings.contains { $0.contains("Inner") && $0.contains("underlying proxy") })
  }

  func testOldSubscriptionNoticesUseCurrentHandshakeCapabilities() throws {
    let source = """
      # Subscription import: Line 1: Proxy 'SS' option 'tfo' is accepted for compatibility and has no local effect.
      # Subscription import: Line 2: Proxy 'VM' option 'vmess-aead' is accepted for compatibility and has no local effect.
      # Subscription import: Line 3: skipped duplicate or reserved node.
      # Subscription import: Line 4: Proxy 'Other' option 'ecn' is accepted for compatibility and has no local effect.
      [Proxy]
      SS = ss, edge.test, 8443, encrypt-method=aes-128-gcm, password=sample, tfo=true
      VM = vmess, edge.test, 443, username=sample, vmess-aead=true
      Other = http, edge.test, 443, vmess-aead=true
      [Rule]
      FINAL,SS
      """
    let historical = SubscriptionImport.warnings(in: source)
    XCTAssertEqual(historical.count, 2)
    XCTAssertTrue(historical.contains { $0.contains("duplicate") })
    XCTAssertTrue(historical.contains { $0.contains("'ecn'") })
    let current = try Profile(source).warnings
    XCTAssertEqual(current.count, 1)
    XCTAssertTrue(current[0].contains("Proxy 'Other' option 'vmess-aead'"))
  }

  private let unusedBinary = URL(fileURLWithPath: "/unused")

  func testHysteriaPortHoppingSurvivesNativeSubscriptionsAndPolicyPath() throws {
    let nodes = """
      Hopping = hysteria2, example.test, 443, password=demo, port-hopping-interval=5, port-hopping="4001; 5000 - 5010", ip-version=v4-only, test-url=https://probe.test/status, test-timeout=2.5
      Fixed = hysteria2, example.test, 8443, password=demo, port-hopping-interval=0
      DefaultInterval = hysteria2, example.test, 443, password=demo, port-hopping=6001;6002-6004
      """
    let full = "[Proxy]\n" + nodes + "\n[Rule]\nFINAL,Hopping"
    let imported = try Profile(SubscriptionImport.profile(full, binary: unusedBinary))
    let nodeList = try Profile(SubscriptionImport.profile(nodes, binary: unusedBinary))
    let external = try Profile("[Proxy Group]\nGroup = select, policy-path=feed\n[Rule]\nFINAL,Group",
      policyResources: ["Group": SubscriptionImport.resource(nodes, binary: unusedBinary)])
    for profile in [imported, nodeList, external] {
      let config = try profile.config(port: 1000, controller: 0, secret: "", mode: "rule")
      let payload = try XCTUnwrap(JSONSerialization.jsonObject(with: config) as? [String: Any])
      let peers = try XCTUnwrap(payload["proxies"] as? [[String: Any]])
      XCTAssertEqual(peers.compactMap { $0["name"] as? String }, ["Hopping", "Fixed", "DefaultInterval"])
      let hopping = try XCTUnwrap(peers.first { $0["name"] as? String == "Hopping" })
      XCTAssertEqual(hopping["port"] as? Int, 443)
      XCTAssertEqual(hopping["port-hopping"] as? String, "4001;5000-5010")
      XCTAssertEqual(hopping["port-hopping-interval"] as? Int, 5)
      XCTAssertEqual(hopping["ip-version"] as? String, "v4-only")
      XCTAssertEqual(hopping["test-url"] as? String, "https://probe.test/status")
      XCTAssertEqual(hopping["test-timeout"] as? Double, 2.5)
      let fixed = try XCTUnwrap(peers.first { $0["name"] as? String == "Fixed" })
      XCTAssertNil(fixed["port-hopping"])
      XCTAssertEqual(fixed["port-hopping-interval"] as? Int, 0)
      XCTAssertEqual(peers.last?["port-hopping"] as? String, "6001;6002-6004")
      XCTAssertNil(peers.last?["port-hopping-interval"])
    }
  }

  func testHysteriaPortHoppingRejectsInvalidSettings() throws {
    let node = "Hop = hysteria2, localhost, 443, password=test, "
    for option in ["port-hopping=0", "port-hopping=65536", "port-hopping=100;;200",
                   "port-hopping=800-799", "port-hopping=100-200-300", "port-hopping=",
                   "port-hopping-interval=-1", "port-hopping-interval=1.5", "port-hopping-interval=20s",
                   "port-hopping-interval=10-20", "port-hopping-interval=9223372037",
                   "port-hopping=1200-1250, underlying-proxy=Backend",
                   "underlying-proxy=Backend, port-hopping=1200-1250"] {
      let full = "[Proxy]\nBackend = http, localhost, 8080\n" + node + option + "\n[Rule]\nFINAL,Hop"
      XCTAssertThrowsError(try Profile(full), option)
      XCTAssertThrowsError(try Profile.validatePolicyResource(node + option), option)
    }
  }

  func testPolicyAndGlobalProbeDefaultsReachCoreAndGUI() throws {
    let profile = try Profile("""
      [Proxy Group]
      Auto = url-test, Node, Plain
      [Proxy]
      Node = http, proxy.test, 8080, test-timeout=1.5
      Plain = http, proxy.test, 8081
      [General]
      test-timeout = 12
      proxy-test-url = http://global.test/ping
      [Rule]
      FINAL,Auto
      """)
    let config = try profile.config(port: 9000, controller: 0, secret: "", mode: "rule")
    let payload = try XCTUnwrap(JSONSerialization.jsonObject(with: config) as? [String: Any])
    XCTAssertEqual(payload["proxy-test-url"] as? String, "http://global.test/ping")
    XCTAssertEqual(payload["test-timeout"] as? Double, 12)
    XCTAssertEqual(profile.groups.first?["url"] as? String, "http://global.test/ping")
    XCTAssertEqual(Profile.probeRequestBudget(members: ["Node"], policies: profile.policies,
      global: profile.testTimeout, group: false), 4.5)
    XCTAssertEqual(Profile.probeRequestBudget(members: ["Plain"], policies: profile.policies,
      global: profile.testTimeout, group: false), 15)
    XCTAssertEqual(Profile.probeRequestBudget(members: (1...12).map(String.init), policies: [],
      global: 0, explicit: 25, group: true), 53)
  }

  func testPerPolicyIPVersionAndTestOptions() throws {
    for mode in ["dual", "v4-only", "v6-only", "prefer-v4", "prefer-v6"] {
      let node = "Local = socks5, proxy.test, 1080, ip-version=" + mode + ", test-timeout=0"
      let policy = try XCTUnwrap(Profile("[Proxy]\n" + node + "\n[Rule]\nFINAL,Local").policies.first)
      XCTAssertEqual(policy["ip-version"] as? String, mode)
      XCTAssertEqual(policy["test-timeout"] as? Double, 0)
    }
    for invalid in ["ip-version=ipv4", "test-timeout=-1", "test-timeout=nan", "test-timeout=5s",
                    "test-url=ftp://test.invalid", "test-url=http:///missing-host", "test-url=invalid"] {
      XCTAssertThrowsError(try Profile.validatePolicyResource("Local = socks5, proxy.test, 1080, " + invalid), invalid)
    }
  }

  func testNativeProfileIsUnchangedAndNodeListGetsRoutableGroup() throws {
    let original = "[General]\nloglevel = notify\n[Rule]\nFINAL,DIRECT"
    XCTAssertEqual(try SubscriptionImport.profile(original, binary: unusedBinary), original)
    let incomplete = "[Proxy]\nNode = http, localhost, 80\n[Proxy Group]\nPick = select, Node"
    let preserved = try SubscriptionImport.profile(incomplete, binary: unusedBinary)
    XCTAssertEqual(preserved, incomplete)
    XCTAssertThrowsError(try Profile(preserved))
    let nodes = "Subscription = http, 127.0.0.1, 81\nTwo = socks5, localhost, 82\nDIRECT = direct\n"
    let result = try SubscriptionImport.profile(Data(nodes.utf8).base64EncodedString(), binary: unusedBinary)
    let parsed = try Profile(result)
    XCTAssertEqual(parsed.rules.last?.policy, "Subscription 2")
    XCTAssertEqual(parsed.groups.first?["proxies"] as? [String], ["Subscription", "Two"])
    XCTAssertFalse(SubscriptionImport.warnings(in: result).isEmpty)
    let managedNodes = "#!MANAGED-CONFIG https://example.test/nodes interval=600 strict=true\n[Proxy]\n" + nodes
    let managed = try XCTUnwrap(ManagedSubscription(SubscriptionImport.profile(managedNodes, binary: unusedBinary)))
    XCTAssertEqual(managed.interval, 600)
    XCTAssertTrue(managed.strict)
  }

  func testInstallLinksPreserveFeedQueryAndManagedSettings() throws {
    let feed = "https://example.test/api/subscribe?token=a%2Bb&flag=clash"
    var parts = URLComponents()
    parts.scheme = "clash"
    parts.host = "install-config"
    parts.queryItems = [URLQueryItem(name: "url", value: feed)]
    let url = try SubscriptionImport.sourceURL(XCTUnwrap(parts.url).absoluteString)
    XCTAssertEqual(url.absoluteString, feed)
    let settings = try XCTUnwrap(ManagedSubscription("#!MANAGED-CONFIG \(feed) interval=3600 strict=true\n[Rule]\nFINAL,DIRECT"))
    XCTAssertTrue(settings.strict)
    XCTAssertEqual(settings.interval, 3600)
    XCTAssertEqual(settings.url, url)
    XCTAssertThrowsError(try SubscriptionImport.sourceURL("clash://install-config?url=file:///etc/hosts"))
  }

  func testNativeSectionsAlongsideProxiesSurviveImport() throws {
    let proxySection = "[Proxy]\nEdge = http, localhost, 80"
    for section in ["[Host]\nexample.test = 127.0.0.1", "[MITM]\nhostname = example.test"] {
      let source = proxySection + "\n" + section
      let profile = try SubscriptionImport.profile(source, binary: unusedBinary)
      XCTAssertEqual(profile, source)
      XCTAssertThrowsError(try Profile(profile))
      let resource = try SubscriptionImport.resource(source, binary: unusedBinary)
      XCTAssertEqual(Profile.policyResourceRows(resource).map(\.text), ["Edge = http, localhost, 80"])
    }
    let nodes = try SubscriptionImport.profile(proxySection, binary: unusedBinary)
    XCTAssertEqual(try Profile(nodes).rules.last?.policy, "Subscription")
  }

  func testFullSurgeProfileCannotDropCertificateRequirements() throws {
    let pin = String(repeating: "23", count: 32)
    for options in ["https, proxy.test, 443, server-cert-fingerprint-sha256=" + pin,
                    "socks5-tls, proxy.test, 443, server-cert-fingerprint-sha256=" + pin,
                    "trojan, proxy.test, 443, password=demo, client-cert=Identity"] {
      let raw = "[Proxy]\nEdge = " + options + "\n[Rule]\nFINAL,Edge"
      let full = try SubscriptionImport.profile(raw, binary: unusedBinary)
      XCTAssertThrowsError(try Profile(full)) {
        XCTAssertTrue($0.localizedDescription.contains("Unsupported transport option"))
      }
    }
    let raw = "[Proxy]\nEdge = trojan, proxy.test, 443, password=demo, server-cert-fingerprint-sha256=" + pin + "\n[Rule]\nFINAL,Edge"
    let supported = try Profile(SubscriptionImport.profile(raw, binary: unusedBinary))
    XCTAssertEqual(supported.policies.first?["tls-cert-sha256"] as? String, pin)
  }
}
