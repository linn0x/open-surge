import XCTest
@testable import OpenSurge

final class SubscriptionImportTests: XCTestCase {
  private let unusedBinary = URL(fileURLWithPath: "/unused")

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
