import Foundation
import XCTest

@testable import OpenSurge

final class RuleProfileTests: XCTestCase {
  func testExtendedMatchingReachesNativeConfig() throws {
    let rules = ["DOMAIN-SUFFIX,example.com,DIRECT,extended-matching",
                 "RULE-SET,LAN,REJECT,no-resolve,extended-matching",
                 "DOMAIN,plain.example,DIRECT"]
    let profile = try Profile((["[Rule]"] + rules + ["FINAL,REJECT"]).joined(separator: "\n"))
    let data = try profile.config(port: 16152, controller: 19090, secret: "fixture", mode: "rule")
    let json = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    XCTAssertEqual(json["rules"] as? [String], rules + ["MATCH,REJECT"])
  }

  func testFinalDNSFailedReachesNativeConfig() throws {
    for option in ["", ",dns-failed"] {
      let profile = try Profile("[Rule]\nGEOIP,US,REJECT\nFINAL,REJECT-DROP" + option)
      let config = try profile.config(port: 16152, controller: 19090, secret: "fixture", mode: "rule")
      let json = try XCTUnwrap(JSONSerialization.jsonObject(with: config) as? [String: Any])
      XCTAssertEqual(json["rules"] as? [String], ["GEOIP,US,REJECT", "MATCH,REJECT-DROP" + option])
    }
  }

  func testNativeConfigurationPreservesSetFlagsAndBootstrapResolvers() throws {
    let profile = try Profile("""
      [General]
      dns-server = 127.0.0.1:5353
      always-real-ip = -special.example, "*.example", xbox.*.microsoft.com
      encrypted-dns-server = quic://resolver.test, h3://resolver.test/dns-query
      ipv6 = false

      [Ruleset Office]
      DOMAIN-SET,private.list
      DOMAIN,calendar.test

      [Rule]
      AND,((RULE-SET,Office),(NOT,((IN-PORT,8080)))),REJECT
      RULE-SET,Office,DIRECT,no-resolve,update-interval=120
      FINAL,DIRECT
      """)
    XCTAssertEqual(profile.rules[0].value, "((RULE-SET,Office),(NOT,((IN-PORT,8080))))")
    XCTAssertEqual(profile.rules[1].flags, ["no-resolve", "update-interval=120"])
    let directory = URL(fileURLWithPath: "/profiles")
    let data = try profile.config(port: 16152, controller: 19090, secret: "test-token",
      mode: "rule", profileDirectory: directory)
    let json = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    XCTAssertEqual((json["rule-sets"] as? [String: [String]])?["Office"],
      ["DOMAIN-SET,private.list", "DOMAIN,calendar.test"])
    XCTAssertEqual(json["profile-directory"] as? String, directory.path)
    XCTAssertEqual(json["ipv6"] as? Bool, false)
    XCTAssertEqual(json["always-real-ip"] as? [String], ["-special.example", "*.example", "xbox.*.microsoft.com"])
    let dns = try XCTUnwrap(json["dns"] as? [String: Any])
    XCTAssertEqual(dns["encrypted-nameserver"] as? [String], profile.encryptedDNS)
    XCTAssertEqual(dns["nameserver"] as? [String], ["127.0.0.1:5353"])
  }
}
