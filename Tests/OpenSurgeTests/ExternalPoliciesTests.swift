import XCTest
@testable import OpenSurge

final class ExternalPoliciesTests: XCTestCase {
  private func members(_ profile: Profile, _ group: String) -> [String] {
    profile.groups.first { $0["name"] as? String == group }?["proxies"] as? [String] ?? []
  }

  func testGroupAssemblyOrderFilteringAndModifiers() throws {
    let profile = try Profile("""
      [Proxy]
      JP1 = http, local.test, 8001
      JP2 = http, local.test, 8002
      [Proxy Group]
      Combined = fallback, DIRECT, include-other-group=Earlier, include-all-proxies=true, policy-path=nodes, policy-regex-filter="^JP", external-policy-name-prefix="Remote ", external-policy-modifier="udp-relay=true,username=updated"
      Earlier = select, JP2, REJECT
      [Rule]
      FINAL,Combined
      """, policyResources: ["Combined": """
        # ignored
        JP3 = socks5, proxy.test, 3210, udp-relay=false, username=old
        JP3 = http, duplicate.test, 8080
        JP invalid = http, missing
        US = http, ignored.test, 443
        """])
    XCTAssertEqual(profile.policyPaths, [PolicyPath(group: "Combined", path: "nodes", line: 5, updateInterval: 86_400)])
    XCTAssertEqual(members(profile, "Combined"), ["DIRECT", "JP2", "JP1", "Remote JP3"])
    let external = try XCTUnwrap(profile.policies.last)
    XCTAssertEqual(external["server"] as? String, "proxy.test")
    XCTAssertEqual(external["udp"] as? Bool, true)
    XCTAssertEqual(external["username"] as? String, "updated")
    XCTAssertTrue(profile.warnings.contains { $0.contains("duplicate") })
  }

  func testCompleteProfileImportsOnlyProxyAndReservesNames() throws {
    let source = """
      [General]
      arbitrary contents
      [Proxy]
      DIRECT = http, forbidden.test, 98
      REJECT = http, forbidden.test, 98
      Local = http, duplicate.test, 98
      Good = https, good.test, 443
      Broken = imaginary, ignored.test, 98
      [Script]
      other = http, ignored.test, 98
      [Rule]
      FINAL,DIRECT
      """
    XCTAssertNoThrow(try Profile.validatePolicyResource(source))
    let profile = try Profile("""
      [Proxy]
      Local = http, local.test, 80
      [Proxy Group]
      Subscription = select, policy-path=provider, update-interval=60
      All = select, include-all-proxies=true
      Copy = select, include-other-group=Subscription
      [Rule]
      FINAL,Subscription
      """, policyResources: ["Subscription": source])
    XCTAssertEqual(members(profile, "Subscription"), ["Good"])
    XCTAssertEqual(members(profile, "All"), ["Local"])
    XCTAssertEqual(members(profile, "Copy"), ["Good"])
    XCTAssertEqual(profile.policyPaths.first?.updateInterval, 60)
    XCTAssertFalse(profile.warnings.contains { $0.contains("'DIRECT'") })
    XCTAssertTrue(profile.warnings.contains { $0.contains("'REJECT'") })
    XCTAssertTrue(profile.ruleScripts.isEmpty)
    XCTAssertThrowsError(try Profile.validatePolicyResource("""
      [General]
      Good = https, ignored.test, 443
      """))
    XCTAssertThrowsError(try Profile.validatePolicyResource("bad = unknown, ignored.test, 80"))
  }

  func testCyclesAndUnfetchedSubscriptionFailClosed() throws {
    let profile = try Profile("""
      [Proxy Group]
      First = select, DIRECT, include-other-group=Second
      Second = select, include-other-group=First
      Provider = smart, policy-path=https://assets.invalid/list
      [Rule]
      FINAL,Provider
      """)
    for name in ["First", "Second", "Provider"] { XCTAssertEqual(members(profile, name), ["REJECT"]) }
    XCTAssertTrue(profile.policies.isEmpty)
    XCTAssertTrue(profile.warnings.contains { $0.contains("Cyclic include-other-group") })
    XCTAssertEqual(profile.policyPaths.first?.path, "https://assets.invalid/list")
  }

  func testRejectsInvalidGroupOptionsAndPrivateResourceReference() throws {
    for option in ["policy-regex-filter=[", "external-policy-name-prefix=a=b", "external-policy-modifier=bad",
                   "policy-path="] {
      XCTAssertThrowsError(try Profile("[Proxy Group]\nS = select, DIRECT, \(option)\n[Rule]\nFINAL,S"))
    }
    XCTAssertThrowsError(try Profile("[Proxy Group]\nS = select, policy-path=nodes\n[Rule]\nFINAL,External",
                                     policyResources: ["S": "External = http, proxy.test, 80"]))
  }
}

extension ExternalPoliciesTests {
  func testQuotedCredentialsAndUnusableTransports() throws {
    let source = """
      Broken = trojan, host, 443
      Unsafe = https, host, 443, server-cert-fingerprint-sha256=pin
      BadObfs = ss, host, 443, password=password, encrypt-method=aes-128-gcm, obfs=http
      Good = http, host, 443, username=" my name ", password="value, // literal "
      VM = vmess, vm.test, 443, username=some-id, vmess-alter-id=4, vmess-security=aes-128-gcm
      """
    let profile = try Profile("[Proxy Group]\nS = select, policy-path=nodes\n[Rule]\nFINAL,S", policyResources: ["S": source])
    XCTAssertEqual(members(profile, "S"), ["Good", "VM"])
    let good = try XCTUnwrap(profile.policies.first)
    XCTAssertEqual(good["username"] as? String, " my name ")
    XCTAssertEqual(good["password"] as? String, "value, // literal ")
    XCTAssertEqual(profile.policies.last?["alterId"] as? Int, 4)
    XCTAssertEqual(profile.policies.last?["cipher"] as? String, "aes-128-gcm")
  }
}

extension ExternalPoliciesTests {
  func testFilteredResourceKeepsOnlyExplicitMembersOrRejects() throws {
    let profile = try Profile("""
      [Proxy Group]
      Empty = fallback, policy-path=feed, policy-regex-filter=^JP
      Fixed = select, REJECT-NO-DROP, policy-path=feed, policy-regex-filter=^JP
      [Rule]
      FINAL,Empty
      """, policyResources: ["Empty": "US = http, us.test, 80", "Fixed": "US = http, us.test, 80"])
    XCTAssertTrue(profile.policies.isEmpty)
    XCTAssertEqual(members(profile, "Empty"), ["REJECT"])
    XCTAssertEqual(members(profile, "Fixed"), ["REJECT-NO-DROP"])
  }
}

extension ExternalPoliciesTests {
  func testXrayOptionsSurviveProfileAndSubscriptionParsing() throws {
    let pin = Array(repeating: "ef", count: 32).joined(separator: ":")
    let nodes = """
      Edge = vless, endpoint.test, 443, username=example, tls=true, transport=grpc, grpc-service-name="route,one", grpc-authority=rpc.test, grpc-multi-mode=true, reality-public-key=key, reality-short-id=ab12, reality-spider-x=/path, client-fingerprint=chrome
      TLS = trojan, tls.test, 443, password=pass, tls=true, transport=grpc, grpc-service-name=svc, server-cert-fingerprint-sha256=\(pin)
      VM = vmess, ws.test, 443, username=example, tls=true, ws=true, client-fingerprint=safari, tls-cert-sha256=\(pin)
      """
    let full = try Profile("[Proxy]\n" + nodes + "\n[Rule]\nFINAL,Edge")
    let imported = try Profile("[Proxy Group]\nS = select, policy-path=feed\n[Rule]\nFINAL,S", policyResources: ["S": nodes])
    for profile in [full, imported] {
      let edge = try XCTUnwrap(profile.policies.first)
      for (key, value) in ["transport":"grpc", "grpc-service-name":"route,one", "grpc-authority":"rpc.test",
                            "reality-public-key":"key", "reality-short-id":"ab12", "reality-spider-x":"/path", "client-fingerprint":"chrome"] {
        XCTAssertEqual(edge[key] as? String, value)
      }
      XCTAssertEqual(edge["grpc-multi-mode"] as? Bool, true)
      XCTAssertEqual(profile.policies.count, 3)
      XCTAssertEqual(profile.policies[1]["tls-cert-sha256"] as? String, pin)
      XCTAssertEqual(profile.policies[2]["tls-cert-sha256"] as? String, pin)
    }
    for row in ["Bad = trojan,x,443,password=secret,tls=false,transport=grpc",
                "Bad = http,x,80,transport=grpc", "Bad = vmess,x,443,username=example,reality-public-key=x"] {
      XCTAssertThrowsError(try Profile.validatePolicyResource(row))
    }
  }
}

extension ExternalPoliciesTests {
  func testSurgeManualVLESSExamplesAndGRPCModes() throws {
    // Verbatim representative declarations from manual.nssurge.com/policies/vless.html.
    let declarations = """
      Proxy-REALITY = vless, 1.2.3.4, 443, username=2cae91b3-f85c-433b-88ee-a002b9ed6d61, flow=xtls-rprx-vision, sni=www.microsoft.com, reality-public-key=dwrjY6KiAMPxKdlF7T4AWFXXBtsxeHCXtBQYeCOdZV4, reality-short-id=0123456789abcdef
      Proxy-gRPC = vless, example.com, 443, username=2cae91b3-f85c-433b-88ee-a002b9ed6d61, grpc=true, grpc-service-name=mygrpc, tls=true
      """
    let base = try Profile("[Proxy]\n" + declarations + "\n[Rule]\nFINAL,Proxy-REALITY")
    XCTAssertEqual(base.policies[0]["flow"] as? String, "xtls-rprx-vision")
    XCTAssertEqual(base.policies[0]["reality-short-id"] as? String, "0123456789abcdef")
    XCTAssertEqual(base.policies[1]["transport"] as? String, "grpc")
    XCTAssertEqual(base.policies[1]["grpc-service-name"] as? String, "mygrpc")
    for (mode, multi) in [("gun", false), ("multi", true)] {
      let added = try Profile("[Proxy Group]\nS = select, policy-path=feed\n[Rule]\nFINAL,S",
                              policyResources: ["S": declarations + ", grpc-mode=" + mode])
      XCTAssertEqual(added.policies.last?["grpc-multi-mode"] as? Bool, multi)
    }
  }

  func testSurgeXHTTPAndHTTPUpgradeUseTheirOwnHeadersAndPaths() throws {
    let nodes = """
      CDN = vless, cdn.test, 443, username=example, reality-public-key=key, xhttp-path="/media?part=1,2", xhttp-host=x.test, xhttp-mode=stream-one, xhttp-headers="X-Tag:one,two|Authorization: scheme:token", xhttp=true
      Upgrade = vless, cdn.test, 443, username=example, ws-http-upgrade=true, ws-headers="hoSt: up.test|X-Tag:one", ws-path=/up, tls=true, ws=true
      WebSocket = vless, cdn.test, 443, username=example, ws=true, ws-http-upgrade=false, ws-path=/ws, ws-headers=Host:ws.test
      """
    let direct = try Profile("[Proxy]\n" + nodes + "\n[Rule]\nFINAL,CDN")
    let subscription = try Profile("[Proxy Group]\nS = select, policy-path=feed\n[Rule]\nFINAL,S", policyResources: ["S": nodes])
    for profile in [direct, subscription] {
      XCTAssertEqual(profile.policies.count, 3)
      let xhttp = try XCTUnwrap(profile.policies.first)
      XCTAssertEqual(xhttp["transport"] as? String, "xhttp")
      XCTAssertEqual(xhttp["http-transport-path"] as? String, "/media?part=1,2")
      XCTAssertEqual(xhttp["http-transport-host"] as? String, "x.test")
      XCTAssertEqual(xhttp["http-transport-headers"] as? [String: String], ["X-Tag": "one,two", "Authorization": "scheme:token"])
      XCTAssertEqual(xhttp["xhttp-mode"] as? String, "stream-one")
      XCTAssertEqual(xhttp["reality-public-key"] as? String, "key")
      let up = try XCTUnwrap(profile.policies.first { $0["name"] as? String == "Upgrade" })
      XCTAssertEqual(up["transport"] as? String, "httpupgrade")
      XCTAssertEqual(up["http-transport-path"] as? String, "/up")
      XCTAssertEqual(up["http-transport-host"] as? String, "up.test")
      XCTAssertEqual(up["http-transport-headers"] as? [String: String], ["X-Tag": "one"])
      XCTAssertNil(up["ws"])
      XCTAssertNil(up["ws-path"])
      let ws = try XCTUnwrap(profile.policies.last)
      XCTAssertEqual(ws["ws"] as? Bool, true)
      XCTAssertEqual(ws["ws-path"] as? String, "/ws")
      XCTAssertEqual(ws["ws-headers"] as? [String: String], ["Host": "ws.test"])
      XCTAssertNil(ws["transport"])
    }
    for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
      XCTAssertNoThrow(try Profile.validatePolicyResource("Node = vless, h, 80, username=id, xhttp=true, xhttp-mode=" + mode))
    }
    for invalid in ["xhttp=false, xhttp-path=/one", "ws-http-upgrade=true", "ws=true, ws-http-upgrade=true, grpc=true",
                    "xhttp=true, ws=true", "xhttp=true, grpc=true", "xhttp=true, xhttp-mode=bad",
                    "xhttp=true, xhttp-headers=Bad", "xhttp=true, xhttp-headers=Host:h.test",
                    "xhttp=true, xhttp-headers=X-A:1|x-a:2", "xhttp=true, xhttp-extra=unsupported"] {
      XCTAssertThrowsError(try Profile.validatePolicyResource("Node = vless, h, 80, username=id, " + invalid), invalid)
    }
    XCTAssertThrowsError(try Profile.validatePolicyResource("Bad = socks5, h, 80, xhttp=true"))
    XCTAssertThrowsError(try Profile.validatePolicyResource("Bad = https, h, 443, ws=true, ws-http-upgrade=true"))
  }
}
