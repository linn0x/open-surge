import XCTest
@testable import OpenSurge

final class RemoteProfileIncludesTests: XCTestCase {
  private let root = URL(string: "https://fixture.test/root/config.conf")!

  func testRecursiveExpansionUsesDeclaringFileAndReadsOnlyReferencedSections() async throws {
    let child = URL(string: "https://fixture.test/providers/shared.conf")!
    let leaf = URL(string: "https://fixture.test/providers/nested/rules.conf")!
    let responses = [
      child: """
        [General]
        #!include never-fetch
        [Proxy Group]
        Provider = select, policy-path="nodes/list", update-interval=600 # keep
        [Rule]
        #!include nested/rules.conf
        DOMAIN,second.test,Provider
        """,
      leaf: "[Rule]\nDOMAIN,first.test,Provider",
    ]
    var requests: [URL] = []
    let expanded = try await RemoteProfileIncludes.expand("""
      [Proxy Group]
      #!include ../providers/shared.conf
      [Rule]
      #!include https://fixture.test/providers/shared.conf
      FINAL,Provider
      """, origin: root) { url in
        requests.append(url)
        return try XCTUnwrap(responses[url])
      }
    XCTAssertEqual(requests, [child, leaf])
    let profile = try Profile(expanded)
    XCTAssertEqual(profile.policyPaths.first?.path, "https://fixture.test/providers/nodes/list")
    XCTAssertEqual(profile.rules.map(\.value), ["first.test", "second.test", ""])
    XCTAssertTrue(expanded.contains("# keep"))
  }

  func testRejectsCyclesAndUnsafeLinks() async {
    for ref in ["./config.conf#fragment", "http://other.test/plain", "file:///tmp/secret", "ftp://other.test/file"] {
      do {
        _ = try await RemoteProfileIncludes.expand("[Rule]\n#!include " + ref, origin: root) { _ in
          XCTFail("Unexpected download for " + ref); return ""
        }
        XCTFail("Accepted " + ref)
      } catch { }
    }
    do {
      _ = try await RemoteProfileIncludes.expand("[Proxy Group]\n#!include child", origin: root) { _ in
        "[Proxy Group]\nG = select, policy-path=file:///tmp/nodes"
      }
      XCTFail("Accepted local file in downloaded group")
    } catch { }
  }

  func testWildcardAndHTTPOrigin() async throws {
    let text = try await RemoteProfileIncludes.expand("[Ruleset *]\n#!include child\n[Rule]\nFINAL,DIRECT",
      origin: URL(string: "http://fixture.test/root")!) { url in
        XCTAssertEqual(url.absoluteString, "http://fixture.test/child")
        return "[Ruleset FromFile]\nDOMAIN,x\n[Ruleset Other]\nDOMAIN,y"
      }
    XCTAssertEqual(try Profile(text).inlineRuleSets["FromFile"], ["DOMAIN,x"])
    XCTAssertEqual(try Profile(text).inlineRuleSets["Other"], ["DOMAIN,y"])
  }

  func testRedirectAliasesReadOneSnapshotOfTheSameDetachedFile() async throws {
    let alias = root.deletingLastPathComponent().appendingPathComponent("latest")
    let mirror = root.deletingLastPathComponent().appendingPathComponent("mirror")
    let final = URL(string: "https://cdn.test/releases/shared.conf?channel=stable")!
    let profile = """
      [Proxy]
      #!include latest
      [Proxy Group]
      #!include \(final.absoluteString)
      [Rule]
      #!include mirror
      FINAL,Pick
      """
    var requests: [URL] = []
    let text = try await RemoteProfileIncludes.expand(.init(text: profile, url: root), requested: root) { url in
      requests.append(url)
      let revision = requests.count
      return .init(text: """
        [Proxy]
        Edge\(revision) = http, localhost, 8080
        [Proxy Group]
        Pick = select, Edge\(revision)
        [Rule]
        DOMAIN,example.test,Edge\(revision)
        """, url: final)
    }
    XCTAssertEqual(requests, [alias, mirror])
    let parsed = try Profile(text)
    XCTAssertEqual(parsed.groups.first?["proxies"] as? [String], ["Edge1"])
    XCTAssertEqual(parsed.rules.first?.policy, "Edge1")
  }

  func testRedirectTargetsWithDistinctQueriesKeepTheirOwnSections() async throws {
    let profile = "[Proxy]\n#!include east,west\n[Rule]\nFINAL,DIRECT"
    let text = try await RemoteProfileIncludes.expand(.init(text: profile, url: root), requested: root) { url in
      let region = url.lastPathComponent
      return .init(text: "[Proxy]\n\(region) = http, localhost, 8080",
                   url: URL(string: "https://cdn.test/section?region=\(region)")!)
    }
    XCTAssertEqual(try Profile(text).policies.compactMap { $0["name"] as? String }, ["east", "west"])
  }
}

extension RemoteProfileIncludesTests {
  func testEnforcesNestingBoundary() async {
    var count = 0
    do {
      _ = try await RemoteProfileIncludes.expand("[Rule]\n#!include 1", origin: root) { _ in
        count += 1
        return "[Rule]\n#!include \(count + 1)"
      }
      XCTFail("Accepted unbounded include nesting")
    } catch {
      XCTAssertTrue(error.localizedDescription.contains("64 levels"))
      XCTAssertEqual(count, 63)
    }
  }
}
