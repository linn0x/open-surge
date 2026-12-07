import Foundation
import XCTest

@testable import OpenSurge

private actor SubscriptionFeed {
  var responses: [String]
  var calls = 0

  init(_ responses: [String]) { self.responses = responses }

  func next() async throws -> String {
    calls += 1
    guard !responses.isEmpty else { throw URLError(.notConnectedToInternet) }
    return responses.removeFirst()
  }
}

final class PolicySubscriptionStoreTests: XCTestCase {
  private var directory: URL!
  private let origin = URL(string: "https://example.test/lists/proxies?token=fixture")!
  private let first = "First = http, 127.0.0.1, 8001"
  private let second = "Second = socks5, 127.0.0.1, 8002"

  override func setUpWithError() throws {
    directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
  }
  override func tearDownWithError() throws { try FileManager.default.removeItem(at: directory) }

  func testRemoteOriginNeverResolvesLocalFilesAndLocalRelativePathUsesItsSource() throws {
    let profile = URL(string: "https://example.test/profiles/work/config?token=unused")!
    XCTAssertEqual(try PolicySubscriptionStore.resolve("../nodes?t=1#ignored", relativeTo: profile).absoluteString,
                   "https://example.test/profiles/nodes?t=1")
    XCTAssertEqual(try PolicySubscriptionStore.resolve("/local/path", relativeTo: profile).absoluteString,
                   "https://example.test/local/path")
    XCTAssertThrowsError(try PolicySubscriptionStore.resolve("file:///local/path", relativeTo: profile))
    XCTAssertThrowsError(try PolicySubscriptionStore.resolve("ftp://example.test/list", relativeTo: profile))
    let local = directory.appendingPathComponent("folder/config.conf")
    XCTAssertEqual(try PolicySubscriptionStore.resolve("../list with spaces", relativeTo: local),
                   directory.appendingPathComponent("list with spaces"))
    XCTAssertNoThrow(try RemoteProfile.subscriptionURL("http://localhost:8080/lists"))
    XCTAssertThrowsError(try RemoteProfile.url("http://localhost:8080/lists"))
    let plain = URL(string: "http://example.test/plain")!
    XCTAssertTrue(RemoteProfile.allowsRedirect(from: plain, to: origin))
    XCTAssertTrue(RemoteProfile.allowsRedirect(from: plain, to: plain))
    XCTAssertTrue(RemoteProfile.allowsRedirect(from: origin, to: origin))
    XCTAssertFalse(RemoteProfile.allowsRedirect(from: origin, to: plain))
    XCTAssertFalse(RemoteProfile.allowsRedirect(from: plain, to: local))
  }

  func testExpiryStagingRestartAndFallbackRetainValidatedBodies() async throws {
    let feed = SubscriptionFeed([first, second, "not a policy"])
    var clock = Date(timeIntervalSince1970: 1_000)
    let store = PolicySubscriptionStore(directory: directory, download: { _ in try await feed.next() },
                                        now: { clock })
    let initial = try await store.stage(origin, updateInterval: 60)
    XCTAssertEqual(initial.text, first)
    XCTAssertNil(PolicySubscriptionStore.cached(origin, directory: directory))
    try await store.commit([initial])
    clock.addTimeInterval(59)
    let fresh = try await store.stage(origin, updateInterval: 60)
    XCTAssertEqual(fresh.text, first)
    let calls = await feed.calls
    XCTAssertEqual(calls, 1)
    clock.addTimeInterval(1)
    let candidate = try await store.stage(origin, updateInterval: 60)
    XCTAssertEqual(candidate.text, second)
    XCTAssertEqual(candidate.previousText, first)
    XCTAssertEqual(PolicySubscriptionStore.cached(origin, directory: directory), first)
    try await store.commit([candidate])

    let reopened = PolicySubscriptionStore(directory: directory, download: { _ in try await feed.next() })
    for _ in 0..<2 {
      let retained = try await reopened.stage(origin, updateInterval: 0)
      XCTAssertEqual(retained.text, second)
      XCTAssertNotNil(retained.warning)
      try await reopened.commit([retained])
      XCTAssertEqual(PolicySubscriptionStore.cached(origin, directory: directory), second)
    }
  }

  func testMissingInvalidInitialResourceAndLocalReload() async throws {
    let source = directory.appendingPathComponent("policies.list")
    let store = PolicySubscriptionStore(directory: directory.appendingPathComponent("cache"))
    for content in ["# no usable policies", "bad address = http, host, invalid", ""] {
      try content.write(to: source, atomically: true, encoding: .utf8)
      do {
        _ = try await store.stage(source, updateInterval: 86400)
        XCTFail("Expected an unusable new resource to fail")
      } catch {}
    }
    try first.write(to: source, atomically: true, encoding: .utf8)
    let a = try await store.load(source, updateInterval: 86400)
    XCTAssertEqual(a, first)
    try second.write(to: source, atomically: true, encoding: .utf8)
    let b = try await store.load(source, updateInterval: 86400)
    XCTAssertEqual(b, second)
    try FileManager.default.removeItem(at: source)
    let held = try await store.stage(source, updateInterval: 86400)
    XCTAssertEqual(held.text, second)
    XCTAssertNotNil(held.warning)
  }

  func testConcurrentRefreshAndSupersededBatchCannotPartiallyCommit() async throws {
    let feed = SubscriptionFeed([first, second])
    let store = PolicySubscriptionStore(directory: directory, download: { _ in
      try await Task.sleep(nanoseconds: 150_000_000)
      return try await feed.next()
    })
    async let one = store.stage(origin, updateInterval: 0)
    async let two = store.stage(origin, updateInterval: 0)
    let shared = try await [one, two]
    let calls = await feed.calls
    XCTAssertEqual(calls, 1)
    try await store.commit(shared)
    let stale = try await store.stage(origin, updateInterval: 0)

    let other = URL(string: "https://example.test/other")!
    let otherProcess = PolicySubscriptionStore(directory: directory, download: { _ in self.second })
    let newer = try await otherProcess.stage(origin, updateInterval: 0)
    try await otherProcess.commit([newer])
    let extra = PolicySubscriptionStore(directory: directory, download: { _ in self.first })
    let independent = try await extra.stage(other, updateInterval: 0)
    // Use the same store for both staged members of the batch to exercise its manifest transaction.
    let fixture = directory.appendingPathComponent("nodes.list")
    try first.write(to: fixture, atomically: true, encoding: .utf8)
    let local = try await store.stage(fixture, updateInterval: 0)
    do {
      try await store.commit([local, stale])
      XCTFail("A newer committed version should supersede the batch")
    } catch {}
    XCTAssertEqual(PolicySubscriptionStore.cached(origin, directory: directory), second)
    XCTAssertNil(PolicySubscriptionStore.cached(fixture, directory: directory))
    try await extra.commit([independent])
    XCTAssertEqual(PolicySubscriptionStore.cached(other, directory: directory), first)
  }

  func testLateCallerCannotPublishAnOlderDownloadOverAnotherStore() async throws {
    let fresh = "Fresh = http, 127.0.0.1, 8003"
    let feed = SubscriptionFeed([first, fresh])
    let started = expectation(description: "older download is in flight")
    let secondRead = expectation(description: "late caller has read the new cache")
    let release = AsyncStream<Void>.makeStream()
    defer { release.continuation.finish() }
    var clockReads = 0
    let store = PolicySubscriptionStore(directory: directory, download: { _ in
      let text = try await feed.next()
      if text == self.first {
        started.fulfill()
        for await _ in release.stream {}
      }
      return text
    }, now: {
      clockReads += 1
      if clockReads == 2 { secondRead.fulfill() }
      return Date()
    })
    async let original = store.stage(origin, updateInterval: 0)
    await fulfillment(of: [started], timeout: 5)
    let other = PolicySubscriptionStore(directory: directory, download: { _ in self.second })
    _ = try await other.load(origin, updateInterval: 0)
    async let late = store.stage(origin, updateInterval: 0)
    await fulfillment(of: [secondRead], timeout: 5)
    release.continuation.finish()

    let (oldCandidate, freshCandidate) = try await (original, late)
    do {
      try await store.commit([oldCandidate])
      XCTFail("Accepted a download started before the other store published")
    } catch { XCTAssertTrue(error.localizedDescription.contains("changed during validation")) }
    XCTAssertEqual(PolicySubscriptionStore.cached(origin, directory: directory), second)
    try await store.commit([freshCandidate])
    XCTAssertEqual(PolicySubscriptionStore.cached(origin, directory: directory), fresh)
  }

  func testSharedURLHonorsEnabledRefreshIntervalInEitherGroupOrder() async throws {
    let root = directory.appendingPathComponent("root.conf")
    for (index, intervals) in [[-1, 0], [0, -1], [3600, 0], [0, 3600], [-1, -1]].enumerated() {
      let feed = SubscriptionFeed([first, second])
      let subscriptions = ProfileSubscriptions(folder: directory.appendingPathComponent("case-\(index)"),
                                              binary: directory, download: { _ in try await feed.next() })
      let groups = intervals.enumerated().map { n, seconds in
        "G\(n) = select, policy-path=\(origin.absoluteString), update-interval=\(seconds), external-policy-name-prefix=G\(n)-"
      }
      let profile = try ProfileSource(file: root, contents: (["[Proxy Group]"] + groups + ["[Rule]", "FINAL,G0"]).joined(separator: "\n"))
      let initial = try await subscriptions.prepare(profile, root: root, origin: nil, force: false)
      try await subscriptions.store.commit(initial.candidates)
      let next = try await subscriptions.prepare(profile, root: root, origin: nil, force: false)
      let expected = intervals.contains(0) ? second : first
      XCTAssertEqual(next.bodies, ["G0": expected, "G1": expected])
      let calls = await feed.calls
      XCTAssertEqual(calls, intervals.contains(0) ? 2 : 1)
    }
  }

  func testNormalizerRunsBeforeValidationAndOnlyNativeBodyIsPublished() async throws {
    let expected = first
    let store = PolicySubscriptionStore(directory: directory, download: { _ in "encoded-feed" },
                                        normalize: { raw in
      XCTAssertEqual(raw, "encoded-feed")
      return expected
    })
    let result = try await store.load(origin, updateInterval: 60)
    XCTAssertEqual(result, expected)
    XCTAssertEqual(PolicySubscriptionStore.cached(origin, directory: directory), expected)
  }

  func testRefreshRejectsReusedOrOfflineNodesChangedByAnotherPublisher() async throws {
    let first = self.first, second = self.second
    let subscriptions = ProfileSubscriptions(folder: directory, binary: directory, download: { _ in
      throw URLError(.notConnectedToInternet)
    })
    let cache = subscriptions.directory
    let publisher = PolicySubscriptionStore(directory: cache, download: { _ in second })
    let offline = subscriptions.store
    let local = directory.appendingPathComponent("staged.list")
    try second.write(to: local, atomically: true, encoding: .utf8)
    let root = directory.appendingPathComponent("root.conf")
    let profile = try ProfileSource(file: root, contents: "[Proxy Group]\nG = select, policy-path=" + origin.absoluteString + "\n[Rule]\nFINAL,G")
    for force in [false, true] {
      let initial = PolicySubscriptionStore(directory: cache, download: { _ in first })
      _ = try await initial.load(origin, updateInterval: 0, force: true)
      let retained = try await offline.stage(origin, updateInterval: 86_400, force: force)
      XCTAssertEqual(retained.text, first)
      XCTAssertEqual(retained.warning != nil, force)
      let staged = try await offline.stage(local, updateInterval: 0)
      let fallback = try subscriptions.cached(profile, root: root, origin: nil)
      XCTAssertEqual(fallback.bodies["G"], first)
      _ = try await publisher.load(origin, updateInterval: 0, force: true)
      for batch in [[retained], [staged, retained], fallback.candidates] {
        do {
          try await offline.commit(batch)
          XCTFail("Committed a snapshot validated against a retired cache revision")
        } catch { XCTAssertTrue(error.localizedDescription.contains("changed during validation")) }
      }
      XCTAssertNil(PolicySubscriptionStore.cached(local, directory: cache))
      XCTAssertEqual(PolicySubscriptionStore.cached(origin, directory: cache), second)
    }
  }

  func testCorruptCachedBodyIsRefetchedAndRepaired() async throws {
    let expected = first
    let store = PolicySubscriptionStore(directory: directory, download: { _ in expected })
    _ = try await store.load(origin, updateInterval: 86_400)
    let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
    let body = try XCTUnwrap(files.first { $0.lastPathComponent.count == 64 })
    try Data("damaged".utf8).write(to: body)
    XCTAssertNil(PolicySubscriptionStore.cached(origin, directory: directory))
    let result = try await store.load(origin, updateInterval: 86_400)
    XCTAssertEqual(result, first)
    XCTAssertEqual(PolicySubscriptionStore.cached(origin, directory: directory), first)
  }
}
