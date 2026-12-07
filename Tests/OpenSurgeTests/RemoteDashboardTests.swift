import Foundation
import XCTest

@testable import OpenSurge

private final class DashboardProtocol: URLProtocol {
  override class func canInit(with request: URLRequest) -> Bool {
    request.url?.host == "dashboard.test"
  }
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
  override func startLoading() {
    guard let url = request.url else { return }
    var status = 200
    var body: [String: Any] = [:]
    if request.value(forHTTPHeaderField: "X-Key") != "fixture-key" {
      status = 401
      body = ["error": "authentication failed"]
    } else if url.path == "/node/v1/requests/active" {
      body = [
        "requests": [
          [
            "id": 123, "URL": "https://example.test/api", "processPath": "/Applications/Browser",
            "policyName": "Proxy", "outBytes": 21, "rule": "DOMAIN",
          ]
        ]
      ]
    } else if url.path == "/node/v1/requests/recent" {
      body = [
        "requests": [
          ["id": "124", "remoteAddress": "::1", "remotePort": 443, "status": "completed"]
        ]
      ]
    } else if url.path == "/node/v1/requests/kill", request.httpMethod == "POST" {
      var data = request.httpBody ?? Data()
      if let stream = request.httpBodyStream {
        stream.open()
        defer { stream.close() }
        var buf = [UInt8](repeating: 0, count: 128)
        while true {
          let n = stream.read(&buf, maxLength: buf.count)
          if n <= 0 { break }
          data.append(contentsOf: buf.prefix(n))
        }
      }
      let payload = (try? JSONSerialization.jsonObject(with: data)) as? [String: Int]
      if payload != ["id": 123] {
        status = 400
        body = ["error": "unexpected id"]
      }
    } else {
      status = 404
    }
    let response = HTTPURLResponse(
      url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: [:])!
    client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
    client?.urlProtocol(
      self, didLoad: (try? JSONSerialization.data(withJSONObject: body)) ?? Data())
    client?.urlProtocolDidFinishLoading(self)
  }
  override func stopLoading() {}
}

final class RemoteDashboardTests: XCTestCase {
  func testRemoteListsFiltersAuthenticationAndKill() async throws {
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [DashboardProtocol.self]
    let url = "https://dashboard.test/node"
    let client = try RemoteDashboardClient(address: url, key: "fixture-key", configuration: config)
    let active = try await client.requests(.active)
    XCTAssertEqual(active.map(\.id), [123])
    let item = try XCTUnwrap(active.first)
    XCTAssertEqual(item.destination, "https://example.test/api")
    XCTAssertTrue(item.matches("browser"))
    XCTAssertTrue(item.matches("PROXY"))
    XCTAssertFalse(item.matches("unrelated"))
    let recent = try await client.requests(.recent)
    XCTAssertEqual(recent.first?.destination, "[::1]:443")
    try await client.terminate(123)
    let invalid = try RemoteDashboardClient(address: url, key: "invalid", configuration: config)
    do {
      _ = try await invalid.requests(.active)
      XCTFail("Accepted invalid key")
    } catch {
      XCTAssertTrue(error.localizedDescription.contains("401"))
    }
    XCTAssertThrowsError(try RemoteDashboardClient(address: "file:///tmp/example", key: "x"))
  }
}
