import Foundation
import XCTest

@testable import OpenSurge

private final class ProfileDownloadProtocol: URLProtocol {
  override class func canInit(with request: URLRequest) -> Bool {
    request.url?.host == "profiles.test"
  }
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
  override func startLoading() {
    guard let url = request.url else { return }
    let path = url.lastPathComponent
    let body = Data("[Rule]\r\nFINAL,DIRECT".utf8)
    let length = path == "oversized" ? RemoteProfile.maximumBytes + 1 : body.count
    let agent = request.value(forHTTPHeaderField: "User-Agent") ?? ""
    let mismatchedFormat = (path == "clash" && !agent.hasPrefix("Clash.Meta"))
      || (path == "v2ray" && !agent.hasPrefix("v2rayN"))
    let status = path == "missing" ? 404 : (mismatchedFormat ? 406 : 200)
    let response = HTTPURLResponse(
      url: url, statusCode: status, httpVersion: "HTTP/1.1",
      headerFields: ["Content-Length": String(length)])!
    client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
    client?.urlProtocol(self, didLoad: body)
    client?.urlProtocolDidFinishLoading(self)
  }
  override func stopLoading() {}
}

final class RemoteDownloadTests: XCTestCase {
  func testSubscriptionNegotiatesProviderFormats() async throws {
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [ProfileDownloadProtocol.self]
    let source = try RemoteProfile.subscriptionURL("https://profiles.test/")
    for format in ["clash", "v2ray"] {
      let text = try await RemoteProfile.downloadSubscription(source.appendingPathComponent(format), configuration: config)
      XCTAssertEqual(text, "[Rule]\nFINAL,DIRECT")
    }
  }

  func testHTTPResponseValidationAndTextDecoding() async throws {
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [ProfileDownloadProtocol.self]
    let base = try RemoteProfile.url("https://profiles.test/")
    let result = try await RemoteProfile.download(
      base.appendingPathComponent("valid"), configuration: config)
    XCTAssertEqual(result, "[Rule]\nFINAL,DIRECT")
    for (path, fragment) in [("missing", "404"), ("oversized", "exceeds")] {
      do {
        _ = try await RemoteProfile.download(
          base.appendingPathComponent(path), configuration: config)
        XCTFail("The invalid response was accepted")
      } catch {
        XCTAssertTrue(error.localizedDescription.contains(fragment), error.localizedDescription)
      }
    }
  }
}
