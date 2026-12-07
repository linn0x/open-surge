import Foundation

private struct DownloadStatus: LocalizedError {
  let code: Int
  var errorDescription: String? { "Profile download returned HTTP \(code)." }
}

enum RemoteProfile {
  struct Document {
    let text: String
    let url: URL
  }

  static let maximumBytes = 32 * 1024 * 1024
  static let subscriptionUserAgent = "OpenSurge/0.4 (Surge; Clash.Meta)"

  static func url(_ input: String) throws -> URL {
    guard let url = URL(string: input.trimmingCharacters(in: .whitespacesAndNewlines)),
      url.scheme?.lowercased() == "https", let host = url.host, !host.isEmpty
    else {
      throw AppError("Enter an HTTPS URL with a hostname.")
    }
    return url
  }

  static func subscriptionURL(_ input: String) throws -> URL {
    guard let url = URL(string: input.trimmingCharacters(in: .whitespacesAndNewlines)),
      ["https", "http"].contains(url.scheme?.lowercased()), let host = url.host, !host.isEmpty
    else { throw AppError("Enter an HTTP or HTTPS subscription URL with a hostname.") }
    return url
  }

  static func allowsRedirect(from source: URL?, to destination: URL?) -> Bool {
    guard let target = destination, target.host?.isEmpty == false else { return false }
    let scheme = target.scheme?.lowercased()
    return scheme == "https" || (scheme == "http" && source?.scheme?.lowercased() == "http")
  }

  static func download(_ source: URL) async throws -> String {
    try await download(source, configuration: .ephemeral)
  }

  static func download(_ source: URL, configuration config: URLSessionConfiguration) async throws
    -> String
  {
    let url = try Self.url(source.absoluteString)
    return try await fetch(URLRequest(url: url), configuration: config).text
  }

  static func downloadSubscription(_ source: URL) async throws -> String {
    try await downloadSubscription(source, configuration: .ephemeral)
  }

  static func downloadSubscription(_ source: URL, configuration: URLSessionConfiguration) async throws -> String {
    try await subscriptionDocument(source, configuration: configuration).text
  }

  static func subscriptionDocument(_ source: URL, configuration: URLSessionConfiguration = .ephemeral) async throws -> Document {
    var request = URLRequest(url: try subscriptionURL(source.absoluteString))
    request.setValue("text/plain, application/yaml, application/json, */*;q=0.5", forHTTPHeaderField: "Accept")
    // Some providers select the subscription representation by the first
    // product name. Only negotiate again when the requested format is refused.
    for product in [subscriptionUserAgent, "Clash.Meta (OpenSurge/0.4)"] {
      request.setValue(product, forHTTPHeaderField: "User-Agent")
      do { return try await fetch(request, configuration: configuration) }
      catch let status as DownloadStatus where status.code == 406 { try Task.checkCancellation() }
    }
    request.setValue("v2rayN (OpenSurge/0.4)", forHTTPHeaderField: "User-Agent")
    return try await fetch(request, configuration: configuration)
  }

  private static func fetch(_ request: URLRequest, configuration config: URLSessionConfiguration) async throws -> Document {
    config.timeoutIntervalForRequest = 20
    config.timeoutIntervalForResource = 60
    let session = URLSession(configuration: config, delegate: DownloadRedirects(), delegateQueue: nil)
    defer { session.invalidateAndCancel() }
    let (bytes, response) = try await session.bytes(for: request)
    guard let http = response as? HTTPURLResponse else {
      throw AppError("Invalid download response.")
    }
    guard (200..<300).contains(http.statusCode) else {
      throw DownloadStatus(code: http.statusCode)
    }
    guard response.expectedContentLength <= maximumBytes else {
      throw AppError("The profile exceeds the 32 MiB download limit.")
    }
    var data = Data()
    for try await byte in bytes {
      guard data.count < maximumBytes else { throw AppError("The profile exceeds the 32 MiB download limit.") }
      data.append(byte)
    }
    guard let url = http.url else { throw AppError("The download has no response URL.") }
    return try Document(text: decode(data), url: url)
  }

  static func decode(_ data: Data) throws -> String {
    let payload = data.starts(with: [0xef, 0xbb, 0xbf]) ? data.dropFirst(3) : data[...]
    guard let text = String(data: payload, encoding: .utf8), !text.isEmpty else {
      throw AppError("The downloaded profile must be UTF-8 text.")
    }
    return Profile.normalize(text)
  }
}

private final class DownloadRedirects: NSObject, URLSessionTaskDelegate {
  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
  ) {
    completionHandler(RemoteProfile.allowsRedirect(from: response.url, to: request.url) ? request : nil)
  }
}
