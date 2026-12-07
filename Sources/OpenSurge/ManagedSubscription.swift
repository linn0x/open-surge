import Foundation

struct ManagedSubscription {
  let url: URL
  let interval: Int
  let strict: Bool

  init?(_ source: String) {
    let first = source.drop(while: { $0.isWhitespace || $0 == "\u{feff}" }).prefix { !$0.isNewline }
    let tokens = first.split(whereSeparator: \.isWhitespace)
    guard tokens.count >= 2, tokens[0].uppercased() == "#!MANAGED-CONFIG",
          let url = try? RemoteProfile.subscriptionURL(String(tokens[1])) else { return nil }
    self.url = url
    var seconds = 86400, required = false
    for token in tokens.dropFirst(2) {
      let pair = token.split(separator: "=", maxSplits: 1)
      guard pair.count == 2 else { continue }
      if pair[0] == "interval", let value = Int32(pair[1]), value > 0 { seconds = Int(value) }
      if pair[0] == "strict" { required = pair[1].lowercased() == "true" }
    }
    interval = seconds
    strict = required
  }
}
