import Foundation

struct PolicyPath: Equatable {
  let group: String
  let path: String
  let line: Int
  let updateInterval: Int
}

struct PolicyGroupSpec {
  let index: Int
  let name: String
  let line: Int
  var explicitMembers: [String]
  var includeAll = false
  var includeGroups: [String] = []
  var filter: NSRegularExpression?
  var path: String?
  var updateInterval = 86_400
  var prefix = ""
  var modifiers: [String] = []

  func includes(_ name: String) -> Bool {
    guard let filter else { return true }
    return filter.firstMatch(in: name, range: NSRange(name.startIndex..., in: name)) != nil
  }
}

extension Profile {
  static func parseProxy(name key: String, fields values: [String], warnings: inout [String], line: Int, imported: Bool = true) throws -> [String: Any] {
    let fail = { (reason: String) in ProfileLineError(line: line, reason: reason) }
    guard values.count >= 3,
      [
        "http", "https", "socks5", "socks5-tls", "ss", "trojan", "hysteria2", "anytls", "vmess",
        "vless", "tuic", "tuic-v5", "snell", "ssh", "h2-connect",
      ].contains(values[0]),
      !values[1].isEmpty, values[1].rangeOfCharacter(from: .whitespacesAndNewlines) == nil,
      !values[1].contains("/"), let port = UInt16(values[2]), port > 0
    else {
      throw fail("Expected a supported proxy type, host and port.")
    }
    let kind = values[0]
    let mapped = ["https": "http", "socks5-tls": "socks5", "tuic-v5": "tuic"]
    var proxy: [String: Any] = [
      "name": key, "type": mapped[kind] ?? kind,
      "server": values[1], "port": Int(port),
    ]
    if ["https", "socks5-tls"].contains(kind) { proxy["tls"] = true }
    if kind == "vmess" {
      proxy["alterId"] = 0
      proxy["cipher"] = "auto"
    }
    var positional = 0
    var xhttp = false
    var httpUpgrade = false
    for option in values.dropFirst(3) {
      if !option.hasPrefix("\""), let split = option.firstIndex(of: "=") {
        let opt = String(option[..<split]).trimmingCharacters(in: .whitespaces)
        let val = unquotePolicyValue(option[option.index(after: split)...].trimmingCharacters(in: .whitespaces))
        switch opt {
        case "tfo",
             "vmess-aead" where kind == "vmess":
          guard let flag = Bool(val.lowercased()) else { throw fail("Expected true or false for " + opt + ".") }
          proxy[opt] = flag
        case "vmess-alter-id" where kind == "vmess":
          guard let id = Int32(val), id >= 0 else { throw fail("Invalid VMess alter ID.") }
          proxy["alterId"] = Int(id)
        case "vmess-security" where kind == "vmess":
          guard !val.isEmpty else { throw fail("Empty VMess security setting.") }
          proxy["cipher"] = val
        case "username" where ["vmess", "vless"].contains(kind): proxy["uuid"] = val
        case "sni" where ["vmess", "vless"].contains(kind): proxy["servername"] = val
        case "username", "password", "sni": proxy[opt] = val
        case "ip-version":
          guard ["dual", "v4-only", "v6-only", "prefer-v4", "prefer-v6"].contains(val) else {
            throw fail("Invalid ip-version.")
          }
          proxy[opt] = val
        case "test-url":
          guard let url = URL(string: val), ["http", "https"].contains(url.scheme?.lowercased()),
                url.host?.isEmpty == false else { throw fail("Expected an HTTP(S) test-url.") }
          proxy[opt] = url.absoluteString
        case "test-timeout":
          guard let seconds = validTestTimeout(val) else {
            throw fail("Invalid test-timeout. Expected a nonnegative number of seconds.")
          }
          proxy[opt] = seconds
        case "server-fingerprint" where kind == "ssh", "private-key" where kind == "ssh": proxy[opt] = val
        case "uuid" where kind == "tuic-v5": proxy["uuid"] = val
        case "token" where kind == "tuic": proxy["token"] = val
        case "psk" where kind == "snell": proxy["psk"] = val
        case "mode" where kind == "snell": proxy["snell-mode"] = val
        case "obfs" where ["ss", "snell", "hysteria2"].contains(kind),
             "obfs-host" where ["ss", "snell", "hysteria2"].contains(kind),
             "obfs-uri" where ["ss", "snell", "hysteria2"].contains(kind):
          proxy[opt] = val
        case "udp-port" where kind == "snell":
          guard let udp = UInt16(val), udp > 0 else { throw fail("Invalid Snell UDP port.") }
          proxy[opt] = Int(udp)
        case "reuse" where kind == "snell":
          guard let reuse = Bool(val) else {throw fail("Expected a boolean reuse option.")}
          proxy[opt] = reuse
        case "version" where kind == "snell":
          guard let version = Int(val), (1...6).contains(version) else {
            throw fail("Snell version must be between 1 and 6.")
          }
          proxy["version"] = version
        case "download-bandwidth" where kind == "hysteria2",
          "upload-bandwidth" where kind == "hysteria2":
          guard let n = Int(val), n > 0 else { throw fail("Invalid bandwidth.") }
          proxy[opt == "download-bandwidth" ? "down" : "up"] = String(n) + " Mbps"
        case "port-hopping" where kind == "hysteria2":
          proxy[opt] = try hoppingPorts(val, line: line)
        case "port-hopping-interval" where kind == "hysteria2":
          guard let seconds = UInt64(val), seconds <= UInt64(Int64.max / 1_000_000_000) else {
            throw fail("Invalid port-hopping-interval. Expected a nonnegative number of whole seconds.")
          }
          proxy[opt] = Int(seconds)
        case "max-streams" where kind == "h2-connect":
          guard let n = Int(val), n > 0 else { throw fail("max-streams must be positive.") }
          proxy["max-streams"] = n
        case "alpn": proxy["alpn"] = val.components(separatedBy: "|")
        case "grpc" where ["vless", "vmess", "trojan"].contains(kind):
          guard let flag = Bool(val) else { throw fail("Invalid grpc flag.") }
          proxy["transport"] = flag ? "grpc" : nil
        case "xhttp" where kind == "vless":
          guard let flag = Bool(val) else { throw fail("Invalid xhttp flag.") }
          xhttp = flag
        case "xhttp-path" where kind == "vless":
          proxy["http-transport-path"] = val
        case "xhttp-host" where kind == "vless":
          proxy["http-transport-host"] = val
        case "xhttp-mode" where kind == "vless":
          guard ["auto", "packet-up", "stream-up", "stream-one"].contains(val) else { throw fail("Invalid XHTTP mode.") }
          proxy[opt] = val
        case "xhttp-headers" where kind == "vless":
          let headers = try transportHeaders(val, line: line)
          guard !headers.keys.contains(where: { $0.lowercased() == "host" }) else {
            throw fail("Use xhttp-host to set the XHTTP Host header.")
          }
          proxy["http-transport-headers"] = headers
        case "grpc-mode" where ["vless", "vmess", "trojan"].contains(kind):
          guard ["gun", "multi"].contains(val) else { throw fail("Expected grpc-mode=gun or multi.") }
          proxy["grpc-multi-mode"] = val == "multi"
        case "transport" where ["vless", "vmess", "trojan"].contains(kind):
          guard val == "grpc" else { throw fail("Unsupported transport for " + kind) }
          proxy[opt] = val
        case "tls-cert-sha256" where ["vless", "vmess", "trojan"].contains(kind),
             "server-cert-fingerprint-sha256" where ["vless", "vmess", "trojan"].contains(kind):
          proxy["tls-cert-sha256"] = val
        case "grpc-service-name", "grpc-authority", "client-fingerprint":
          guard ["vless", "vmess", "trojan"].contains(kind) else { throw fail("Unsupported " + opt + " for " + kind) }
          proxy[opt] = val
        case "grpc-multi-mode":
          guard ["vless", "vmess", "trojan"].contains(kind), let flag = Bool(val) else { throw fail("Invalid grpc-multi-mode.") }
          proxy[opt] = flag
        case "reality-public-key", "reality-short-id", "reality-spider-x":
          guard kind == "vless" else { throw fail("REALITY requires VLESS.") }
          proxy[opt] = val
        case "tls" where kind == "trojan":
          guard Bool(val) == true else { throw fail("Trojan requires TLS.") }
          proxy["tls"] = true
        case "tls" where ["vmess", "vless"].contains(kind):
          guard let flag = Bool(val) else { throw fail("Expected true or false for tls.") }
          proxy["tls"] = flag
        case "ws":
          guard let flag = Bool(val) else { throw fail("Expected true or false for ws.") }
          proxy["ws"] = flag
        case "ws-http-upgrade" where kind == "vless":
          guard let flag = Bool(val) else { throw fail("Invalid ws-http-upgrade flag.") }
          httpUpgrade = flag
        case "ws-path":
          proxy["ws-path"] = val
        case "ws-headers":
          proxy["ws-headers"] = try transportHeaders(val, line: line)
        case "vless-flow" where kind == "vless", "flow" where kind == "vless":
          proxy["flow"] = val
        case "underlying-proxy": proxy["dialer-proxy"] = val
        case "encrypt-method" where kind == "ss": proxy["cipher"] = val
        case "udp-relay", "skip-cert-verify":
          guard let flag = Bool(val) else { throw fail("Expected true or false for \(opt).") }
          proxy[opt == "udp-relay" ? "udp" : opt] = flag
        case "server-cert-fingerprint-sha256", "client-cert":
          throw fail("Unsupported transport option " + opt)
        case "vmess-aead", "ecn", "interface", "no-error-alert",
             "udp-relay-mode", "congestion-controller", "port-hopping",
             "block-quic", "fast-open", "tls13", "reuse",
             "hybrid":
          if imported && ["interface", "udp-relay-mode", "port-hopping", "tls13", "block-quic"].contains(opt) {
            throw fail("Unsupported transport option " + opt)
          }
          warnings.append("Line \(line): Proxy '\(key)' option '\(opt)' is accepted for compatibility and has no local effect.")
        default: throw fail("Unsupported proxy option \(opt).")
        }
      } else if ["http", "https", "socks5", "socks5-tls"].contains(kind), positional < 2 {
        proxy[positional == 0 ? "username" : "password"] = unquotePolicyValue(option)
        positional += 1
      } else {
        throw fail("Invalid proxy parameter.")
      }
    }
    if proxy["port-hopping"] != nil && proxy["dialer-proxy"] != nil {
      throw fail("Port hopping cannot be used with the underlying proxy.")
    }
    if proxy["vmess-aead"] as? Bool == true, let alterID = proxy["alterId"] as? Int, alterID > 0 {
      throw fail("vmess-aead=true cannot be combined with a positive vmess-alter-id.")
    }
    if proxy["tfo"] as? Bool == true {
      if ["hysteria2", "tuic", "tuic-v5"].contains(kind) {
        warnings.append("Line \(line): Proxy '\(key)' uses QUIC over UDP. TCP Fast Open applies only to TCP connections.")
      } else if proxy["dialer-proxy"] != nil {
        warnings.append("Line \(line): Proxy '\(key)' uses an underlying proxy. Set tfo on the proxy that opens the TCP connection.")
      }
    }
    let ws = proxy["ws"] as? Bool == true
    if xhttp {
      guard !ws, proxy["transport"] == nil else { throw fail("XHTTP cannot be combined with WebSocket or gRPC.") }
      proxy["transport"] = "xhttp"
    } else if ["http-transport-path", "http-transport-host", "http-transport-headers", "xhttp-mode"].contains(where: { proxy[$0] != nil }) {
      throw fail("XHTTP options require xhttp=true.")
    }
    if httpUpgrade {
      guard ws, proxy["transport"] == nil else { throw fail("HTTPUpgrade requires ws=true and cannot be combined with another transport.") }
      proxy.removeValue(forKey: "ws")
      proxy["transport"] = "httpupgrade"
      proxy["http-transport-path"] = proxy.removeValue(forKey: "ws-path")
      if var headers = proxy.removeValue(forKey: "ws-headers") as? [String: String] {
        if let host = headers.keys.first(where: { $0.lowercased() == "host" }) {
          proxy["http-transport-host"] = headers.removeValue(forKey: host)
        }
        if !headers.isEmpty { proxy["http-transport-headers"] = headers }
      }
    }
    if imported {
      if proxy["ws"] as? Bool == true && !["vmess", "vless", "trojan"].contains(kind) {
        throw fail("Unsupported WebSocket carrier for " + kind)
      }
      if proxy["obfs"] != nil && kind != "snell" { throw fail("Unsupported obfuscation for " + kind) }
      let required: [String: [String]] = [
        "ss": ["cipher", "password"], "trojan": ["password"], "anytls": ["password"],
        "hysteria2": ["password"], "vmess": ["uuid"], "vless": ["uuid"], "snell": ["psk"],
        "tuic": ["token"], "tuic-v5": ["uuid", "password"], "ssh": ["username"],
      ]
      for field in required[kind] ?? [] where (proxy[field] as? String ?? "").isEmpty {
        throw fail("Missing " + field + " for " + kind)
      }
      if kind == "ssh", proxy["private-key"] == nil && (proxy["password"] as? String ?? "").isEmpty {
        throw fail("SSH requires a password or private key.")
      }
    }
    return proxy
  }

  private static func unquotePolicyValue(_ text: String) -> String {
    guard text.count >= 2, text.first == "\"", text.last == "\"" else { return text }
    return String(text.dropFirst().dropLast())
  }

  private static func hoppingPorts(_ value: String, line: Int) throws -> String {
    var ports = value.components(separatedBy: ";")
    if ports.last == "" { ports.removeLast() }
    let invalid = ProfileLineError(line: line, reason: "Invalid port-hopping. Expected ports or ascending port ranges separated by semicolons.")
    guard !ports.isEmpty else { throw invalid }
    return try ports.map { part in
      let bounds = part.components(separatedBy: "-")
      guard bounds.count <= 2,
            let first = UInt16(bounds[0].trimmingCharacters(in: .whitespaces)), first > 0 else { throw invalid }
      if bounds.count == 1 { return String(first) }
      guard let last = UInt16(bounds[1].trimmingCharacters(in: .whitespaces)), first <= last else { throw invalid }
      return "\(first)-\(last)"
    }.joined(separator: ";")
  }

  private static func transportHeaders(_ text: String, line: Int) throws -> [String: String] {
    let token = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~")
    var headers: [String: String] = [:]
    var names: Set<String> = []
    for field in text.components(separatedBy: "|") where !field.isEmpty {
      let parts = field.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
      guard parts.count == 2 else { throw ProfileLineError(line: line, reason: "Expected Header:Value.") }
      let name = parts[0].trimmingCharacters(in: .whitespaces)
      let value = parts[1].trimmingCharacters(in: .whitespaces)
      guard !name.isEmpty, name.unicodeScalars.allSatisfy(token.contains),
            value.unicodeScalars.allSatisfy({ $0 == "\t" || !CharacterSet.controlCharacters.contains($0) }),
            names.insert(name.lowercased()).inserted else {
        throw ProfileLineError(line: line, reason: "Invalid or duplicate HTTP header.")
      }
      headers[name] = value
    }
    return headers
  }
}

extension Profile {
  static let reservedExternalNames: Set<String> = [
    "DIRECT", "REJECT", "REJECT-TINYGIF", "REJECT-DROP", "REJECT-NO-DROP",
    "CELLULAR", "CELLULAR-ONLY", "HYBRID", "NO-HYBRID", "GLOBAL",
  ]

  static func policyResourceRows(_ text: String) -> [(line: Int, text: String)] {
    let normalized = normalize(text)
    let source = normalized.hasPrefix("\u{feff}") ? String(normalized.dropFirst()) : normalized
    let lines = source.components(separatedBy: "\n").map(content)
    let isProfile = lines.contains { $0.hasPrefix("[") && $0.hasSuffix("]") }
    var read = !isProfile
    var rows: [(line: Int, text: String)] = []
    for (index, row) in lines.enumerated() {
      if row.hasPrefix("["), row.hasSuffix("]") {
        read = row == "[Proxy]"
      } else if read, !row.isEmpty, !["#", ";", "//"].contains(where: row.hasPrefix) {
        rows.append((index + 1, row))
      }
    }
    return rows
  }

  private static func assignment(_ text: String) -> (String, String)? {
    guard let equal = text.firstIndex(of: "=") else { return nil }
    let key = text[..<equal].trimmingCharacters(in: .whitespaces)
    let value = text[text.index(after: equal)...].trimmingCharacters(in: .whitespaces)
    return key.isEmpty || value.isEmpty ? nil : (key, value)
  }

  static func policyModifiers(_ text: String, line: Int) throws -> [String] {
    let options = fields(text)
    guard !options.isEmpty, options.allSatisfy({ assignment($0) != nil }) else {
      throw ProfileLineError(line: line, reason: "Expected key=value options in external-policy-modifier.")
    }
    return options
  }

  // Importers share the native [Proxy] parser. Never copy other profile
  // sections (in particular [Rule], [Script] or [General]) from a provider.
  private static func externalProxy(name: String, value: String, modifiers: [String], line: Int,
                                    warnings: inout [String]) throws -> [String: Any] {
    var options = fields(value)
    if !modifiers.isEmpty {
      let keys = Set(modifiers.compactMap { assignment($0)?.0 })
      options = Array(options.prefix(3)) + options.dropFirst(3).filter { option in
        guard let (key, _) = assignment(option) else { return true }
        return !keys.contains(key)
      } + modifiers
    }
    let proxy = try parseProxy(name: name, fields: options, warnings: &warnings, line: line)
    return proxy
  }

  static func validatePolicyResource(_ text: String) throws {
    for (line, row) in policyResourceRows(text) {
      guard let (name, value) = assignment(row), !reservedExternalNames.contains(name), !name.hasPrefix("DEVICE:") else { continue }
      var warnings: [String] = []
      if (try? externalProxy(name: name, value: value, modifiers: [], line: line, warnings: &warnings)) != nil { return }
    }
    throw AppError("The policy resource contains no supported proxy entries.")
  }

  mutating func assemblePolicyGroups(_ specs: [PolicyGroupSpec], resources: [String: String],
                                     names: Set<String>, keyStore: [String: String]) throws {
    let groupByName = Dictionary(uniqueKeysWithValues: specs.map { ($0.name, $0.index) })
    let localNames = policies.compactMap { $0["name"] as? String }
    var occupied = names
    var external = [[String]](repeating: [], count: specs.count)
    for spec in specs where spec.path != nil {
      guard let body = resources[spec.name] else { continue }
      for (line, row) in Self.policyResourceRows(body) {
        let location = "Policy group '\(spec.name)', resource line \(line)"
        guard let (original, value) = Self.assignment(row) else {
          warnings.append("\(location): Invalid proxy declaration.")
          continue
        }
        if original == "DIRECT" { continue }
        guard !Self.reservedExternalNames.contains(original), !original.hasPrefix("DEVICE:") else {
          warnings.append("\(location): Skipped reserved policy name '\(original)'.")
          continue
        }
        guard spec.includes(original) else { continue }
        let name = spec.prefix + original
        guard !occupied.contains(name), !Self.reservedExternalNames.contains(name), !name.hasPrefix("DEVICE:") else {
          warnings.append("\(location): Skipped duplicate or reserved policy name '\(name)'.")
          continue
        }
        do {
          var proxy = try Self.externalProxy(name: name, value: value, modifiers: spec.modifiers,
                                             line: line, warnings: &warnings)
          if let key = proxy.removeValue(forKey: "private-key") as? String {
            guard let material = keyStore[key] else { throw AppError("Unknown SSH key.") }
            proxy["private-key-base64"] = material
          }
          policies.append(proxy)
          occupied.insert(name)
          external[spec.index].append(name)
        } catch {
          warnings.append("\(location): Skipped '\(name)'. \(error.localizedDescription)")
        }
      }
    }

    var cache: [Int: [String]] = [:]
    var path: [Int] = []
    var cyclic: Set<Int> = []
    func members(_ index: Int) -> [String] {
      if let result = cache[index] { return result }
      if let start = path.firstIndex(of: index) {
        cyclic.formUnion(path[start...])
        let chain = (path[start...] + [index]).map { specs[$0].name }.joined(separator: " → ")
        warnings.append("Cyclic include-other-group: " + chain)
        return []
      }
      path.append(index)
      defer { path.removeLast() }
      let spec = specs[index]
      var ordered: [String] = []
      var seen: Set<String> = []
      func append(_ name: String) {
        if seen.insert(name).inserted { ordered.append(name) }
      }
      for name in spec.explicitMembers { append(name) }
      for name in spec.includeGroups {
        if let other = groupByName[name] {
          for member in members(other) where spec.includes(member) { append(member) }
        } else {
          warnings.append("Line \(spec.line): Unknown included policy group '\(name)'.")
        }
      }
      if spec.includeAll {
        for name in localNames where spec.includes(name) { append(name) }
      }
      for name in external[index] { append(name) }
      let result = cyclic.contains(index) ? [] : ordered
      cache[index] = result
      return result
    }
    for spec in specs {
      let resolved = members(spec.index)
      if resolved.isEmpty {
        // Native groups require at least one member. Reject until the provider
        // supplies an eligible policy; a missing subscription must never dial DIRECT.
        groups[spec.index] = ["name": spec.name, "type": "select", "proxies": ["REJECT"]]
        warnings.append("Line \(spec.line): '\(spec.name)' has no usable policies and will reject connections.")
      } else {
        groups[spec.index]["proxies"] = resolved
      }
    }
  }
}
