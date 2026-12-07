import Foundation
import Network

struct AppError: LocalizedError {
  let message: String
  init(_ message: String) { self.message = message }
  var errorDescription: String? { message }
}

struct ProfileLineError: LocalizedError {
  let line: Int
  let reason: String
  var errorDescription: String? { "Line \(line) · \(reason)" }
}

struct Route: Identifiable {
  let id: Int  // Source line, including comments and blank lines.
  let type: String
  let value: String
  let policy: String
  let enabled: Bool
  let engineRule: String
  let flags: [String]
}

struct LoopbackAPI: Equatable {
  let key: String
  let port: Int
}

struct Profile {
  static let initial = """
    [General]
    loglevel = notify

    [Proxy Group]
    Select = select, DIRECT, REJECT

    [Rule]
    DOMAIN,blocked.example,REJECT
    DOMAIN-SUFFIX,localhost,DIRECT
    FINAL,Select
    """

  var headerRules: [String] = []
  var bodyRules: [String] = []
  var localMaps: [String] = []
  var portForwards: [[String: String]] = []
  var rewrites: [String] = []
  var decryptHosts: [String] = []
  var rules: [Route] = []
  var inlineRuleSets: [String: [String]] = [:]
  var policies: [[String: Any]] = []
  var groups: [[String: Any]] = []
  var hosts: [String: String] = [:]
  var panels: [String: [String: String]] = [:]
  var ruleScripts: [String: [String: Any]] = [:]
  var inboundSnell: [String: Any] = [:]
  var managedDevices: [String: [String: String]] = [:]
  var deviceServer: [String: String] = [:]
  var ponteHostnameBridge: String?
  var ponteDeviceBridges: [String: String] = [:]
  var ponteBridgePolicies: [String] {
    policies.compactMap { policy in
      guard let kind = policy["type"] as? String, ["http", "socks5"].contains(kind),
            policy["tls"] as? Bool != true, policy["dialer-proxy"] == nil,
            let host = policy["server"] as? String else { return nil }
      let v4 = IPv4Address(host)?.rawValue
      let v6 = IPv6Address(host)?.rawValue
      guard v4?.first == 127 || v6 == IPv6Address.loopback.rawValue ||
        (v6?.prefix(12) == Data([0,0,0,0,0,0,0,0,0,0,255,255]) && v6?[12] == 127) else { return nil }
      return policy["name"] as? String
    }
  }
  var ponteClientProxy: String?
  var ponteServerProxies: [String] = []
  var geoIPSource: URL?
  var disableGeoIPUpdates = false
  var mayUseCountryDatabase: Bool {
    geoIPSource != nil || rules.contains { rule in
      guard rule.enabled else { return false }
      switch rule.type {
      case "GEOIP": return !["LAN", "PRIVATE"].contains(rule.value.uppercased())
      case "RULE-SET": return true
      case "AND", "OR", "NOT":
        return rule.value.range(of: #"\(\s*(GEOIP|RULE-SET)\s*,"#,
          options: [.regularExpression, .caseInsensitive]) != nil
      default: return false
      }
    }
  }
  var dns: [String] = []
  var alwaysRealIP: [String] = []
  var resourceDNSHosts = Set<String>()
  var encryptedDNS: [String] = []
  var encryptedDNSSkipVerify = false
  var ipv6 = true
  var dhcpLeaseTimes: [String: Int] = [:]
  var httpAPI: LoopbackAPI?
  var warnings: [String] = []
  var skipProxy: [String] = []
  var testTimeout: TimeInterval = 0
  static func validTestTimeout(_ raw: String) -> TimeInterval? {
    guard let seconds = TimeInterval(raw), seconds >= 0, seconds <= Double(Int64.max / 1_000_000_000) else { return nil }
    return seconds
  }
  // The core probes up to six group members concurrently. Allow the local
  // control request to finish after the last batch reports its results.
  static func probeRequestBudget(members: [String], policies: [[String: Any]], global: TimeInterval,
                                 explicit: TimeInterval = 0, group: Bool) -> TimeInterval {
    let fallback = global > 0 ? global : (group ? 4.0 : 5.0)
    let names = Set(members)
    var longest = TimeInterval.zero
    var configured = 0
    if explicit > 0 {
      longest = explicit
    } else {
      for node in policies {
        if let name = node["name"] as? String, names.contains(name),
           let seconds = node["test-timeout"] as? Double, seconds > 0 {
          configured += 1
          longest = max(longest, seconds)
        }
      }
      if configured < names.count || names.isEmpty { longest = max(longest, fallback) }
    }
    return 3 + longest * Double(max(1, (members.count + 5) / 6))
  }
  var proxyTestURL = "http://www.gstatic.com/generate_204"
  var internetTestURL = "http://www.gstatic.com/generate_204"
  var mitmSkipServerCertVerify = false
  private var level = "info"

  static func normalize(_ text: String) -> String {
    text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
  }

  private static func isManagedConfigDirective(_ line: String) -> Bool {
    let keyword = "#!MANAGED-CONFIG"
    guard line.count >= keyword.count,
      line.prefix(keyword.count).caseInsensitiveCompare(keyword) == .orderedSame
    else { return false }
    let rest = line.dropFirst(keyword.count)
    return rest.isEmpty || rest.first?.isWhitespace == true
  }

  var policyPaths: [PolicyPath] = []

  init(_ text: String, policyResources: [String: String] = [:]) throws {
    var keyStore: [String: String] = [:]
    var section = ""
    var snellServerLine: Int?
    var names: Set<String> = ["DIRECT", "REJECT", "REJECT-TINYGIF", "REJECT-DROP", "REJECT-NO-DROP"]
    var groupSpecs: [PolicyGroupSpec] = []
    let knownSections = [
      "General", "DHCP", "Proxy", "Proxy Group", "Host", "Rule", "URL Rewrite", "MITM", "Header Rewrite",
      "Body Rewrite", "Map Local", "Keystore", "Port Forwarding", "Script", "Panel", "Ponte", "Open Surge Ponte Bridge", "Open Surge Devices", "Open Surge Device Server",
    ]
    for (i, raw) in Self.normalize(text).components(separatedBy: "\n").enumerated() {
      let fail = { (reason: String) in ProfileLineError(line: i + 1, reason: reason) }
      let cleanedRaw = i == 0 && raw.hasPrefix("\u{feff}") ? String(raw.dropFirst()) : raw
      var line: String
      do { line = try ModuleRequirement.line(cleanedRaw) } catch { throw fail(error.localizedDescription) }
      if section.isEmpty, Self.isManagedConfigDirective(line) { continue }
      if line.hasPrefix("#!") {
        throw fail("Profile directives are not supported in this version.")
      }
      let disabled = section == "Rule" && line.hasPrefix("#- ")
      if disabled { line = String(line.dropFirst(3)) }
      if line.isEmpty || ["#", ";", "//"].contains(where: line.hasPrefix) { continue }
      line = Profile.content(line)
      if line.hasPrefix("[") && line.hasSuffix("]") {
        section = String(line.dropFirst().dropLast())
        if section.hasPrefix("Ruleset ") {
          let name = String(section.dropFirst(8)).trimmingCharacters(in: .whitespaces)
          guard !name.isEmpty, !["SYSTEM", "LAN"].contains(name), inlineRuleSets[name] == nil else {
            throw fail("Expected a unique rule set name.")
          }
          section = "Ruleset " + name
          inlineRuleSets[name] = []
          continue
        }
        if section == "Snell Server" { snellServerLine = i + 1; continue }
        if ["SSID Setting", "IP Rewrite", "Testing", "MTProto"].contains(section)
          || section.hasPrefix("WireGuard ") || section.hasPrefix("Tailscale ") {
          throw fail("Unsupported section [\(section)].")
        }
        continue
      }
      if section == "Snell Server" {
        let pair = line.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
        if pair.first == "version", (pair.count != 2 || !["1", "6"].contains(pair[1])) {
          throw fail("Snell Server version must be 1 or 6.")
        }
        guard pair.count == 2 else {throw fail("Expected a Snell Server setting.")}
        switch pair[0] {
        case "version", "port":
          guard let n = Int(pair[1]) else { throw fail("Expected an integer.") }
          inboundSnell[pair[0]] = n
        case "interface", "psk", "mode": inboundSnell[pair[0]] = pair[1]
        default: throw fail("Unknown Snell Server setting.")
        }
        continue
      }
      if section.hasPrefix("Ruleset ") {
        inlineRuleSets[String(section.dropFirst(8)), default: []].append(line)
        continue
      }
      // Future sections stay in the source document and have no runtime effect.
      if !section.isEmpty && !knownSections.contains(section) { continue }
      if section == "Port Forwarding" {
        let parts = line.split(maxSplits: 2, whereSeparator: { $0.isWhitespace }).map(String.init)
        guard parts.count >= 2 else { throw fail("Expected a listening endpoint and a TCP target.") }
        var forward = ["listen": parts[0], "target": parts[1]]
        if parts.count == 3 {
          guard parts[2].hasPrefix("policy=") else { throw fail("Expected policy=<name>.") }
          let policy = String(parts[2].dropFirst(7)).trimmingCharacters(in: .whitespaces)
          guard !policy.isEmpty else { throw fail("Expected a policy name.") }
          forward["policy"] = policy
        }
        portForwards.append(forward)
        continue
      }
      if section == "Header Rewrite" {
        headerRules.append(line)
        continue
      }
      if section == "Body Rewrite" {
        bodyRules.append(line)
        continue
      }
      if section == "Map Local" {
        localMaps.append(line)
        continue
      }
      if section == "URL Rewrite" {
        let fields = line.split(whereSeparator: { $0.isWhitespace })
        let allowedActions = [
          "302", "307", "header", "reject",
          "reject-200", "reject-img", "reject-tinygif", "reject-dict", "reject-array", "reject-no-drop",
        ]
        guard (2...3).contains(fields.count),
          fields.count == 2 || allowedActions.contains(String(fields[2])),
          (try? NSRegularExpression(pattern: String(fields[0]))) != nil
        else {
          throw fail("Invalid URL rewrite rule.")
        }
        rewrites.append(line)
        continue
      }
      if section == "Rule" {
        guard let parts = Self.ruleFields(line) else {
          throw fail("Unbalanced parentheses or quotes in rule.")
        }
        guard let type = parts.first else { throw fail("Missing rule type.") }
        let final = type == "FINAL"
        let accepted = [
          "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "DOMAIN-REGEX",
          "IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN", "SUBNET",
          "DEST-PORT", "SRC-PORT", "IN-PORT", "SRC-IP", "PROCESS-NAME",
          "HOSTNAME-TYPE", "PROTOCOL", "AND", "OR", "NOT", "DOMAIN-SET", "RULE-SET", "SCRIPT", "USER-AGENT", "URL-REGEX", "FINAL",
        ]
        guard accepted.contains(type) else { throw fail("Unknown rule type \(type).") }
        let count = final ? 2 : 3
        guard parts.count >= count, !parts.contains("") else { throw fail("Invalid rule arguments.") }
        var engineParts = Array(parts.prefix(count))
        for flag in parts.dropFirst(count) {
          switch flag {
          case "requires-resolve" where type == "SCRIPT",
               "extended-matching" where ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "RULE-SET", "DOMAIN-SET"].contains(type),
               "dns-failed" where final,
               "no-resolve" where ["IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN", "RULE-SET", "DOMAIN-SET"].contains(type):
            engineParts.append(flag)
          case "extended-matching", "pre-matching", "dns-failed":
            break
          case "notification", "notification-text", "no-resolve", "requires-resolve":
            throw fail("Unsupported rule option " + flag + " on " + type)
          default:
            if flag.hasPrefix("update-interval=") {
              guard ["RULE-SET", "DOMAIN-SET"].contains(type), Int32(flag.dropFirst("update-interval=".count)) != nil else {
                throw fail("Invalid rule set update interval.")
              }
              engineParts.append(flag)
            } else if flag.hasPrefix("notification-") {
              throw fail("Unsupported rule option " + flag)
            }
            // Surge preserves unknown rule parameters and ignores them during evaluation.
          }
        }
        let translation = ["FINAL": "MATCH", "DEST-PORT": "DST-PORT", "SRC-IP": "SRC-IP-CIDR"]
        engineParts[0] = translation[type] ?? type
        if type == "SRC-IP", !parts[1].contains("/") {
          engineParts[1] += parts[1].contains(":") ? "/128" : "/32"
        }
        rules.append(
          Route(
            id: i, type: type, value: final ? "" : parts[1],
            policy: parts[count - 1], enabled: !disabled,
            engineRule: engineParts.joined(separator: ","), flags: Array(parts.dropFirst(count))))
        continue
      }
      if section == "Script", let legacy = try ScriptSyntax.legacy(line) {
        try addScriptEntry(section: section, key: legacy.name, value: legacy.options, line: i)
        continue
      }
      guard let equal = line.firstIndex(of: "=") else { throw fail("Expected name = value.") }
      let key = line[..<equal].trimmingCharacters(in: .whitespaces)
      let value = line[line.index(after: equal)...].trimmingCharacters(in: .whitespaces)
      guard !key.isEmpty, !value.isEmpty else { throw fail("Empty name or value.") }
      let values = Self.fields(value)
      switch section {
      case "DHCP":
        switch key {
        case "min-lease-time", "default-lease-time", "max-lease-time":
          guard let seconds = UInt32(value), seconds > 0 else {throw fail("Expected a positive DHCP lease time in seconds.")}
          dhcpLeaseTimes[key]=Int(seconds)
        case "one-lease-per-client":
          guard value.lowercased()=="true" else {throw fail("The DHCP service supports one lease per client.")}
        case "ping-check":
          guard value.lowercased()=="false" else {throw fail("ICMP address probing is unavailable. Reserve known static addresses in the DHCP plan.")}
        default: throw fail("Unknown DHCP option "+key)
        }
      case "General":
        switch key {
        case "geoip-maxmind-url":
          guard let url = URL(string: value.trimmingCharacters(in: CharacterSet(charactersIn: "\""))),
                ["https", "http"].contains(url.scheme?.lowercased()), url.host?.isEmpty == false,
                url.absoluteString.utf8.count <= 16384 else { throw fail("Expected an HTTP(S) GeoIP database URL.") }
          geoIPSource = url
        case "disable-geoip-db-auto-update":
          guard let flag = Bool(value.lowercased()) else { throw fail("Expected true or false for " + key) }
          disableGeoIPUpdates = flag
        case "dns-server": dns = values
        case "always-real-ip":
          alwaysRealIP = values.map { $0.trimmingCharacters(in: CharacterSet(charactersIn: "\"")) }
            .filter { !$0.isEmpty }
        case "encrypted-dns-server", "doh-server": encryptedDNS = values
        case "skip-proxy":
          skipProxy = values.map { $0.trimmingCharacters(in: CharacterSet(charactersIn: "\"")) }
            .filter { !$0.isEmpty }
        case "proxy-test-url":
          proxyTestURL = value.trimmingCharacters(in: CharacterSet(charactersIn: "\""))
        case "test-timeout":
          guard let seconds = Self.validTestTimeout(value) else { throw fail("Invalid test-timeout.") }
          testTimeout = seconds
        case "internet-test-url":
          internetTestURL = value.trimmingCharacters(in: CharacterSet(charactersIn: "\""))
        case "ipv6", "encrypted-dns-skip-cert-verification", "doh-skip-cert-verification":
          guard let flag = Bool(value) else { throw fail("Expected true or false for " + key) }
          if key == "ipv6" { ipv6 = flag } else { encryptedDNSSkipVerify = flag }
        case "http-api":
          guard let at = value.lastIndex(of: "@"), at != value.startIndex else {
            throw fail("Expected an API key followed by @127.0.0.1:port.")
          }
          let endpoint = value[value.index(after: at)...].split(separator: ":")
          guard endpoint.count == 2, ["localhost", "127.0.0.1"].contains(String(endpoint[0])),
            let port = Int(endpoint[1]), (1...65535).contains(port) else {
            throw fail("The API listener must use a local IPv4 loopback address and port.")
          }
          httpAPI = LoopbackAPI(key: String(value[..<at]), port: port)
        case "http-api-tls", "http-api-web-dashboard", "http-api-mcp":
          guard value == "false" else { throw fail("Unsupported General option " + key + " = " + value) }
        case "loglevel":
          guard
            let mapped = [
              "notify": "info", "verbose": "debug", "info": "info",
              "warning": "warning", "error": "error",
            ][value]
          else {
            throw fail("Unknown log level.")
          }
          level = mapped
        case "exclude-simple-hostnames", "read-etc-hosts", "allow-wifi-access",
          "hijack-dns", "show-error-page-for-reject",
          "udp-policy-not-supported-behaviour", "ipv6-vif", "http-listen", "socks5-listen",
          "wifi-assist", "all-hybrid", "tls-provider", "compatibility-mode",
          "allow-hotspot-access", "enhanced-mode-by-rule", "include-all-networks",
          "tun-excluded-routes", "tun-included-routes", "force-http-engine-hosts",
          "use-default-policy-if-wifi-not-primary",
          "network-framework":
          break
        default:
          warnings.append("Line \(i + 1): Unknown [General] option '\(key)' was ignored.")
        }
      case "MITM":
        switch key {
        case "hostname":
          enum HostListOp { case replace, append, insert }
          var op: HostListOp = .replace
          var rawList = value
          if rawList.hasPrefix("%APPEND%") {
            op = .append
            rawList = String(rawList.dropFirst("%APPEND%".count)).trimmingCharacters(in: .whitespaces)
          } else if rawList.hasPrefix("%INSERT%") {
            op = .insert
            rawList = String(rawList.dropFirst("%INSERT%".count)).trimmingCharacters(in: .whitespaces)
          }
          let hostItems = Self.fields(rawList)
            .map { $0.trimmingCharacters(in: CharacterSet(charactersIn: "\"")) }
            .filter { !$0.isEmpty }
          guard hostItems.allSatisfy({
            !$0.isEmpty && $0 != "-" && $0.rangeOfCharacter(from: CharacterSet(charactersIn: "/: \t")) == nil
          }) else {
            throw fail("Invalid MITM hostname.")
          }
          switch op {
          case .replace: decryptHosts = hostItems
          case .append: decryptHosts.append(contentsOf: hostItems)
          case .insert: decryptHosts = hostItems + decryptHosts
          }
        case "skip-server-cert-verify":
          guard let flag = Bool(value.lowercased()) else {
            throw fail("Expected true or false for skip-server-cert-verify.")
          }
          mitmSkipServerCertVerify = flag
        case "enable", "h2", "tcp-connection", "ca-p12", "ca-passphrase", "hostname-disabled":
          break
        default:
          warnings.append("Line \(i + 1): Unknown [MITM] option '\(key)' was ignored.")
        }
      case "Script", "Panel":
        try addScriptEntry(section: section, key: key, value: value, line: i)
      case "Keystore":
        guard values.contains("type=openssh-private-key"), let field = values.first(where: { $0.hasPrefix("base64=") }),
          keyStore[key] == nil, Data(base64Encoded: String(field.dropFirst(7))) != nil else {
          throw fail("Expected a unique OpenSSH key with a base64 value.")
        }
        keyStore[key] = String(field.dropFirst(7))
      case "Open Surge Devices":
        guard managedDevices[key] == nil, let endpoint = values.first else {throw fail("Duplicate or missing device endpoint.")}
        var peer = ["endpoint": endpoint]
        for option in values.dropFirst() {
          let pair = option.split(separator: "=", maxSplits: 1)
          guard pair.count == 2, ["server-name","ca-file","cert-file","key-file"].contains(String(pair[0])), peer[String(pair[0])] == nil else {throw fail("Invalid self-managed device TLS setting.")}
          peer[String(pair[0])] = String(pair[1])
        }
        managedDevices[key] = peer
      case "Open Surge Device Server":
        guard ["listen","ca-file","cert-file","key-file"].contains(key) else {throw fail("Unknown self-managed device server setting.")}
        deviceServer[key == "listen" ? "endpoint" : key] = value
      case "Open Surge Ponte Bridge":
        guard values.count == 1, !value.isEmpty else { throw fail("Expected one loopback proxy policy name.") }
        if key == "hostname-proxy", ponteHostnameBridge == nil {
          ponteHostnameBridge = value
        } else if key.hasPrefix("DEVICE:") {
          let name = String(key.dropFirst(7)).lowercased()
          guard name.range(of: #"^[a-z0-9_-]{1,63}$"#, options: .regularExpression) != nil,
                ponteDeviceBridges[name] == nil else { throw fail("Invalid or duplicate Ponte device name.") }
          ponteDeviceBridges[name] = value
        } else { throw fail("Expected hostname-proxy or DEVICE:<name> in the Ponte bridge.") }
      case "Ponte":
        switch key {
        case "client-proxy-name":
          guard values.count == 1 else { throw fail("Expected one Ponte client relay policy.") }
          ponteClientProxy = values[0]
        case "server-proxy-name":
          guard !values.isEmpty, values.allSatisfy({ !$0.isEmpty }) else { throw fail("Expected Ponte server relay policies.") }
          ponteServerProxies = values
        default: throw fail("Unknown Ponte parameter " + key)
        }
      case "Host": hosts[key] = value
      case "Proxy Group":
        guard names.insert(key).inserted else { throw fail("Policy name already exists.") }
        guard values.count > 1,
          ["select", "url-test", "fallback", "load-balance", "smart", "subnet"].contains(values[0])
        else {
          throw fail("Unsupported policy group type.")
        }
        let rawType = values[0]
        let groupType = rawType == "subnet" ? "select" : rawType
        if rawType == "subnet" {
          warnings.append("Line \(i + 1): Policy group '\(key)' type 'subnet' was mapped to 'select'.")
        }
        var group: [String: Any] = ["name": key, "type": groupType]
        var spec = PolicyGroupSpec(index: groups.count, name: key, line: i + 1, explicitMembers: [])
        if groupType != "select" {
          group["interval"] = 600
        }
        for entry in values.dropFirst() {
          let pair = entry.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
          if pair.count == 1 {
            let member = entry.trimmingCharacters(in: CharacterSet(charactersIn: "\""))
            if !member.isEmpty { spec.explicitMembers.append(member) }
            continue
          }
          let opt = String(pair[0]).trimmingCharacters(in: .whitespaces)
          let rawVal = String(pair[1]).trimmingCharacters(in: .whitespaces)
          let unquoted = rawVal.trimmingCharacters(in: CharacterSet(charactersIn: "\""))
          switch opt {
          case "url":
            if groupType != "select" { group["url"] = unquoted }
          case "policy-priority" where groupType == "smart":
            group["policy-priority"] = unquoted
          case "evaluate-before-use" where groupType == "smart":
            guard let flag = Bool(unquoted) else { throw fail("Invalid evaluate-before-use.") }
            group["evaluate-before-use"] = flag
          case "interval", "tolerance":
            guard let n = Int(unquoted), n >= 0 else { throw fail("Invalid group option.") }
            if groupType != "select" { group[opt] = n }
          case "include-all-proxies":
            switch unquoted.lowercased() {
            case "true", "1": spec.includeAll = true
            case "false", "0": spec.includeAll = false
            default: throw fail("Invalid include-all-proxies.")
            }
          case "include-other-group":
            let refs = unquoted.split(separator: ",").map {
              $0.trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: "\""))
            }.filter { !$0.isEmpty }
            spec.includeGroups.append(contentsOf: refs)
          case "policy-regex-filter":
            do { spec.filter = try NSRegularExpression(pattern: unquoted) }
            catch { throw fail("Invalid policy-regex-filter.") }
          case "hidden", "no-alert", "timeout", "persistent", "no-auto-select":
            break
          case "policy-path":
            guard spec.path == nil, !unquoted.isEmpty else { throw fail("Expected one nonempty policy-path.") }
            spec.path = unquoted
          case "update-interval":
            if let seconds = Int32(unquoted) {
              spec.updateInterval = Int(seconds)
            } else {
              warnings.append("Line \(i + 1): Unrecognized policy update interval. Using the default of 86400 seconds.")
            }
          case "external-policy-name-prefix":
            guard !unquoted.contains("=") else { throw fail("A policy name prefix cannot contain '='.") }
            spec.prefix = unquoted
          case "external-policy-modifier":
            spec.modifiers = try Self.policyModifiers(unquoted, line: i + 1)
          default:
            if rawType == "subnet" && !unquoted.isEmpty {
              if !spec.explicitMembers.contains(unquoted) {
                spec.explicitMembers.append(unquoted)
              }
            } else {
              warnings.append("Line \(i + 1): Policy group '\(key)' option '\(opt)' was ignored.")
            }
          }
        }
        if let path = spec.path {
          policyPaths.append(PolicyPath(group: key, path: path, line: spec.line, updateInterval: spec.updateInterval))
        }
        groupSpecs.append(spec)
        groups.append(group)
      case "Proxy":
        if key == "DIRECT" { continue }
        if key == "REJECT" { throw fail("Cannot redefine internal policy name REJECT.") }
        guard names.insert(key).inserted else { throw fail("Policy name already exists.") }
        policies.append(try Self.parseProxy(name: key, fields: values, warnings: &warnings, line: i + 1, imported: false))
      default: throw fail("Place entries inside a supported section.")
      }
    }
    if let line = snellServerLine, inboundSnell["port"] == nil || inboundSnell["psk"] == nil {
      throw ProfileLineError(line: line, reason: "Snell Server requires port and psk.")
    }
    for i in groups.indices where groups[i]["type"] as? String != "select" && groups[i]["url"] == nil {
      groups[i]["url"] = proxyTestURL
    }
    for i in policies.indices {
      if let name = policies[i].removeValue(forKey: "private-key") as? String {
        guard let material = keyStore[name] else { throw AppError("Unknown SSH key " + name) }
        policies[i]["private-key-base64"] = material
      }
    }
    let bridgeNames = Array(ponteDeviceBridges.values) + [ponteHostnameBridge].compactMap { $0 }
    for name in bridgeNames where !ponteBridgePolicies.contains(name) {
      throw AppError("Ponte bridge requires a direct HTTP or SOCKS5 policy on a literal loopback IP: " + name)
    }
    let ports = bridgeNames.compactMap { name in policies.first(where: { $0["name"] as? String == name })?["port"] as? Int }
    if Set(ports).count != ports.count { throw AppError("Each Ponte device bridge needs a dedicated original Surge listener port.") }
    for ref in ponteServerProxies + [ponteClientProxy].compactMap({ $0 }) where !names.contains(ref) {
      throw AppError("Unknown Ponte relay policy " + ref)
    }
    func resolves(_ name: String) -> Bool {
      names.contains(name) || (name.hasPrefix("DEVICE:") && !name.dropFirst(7).trimmingCharacters(in: .whitespaces).isEmpty)
    }
    for forward in portForwards {
      if let policy = forward["policy"], !resolves(policy) && policy != "GLOBAL" {
        throw AppError("Unknown port forwarding policy " + policy)
      }
    }
    for spec in groupSpecs {
      for member in spec.explicitMembers where !resolves(member) {
        throw ProfileLineError(line: spec.line, reason: "Unknown group member: " + member)
      }
    }
    try assemblePolicyGroups(groupSpecs, resources: policyResources, names: names, keyStore: keyStore)
    for panel in panels.values {
      if let name = panel["script-name"], ruleScripts[name]?["type"] as? String != "generic" {
        throw AppError("Panel requires a generic script named " + name)
      }
    }
    let enabled = rules.filter(\.enabled)
    guard enabled.last?.type == "FINAL" else { throw AppError("Rules must end with FINAL.") }
    for rule in enabled where !resolves(rule.policy) {
      throw ProfileLineError(line: rule.id + 1, reason: "unknown policy " + rule.policy)
    }
  }

  var debugSettings: [String: Any] {
    [
      "Hosts": decryptHosts, "Rewrites": rewrites.joined(separator: "\n"),
      "Headers": headerRules, "Bodies": bodyRules, "Maps": localMaps,
      "SkipVerify": mitmSkipServerCertVerify,
    ]
  }

  static func ruleFields(_ line: String) -> [String]? {
    var parts: [String] = []
    var field = ""
    var depth = 0
    var quote: Character?
    var escaped = false
    for ch in line {
      if let current = quote {
        if escaped {
          escaped = false
        } else if ch == "\\" {
          escaped = true
        } else if ch == current {
          quote = nil
        }
      } else {
        switch ch {
        case "\"", "'": quote = ch
        case "(": depth += 1
        case ")":
          guard depth > 0 else { return nil }
          depth -= 1
        case "," where depth == 0:
          parts.append(field.trimmingCharacters(in: .whitespaces))
          field = ""
          continue
        default: break
        }
      }
      field.append(ch)
    }
    guard depth == 0, quote == nil else { return nil }
    parts.append(field.trimmingCharacters(in: .whitespaces))
    return parts
  }

  static func content(_ line: String) -> String {
    var quote: Character?
    var previous: Character?
    var escaped = false
    for i in line.indices {
      let ch = line[i]
      if let q = quote {
        if escaped {
          escaped = false
        } else if ch == "\\" {
          escaped = true
        } else if ch == q {
          quote = nil
        }
      } else if ch == "\"" || ch == "'" {
        quote = ch
      } else if previous?.isWhitespace == true
        && (ch == "#" || ch == ";" || line[i...].hasPrefix("//"))
      {
        return line[..<i].trimmingCharacters(in: .whitespaces)
      }
      previous = ch
    }
    return line.trimmingCharacters(in: .whitespaces)
  }

  static func fields(_ line: String) -> [String] {
    var quoted = false
    return line.split(omittingEmptySubsequences: false) { character in
      if character == "\"" { quoted.toggle() }
      return character == "," && !quoted
    }.map { $0.trimmingCharacters(in: .whitespaces) }
  }

  func config(port: Int, controller: Int, secret: String, mode: String, profileDirectory: URL? = nil,
              resourceURLs: [URL] = []) throws -> Data {
    var config: [String: Any] = [
      "mixed-port": port, "allow-lan": false, "bind-address": "127.0.0.1",
      "mode": mode, "secret": secret,
      "log-level": level, "ipv6": ipv6, "find-process-mode": "always", "hosts": hosts,
      "proxies": policies, "proxy-groups": groups, "proxy-test-url": proxyTestURL, "test-timeout": testTimeout,
      "dhcp": dhcpLeaseTimes, "rule-sets": inlineRuleSets, "port-forwarding": portForwards, "rule-scripts": ruleScripts,
      "rules": rules.filter(\.enabled).map(\.engineRule),
      "profile": ["store-selected": true],
    ]
    if !inboundSnell.isEmpty { config["snell-server"] = inboundSnell }
    if !alwaysRealIP.isEmpty { config["always-real-ip"] = alwaysRealIP }
    let resourceHosts = resourceDNSHosts.union(resourceURLs.compactMap(\.host))
      .union([geoIPSource?.host ?? "download.db-ip.com"])
    config["resource-dns-hosts"] = resourceHosts.sorted()
    if controller > 0 { config["external-controller"] = "127.0.0.1:\(controller)" }
    config["open-surge-devices"] = managedDevices
    if !deviceServer.isEmpty { config["open-surge-device-server"] = deviceServer }
    config["ponte"] = ["local-name": Host.current().localizedName ?? ProcessInfo.processInfo.hostName,
                       "hostname-bridge": ponteHostnameBridge ?? "", "device-bridges": ponteDeviceBridges,
                       "client-proxy-name": ponteClientProxy ?? "", "server-proxy-name": ponteServerProxies] as [String: Any]
    if let profileDirectory { config["profile-directory"] = profileDirectory.path }
    let database = profileDirectory.flatMap { GeoIPCountryDatabase(folder: $0, source: geoIPSource).current }
    if let database { config["geoip-country-database"] = database.path }
    if !dns.isEmpty || !encryptedDNS.isEmpty {
      config["dns"] = [
        "enable": true, "use-hosts": true,
        "nameserver": dns.map { $0 == "system" ? "system://" : $0 },
        "encrypted-nameserver": encryptedDNS, "skip-cert-verify": encryptedDNSSkipVerify,
      ]
    }
    return try JSONSerialization.data(withJSONObject: config)
  }
}
