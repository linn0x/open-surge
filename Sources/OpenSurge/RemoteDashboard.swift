import SwiftUI

enum RemoteRequestList: String, CaseIterable {
  case active, recent
  var title: String { self == .active ? "Active Requests" : "Recent Requests" }
}

struct RemoteRequest: Identifiable {
  let id: Int
  let fields: [String: Any]
  init(_ fields: [String: Any]) throws {
    guard let id = fields["id"] as? Int ?? (fields["id"] as? String).flatMap(Int.init) else {
      throw AppError("The server returned a request without a numeric ID.")
    }
    self.id = id
    self.fields = fields
  }

  func field(_ keys: String...) -> String {
    for key in keys {
      if let value = fields[key] as? String, !value.isEmpty { return value }
      if let value = fields[key] as? NSNumber { return value.stringValue }
    }
    return ""
  }
  var destination: String {
    let url = field("URL", "url")
    if !url.isEmpty { return url }
    let host = field("remoteHost", "remoteAddress")
    let port = field("remotePort")
    guard !host.isEmpty, !port.isEmpty else { return host }
    return (host.contains(":") && !host.hasPrefix("[") ? "[" + host + "]" : host) + ":" + port
  }
  var policy: String { field("policyName", "finalPolicy", "policy") }
  var process: String { field("processPath", "processName", "process") }
  var rule: String {
    [field("rule"), field("rulePayload")].filter { !$0.isEmpty }.joined(separator: " ")
  }
  func matches(_ search: String) -> Bool {
    search.isEmpty
      || [
        String(id), destination, process, policy, rule, field("remoteAddress"),
        field("sourceAddress"), field("method"), field("status"), field("interface"),
      ].contains { $0.localizedCaseInsensitiveContains(search) }
  }
  var details: String {
    guard
      let data = try? JSONSerialization.data(
        withJSONObject: fields, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
    else { return "" }
    return String(decoding: data, as: UTF8.self)
  }
}

private final class NoAPIRedirect: NSObject, URLSessionTaskDelegate {
  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
  ) {
    completionHandler(nil)
  }
}

final class RemoteDashboardClient: Identifiable {
  let id = UUID()
  let address: URL
  private let key: String
  private let session: URLSession

  init(address: String, key: String, configuration: URLSessionConfiguration = .ephemeral) throws {
    guard
      let components = URLComponents(
        string: address.trimmingCharacters(in: .whitespacesAndNewlines)),
      let scheme = components.scheme?.lowercased(), ["https", "http"].contains(scheme),
      let host = components.host, !host.isEmpty, components.user == nil, components.password == nil,
      components.query == nil, components.fragment == nil, let url = components.url
    else {
      throw AppError("Enter the HTTP or HTTPS address of the Surge API listener.")
    }
    guard !key.isEmpty, !key.contains(where: { $0.isNewline }) else {
      throw AppError("Enter the API key.")
    }
    self.address = url
    self.key = key
    configuration.httpShouldSetCookies = false
    configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
    configuration.timeoutIntervalForRequest = 8
    session = URLSession(
      configuration: configuration, delegate: NoAPIRedirect(), delegateQueue: nil)
  }
  deinit { session.invalidateAndCancel() }

  func requests(_ list: RemoteRequestList) async throws -> [RemoteRequest] {
    let data = try await call(list.rawValue)
    guard let payload = try JSONSerialization.jsonObject(with: data) as? [String: Any],
      let rows = payload["requests"] as? [[String: Any]]
    else { throw AppError("The response does not contain a Surge request list.") }
    return try rows.map(RemoteRequest.init)
  }
  func terminate(_ id: Int) async throws {
    _ = try await call("kill", body: ["id": id])
  }
  private func call(_ path: String, body: [String: Any]? = nil) async throws -> Data {
    let url = address.appendingPathComponent("v1").appendingPathComponent("requests")
      .appendingPathComponent(path)
    var req = URLRequest(url: url)
    req.setValue(key, forHTTPHeaderField: "X-Key")
    req.setValue("application/json", forHTTPHeaderField: "Accept")
    if let body {
      req.httpMethod = "POST"
      req.setValue("application/json", forHTTPHeaderField: "Content-Type")
      req.httpBody = try JSONSerialization.data(withJSONObject: body)
    }
    let (data, response) = try await session.data(for: req)
    guard let http = response as? HTTPURLResponse else {
      throw AppError("Invalid response from the Surge API.")
    }
    guard (200..<300).contains(http.statusCode) else {
      let payload = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
      let reason =
        payload?["error"] as? String ?? payload?["message"] as? String
        ?? HTTPURLResponse.localizedString(forStatusCode: http.statusCode)
      throw AppError("HTTP \(http.statusCode) · \(reason)")
    }
    return data
  }
}

struct RemoteDashboard: View {
  @Environment(\.colorScheme) private var scheme
  @Binding var client: RemoteDashboardClient?
  @AppStorage("remoteDashboardLastAddress") private var address = ""
  @State private var key = ""
  @State private var list = RemoteRequestList.active
  @State private var rows: [RemoteRequest] = []
  @State private var selection: Int?
  @State private var inspecting: RemoteRequest?
  @State private var search = ""
  @State private var status = ""
  @State private var connecting = false
  @State private var killing: Set<Int> = []
  @State private var actionError: String?
  @State private var connected = false

  var body: some View {
    if let client {
      VStack(alignment: .leading, spacing: 12) {
        HStack(spacing: 10) {
          HStack(spacing: 7) {
            Circle()
              .fill(connected ? GlassPalette.success(dark: scheme == .dark) : GlassPalette.warning(dark: scheme == .dark))
              .frame(width: 7, height: 7)
            Label(client.address.absoluteString, systemImage: "network")
              .font(.system(size: 12.5, weight: .medium))
              .lineLimit(1)
              .textSelection(.enabled)
          }
          Spacer()
          Button("Disconnect") {
            self.client = nil
            rows = []
            selection = nil
            connected = false
            status = ""
            key = ""
          }
          .buttonStyle(GlassButtonStyle(prominence: .destructive, size: .compact))
        }

        HStack(spacing: 10) {
          GlassSegmentedPill(
            options: RemoteRequestList.allCases,
            selection: $list,
            style: .toolbarTabs
          ) { $0.title }
          Spacer()
          GlassSearchField(placeholder: "Filter requests", text: $search, height: 28)
            .frame(maxWidth: 220)
        }

        if !status.isEmpty {
          Text(status)
            .font(.caption)
            .foregroundStyle(GlassPalette.danger(dark: scheme == .dark))
            .textSelection(.enabled)
        }

        let matches = rows.filter { $0.matches(search) }
        Table(matches, selection: $selection) {
          TableColumn("ID") { Text(String($0.id)).monospacedDigit() }
            .width(min: 45, ideal: 60, max: 85)
          TableColumn("Destination", value: \.destination)
          TableColumn("Process", value: \.process)
          TableColumn("Policy", value: \.policy)
          TableColumn("Rule", value: \.rule)
        }
        .scrollContentBackground(.hidden)
        .alternatingRowBackgrounds(.enabled)
        .overlay {
          if matches.isEmpty {
            GlassEmptyState(
              icon: "network",
              title: search.isEmpty ? "No remote requests" : "No matching requests",
              subtitle: search.isEmpty
                ? "Requests from the remote Surge API listener will appear here." : nil
            )
          }
        }
        .glassSurface(cornerRadius: 12, level: .inset)
        .contextMenu(forSelectionType: Int.self) { ids in
          if let row = matches.first(where: { ids.contains($0.id) }) {
            Button("Inspect Request") { inspecting = row }
            Button("Copy Destination") { copyText(row.destination) }
            if list == .active {
              Divider()
              Button("Terminate Request") { terminate(row, client: client) }
                .disabled(!connected || killing.contains(row.id))
            }
          }
        } primaryAction: { ids in
          inspecting = matches.first { ids.contains($0.id) }
        }

        let selected = matches.first { $0.id == selection }
        GlassActionBar {
          Text(plural(matches.count, "request"))
            .font(.system(size: 11.5, weight: .medium).monospacedDigit())
            .foregroundStyle(.secondary)
          Spacer()
          Button("Inspect") { inspecting = selected }
            .buttonStyle(GlassButtonStyle())
            .disabled(selected == nil)
          if list == .active {
            let terminateEnabled =
              connected && selected != nil && selected.map { !killing.contains($0.id) } == true
            Button("Terminate Request") { if let selected { terminate(selected, client: client) } }
              .buttonStyle(GlassButtonStyle(prominence: terminateEnabled ? .destructive : .standard))
              .disabled(!terminateEnabled)
          }
        }
      }
      .task(id: client.id.uuidString + list.rawValue) { await poll(client, list: list) }
      .sheet(item: $inspecting) { request in RemoteRequestDetails(request: request) }
      .alert(
        "Remote Request",
        isPresented: Binding(get: { actionError != nil }, set: { if !$0 { actionError = nil } })
      ) {
        Button("OK") { actionError = nil }
      } message: {
        Text(actionError ?? "")
      }
    } else {
      VStack(alignment: .leading, spacing: 14) {
        Text("Connect to Surge")
          .font(.title2.bold())
        Text("Enter the HTTP/HTTPS listener address and API key of a remote Surge instance.")
          .font(.callout)
          .foregroundStyle(.secondary)
        Form {
          TextField("Server", text: $address, prompt: Text("http://192.168.1.2:6171"))
          SecureField("API Key", text: $key)
        }
        .formStyle(.grouped)
        if !status.isEmpty {
          Text(status)
            .font(.caption)
            .foregroundStyle(GlassPalette.danger(dark: scheme == .dark))
            .textSelection(.enabled)
        }
        GlassActionBar {
          Spacer()
          Button(connecting ? "Connecting…" : "Connect") { Task { await connect() } }
            .buttonStyle(GlassButtonStyle(prominence: .accent))
            .keyboardShortcut(.defaultAction)
            .disabled(connecting || address.isEmpty || key.isEmpty)
        }
      }
      .padding(20)
      .frame(maxWidth: 480)
      .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .center)
    }
  }

  private func connect() async {
    guard !connecting else { return }
    connecting = true
    status = ""
    defer { connecting = false }
    do {
      let target = try RemoteDashboardClient(address: address, key: key)
      rows = try await target.requests(.active)
      list = .active
      selection = nil
      connected = true
      client = target
      key = ""
    } catch { status = error.localizedDescription }
  }
  private func poll(_ client: RemoteDashboardClient, list: RemoteRequestList) async {
    selection = nil
    rows = []
    status = ""
    connected = false
    while !Task.isCancelled {
      do {
        let result = try await client.requests(list)
        guard !Task.isCancelled else { return }
        rows = result
        connected = true
        status = ""
      } catch {
        guard !Task.isCancelled else { return }
        connected = false
        status = error.localizedDescription
      }
      do { try await Task.sleep(for: .seconds(2)) } catch { return }
    }
  }
  private func terminate(_ row: RemoteRequest, client: RemoteDashboardClient) {
    guard list == .active, connected, killing.insert(row.id).inserted else { return }
    Task {
      defer { killing.remove(row.id) }
      do {
        try await client.terminate(row.id)
        if self.client?.id == client.id && list == .active {
          rows.removeAll { $0.id == row.id }
          selection = nil
        }
      } catch { actionError = error.localizedDescription }
    }
  }
}

private struct RemoteRequestDetails: View {
  let request: RemoteRequest
  @Environment(\.dismiss) private var dismiss
  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Text("Request \(request.id)").font(.title2.bold())
      ScrollView([.vertical, .horizontal]) {
        Text(request.details)
          .font(.system(.body, design: .monospaced))
          .textSelection(.enabled)
          .frame(maxWidth: .infinity, alignment: .leading)
          .padding(12)
      }
      .glassSurface(cornerRadius: 12, level: .inset)

      GlassActionBar {
        Button("Copy Details") { copyText(request.details) }
          .buttonStyle(GlassButtonStyle())
        Spacer()
        Button("Done") { dismiss() }
          .buttonStyle(GlassButtonStyle(prominence: .accent))
          .keyboardShortcut(.defaultAction)
      }
    }
    .padding(20)
    .frame(width: 560, height: 430)
  }
}
