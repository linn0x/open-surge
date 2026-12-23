import SwiftUI
import UniformTypeIdentifiers

struct HTTPSettings: View {
  @ObservedObject var engine: Engine
  let decrypt: Bool
  let edit: () -> Void
  @State private var section = "URL Rewrite"
  @State private var selection: Int?
  @State private var editing: ProfileEditRequest?
  @State private var showHosts = false
  @State private var filter = ""
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack(alignment: .top) {
        DebugSwitch(engine: engine)
        Spacer()
        Button("Edit Profile…", action: edit)
          .buttonStyle(GlassButtonStyle())
      }
      Divider()
      if decrypt {
        HStack {
          Text("Hostnames").font(.headline)
          Spacer()
          GlassActionBar {
            Button("Export CA Certificate…") {
              do { try engine.exportCA() } catch { engine.error = error.localizedDescription }
            }
            .buttonStyle(GlassButtonStyle())
            Button("Edit Hostnames…") { showHosts = true }
              .buttonStyle(GlassButtonStyle())
              .disabled(engine.busy || engine.debugPort != nil)
          }
        }
        Text("Matching hosts are decrypted for clients that trust the exported CA.").font(.callout)
          .foregroundStyle(.secondary)
        List(engine.profile.decryptHosts, id: \.self) { Text($0).textSelection(.enabled) }
          .scrollContentBackground(.hidden)
          .overlay {
            if engine.profile.decryptHosts.isEmpty {
              GlassEmptyState(
                icon: "lock.open",
                title: "No hostnames configured",
                subtitle: "Add hostnames or wildcard patterns to decrypt HTTPS traffic."
              )
            }
          }
          .glassSurface(cornerRadius: 12, level: .card)
      } else {
        GlassSegmentedPill(
          options: ["URL Rewrite", "Header Rewrite", "Body Rewrite", "Map Local"],
          selection: $section
        ) { $0 }
        let rows = ProfileDocument(engine.source).entries.filter {
          $0.section == section
            && (filter.isEmpty || $0.value.localizedCaseInsensitiveContains(filter))
        }
        HStack {
          Text(plural(rows.count, "entry", "entries")).foregroundStyle(.secondary)
          Spacer()
          GlassSearchField(placeholder: "Search", text: $filter, height: 28).frame(width: 190)
        }
        Table(rows, selection: $selection) {
          TableColumn("#") { Text("\($0.id + 1)") }.width(42)
          TableColumn("Expression", value: \.value)
        }
        .scrollContentBackground(.hidden)
        .alternatingRowBackgrounds(.enabled)
        .overlay {
          if rows.isEmpty {
            GlassEmptyState(
              icon: "pencil.and.outline",
              title: filter.isEmpty ? "No \(section.lowercased()) entries" : "No matching entries"
            )
          }
        }
        .contextMenu(forSelectionType: Int.self) { ids in
          if let row = rows.first(where: { ids.contains($0.id) }) {
            Button("Copy Expression") { copyText(row.value) }
            Button("Edit…") { editing = ProfileEditRequest(section, entry: row) }.disabled(!canEdit)
          }
        } primaryAction: { ids in
          if canEdit, let row = rows.first(where: { ids.contains($0.id) }) {
            editing = ProfileEditRequest(section, entry: row)
          }
        }
        .glassSurface(cornerRadius: 12, level: .card)
        let row = rows.first { $0.id == selection }
        GlassActionBar {
          Button {
            editing = ProfileEditRequest(section)
          } label: {
            Image(systemName: "plus")
          }
          .buttonStyle(GlassButtonStyle(iconOnly: true))
          .accessibilityLabel("Add Entry")
          Button {
            if let row { remove(row) }
          } label: {
            Image(systemName: "minus")
          }
          .buttonStyle(GlassButtonStyle(iconOnly: true))
          .accessibilityLabel("Remove Entry")
          .disabled(row == nil)
          Button("Edit…") { if let row { editing = ProfileEditRequest(section, entry: row) } }
            .buttonStyle(GlassButtonStyle())
            .disabled(row == nil)
          if engine.debugPort != nil {
            Text("Stop the debug proxy to edit these entries.").font(.caption).foregroundStyle(
              .secondary)
          }
        }.disabled(!canEdit)
      }
    }.onChange(of: section) { _, _ in
      selection = nil
      filter = ""
    }
    .sheet(item: $editing) { ProfileEntryEditor(engine: engine, request: $0) }
    .sheet(isPresented: $showHosts) { HostnamesEditor(engine: engine) }
  }
  private var canEdit: Bool { !engine.busy && engine.debugPort == nil && !engine.debugStarting }
  private func remove(_ row: ProfileEntry) {
    Task {
      do {
        let text = try ProfileDocument(engine.source).update(
          section: section, original: row, value: nil)
        try await engine.apply(text)
        selection = nil
      } catch { engine.error = error.localizedDescription }
    }
  }
}

struct HostnamesEditor: View {
  @Environment(\.colorScheme) private var scheme
  @ObservedObject var engine: Engine
  @Environment(\.dismiss) private var dismiss
  @State private var text: String
  @State private var errorText = ""
  @State private var originalName: String
  @State private var original: [String]
  init(engine: Engine) {
    self.engine = engine
    _originalName = State(initialValue: engine.profileName)
    _original = State(initialValue: engine.profile.decryptHosts)
    _text = State(initialValue: engine.profile.decryptHosts.joined(separator: "\n"))
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Text("HTTPS Decryption Hostnames").font(.title2.bold())
      Text("Enter one hostname pattern per line. Wildcards (*.example.com) and exclusions (-host.example.com) are supported.")
        .font(.callout)
        .foregroundStyle(.secondary)
      TextEditor(text: $text)
        .font(.system(.body, design: .monospaced))
        .scrollContentBackground(.hidden)
        .padding(6)
        .glassSurface(cornerRadius: 10, level: .inset)
      Text("To trust decrypted HTTPS connections, export the CA certificate, open it in Keychain Access, and set Trust → When using this certificate to \"Always Trust\".")
        .font(.caption)
        .foregroundStyle(.secondary)
      if !errorText.isEmpty {
        Text(errorText).foregroundStyle(GlassPalette.danger(dark: scheme == .dark))
      }
      GlassActionBar {
        Button("Export CA Certificate…") {
          do {
            try engine.exportCA()
          } catch {
            errorText = error.localizedDescription
          }
        }
        .buttonStyle(GlassButtonStyle())
        Spacer()
        Button("Cancel") { dismiss() }
          .buttonStyle(GlassButtonStyle(prominence: .standard))
          .keyboardShortcut(.cancelAction)
        Button("Save") { Task { await save() } }
          .buttonStyle(GlassButtonStyle(prominence: .accent))
          .keyboardShortcut(.defaultAction)
          .disabled(engine.busy)
      }
    }.padding(22).frame(width: 500, height: 390)
  }
  private func save() async {
    let hosts = text.components(separatedBy: .newlines).map {
      $0.trimmingCharacters(in: .whitespaces)
    }.filter { !$0.isEmpty }
    do {
      guard originalName == engine.profileName, original == engine.profile.decryptHosts else {
        throw AppError("The hostname list has changed. Reopen it to edit the current version.")
      }
      var source = engine.source
      let items = ProfileDocument(source).entries.filter {
        $0.section == "MITM" && $0.assignment?.name == "hostname"
      }
      if hosts.isEmpty {
        for item in items.reversed() {
          source = try ProfileDocument(source).update(section: "MITM", original: item, value: nil)
        }
      } else {
        guard !hosts.contains(where: { $0.contains(",") || $0.contains(where: \.isWhitespace) }) else {
          throw AppError("Enter one hostname pattern per line without commas or spaces.")
        }
        source = try ProfileDocument(source).update(
          section: "MITM", original: items.last,
          value: "hostname = " + hosts.joined(separator: ", "))
      }
      try await engine.apply(source)
      dismiss()
    } catch { errorText = error.localizedDescription }
  }
}

struct CapturePage: View {
  @ObservedObject var engine: Engine
  @State private var tab = "HTTP"
  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      GlassSegmentedPill(options: ["HTTP", "Connections"], selection: $tab) {
        $0 == "HTTP" ? "HTTP Capture" : "Connections"
      }
      if tab == "Connections" {
        Records(engine: engine, events: false)
      } else {
        DebugSwitch(engine: engine)
        HTTPTable(engine: engine)
      }
    }
  }
}
extension HTTPRecord {
  fileprivate var summary: String { method + " " + url + "\nHTTP " + status + "\n" + details }
  fileprivate var host: String? { URL(string: url)?.host }
}
struct HTTPTable: View {
  @ObservedObject var engine: Engine
  var externalSearch: String? = nil
  var embedded: Bool = false
  @State private var selected: UUID?
  @State private var search = ""
  @State private var failuresOnly = false
  @State private var draft: RuleDraft?
  @State private var expanded: HTTPRecord?
  @State private var message: String?
  private var activeSearch: String {
    embedded ? (externalSearch ?? search) : search
  }
  private var records: [HTTPRecord] {
    engine.live.transactions.filter { row in
      (!failuresOnly || (Int(row.status) ?? 0) >= 400)
        && (activeSearch.isEmpty
          || [row.url, row.method, row.status, row.details].contains {
            $0.localizedCaseInsensitiveContains(activeSearch)
          })
    }
  }
  private var current: HTTPRecord? { records.first { $0.id == selected } }
  private var requestTable: some View {
    Table(records, selection: $selected) {
      TableColumn("Time") { Text($0.time, style: .time).monospacedDigit() }.width(85)
      TableColumn("Method", value: \.method).width(62)
      TableColumn("URL", value: \.url)
      TableColumn("Status", value: \.status).width(58)
    }
    .scrollContentBackground(.hidden)
    .alternatingRowBackgrounds(.enabled)
    .overlay {
      if records.isEmpty {
        GlassEmptyState(
          icon: "viewfinder",
          title: engine.live.transactions.isEmpty ? "No captured HTTP requests" : "No matching requests",
          subtitle: engine.debugPort == nil
            ? "Enable HTTP Capture to record HTTP and decrypted HTTPS traffic." : nil
        )
      }
    }
    .contextMenu(forSelectionType: UUID.self) { ids in
      if let row = records.first(where: { ids.contains($0.id) }) {
        Button("Inspect Request") { expanded = row }
        Button("Copy URL") { copyText(row.url) }
        Button("Copy Details") { copyText(row.summary) }
        if let host = row.host { Button("Create Rule for Host…") { draft = ruleForHost(host) } }
      }
    } primaryAction: { ids in
      expanded = records.first(where: { ids.contains($0.id) })
    }
    .glassSurface(cornerRadius: 12, level: .card)
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack {
        Text(plural(records.count, "request")).foregroundStyle(.secondary)
        GlassToggleButton(
          title: "Errors",
          systemImage: "exclamationmark.triangle",
          isOn: $failuresOnly,
          size: embedded ? .compact : .regular
        )
        Spacer()
        if !embedded {
          GlassSearchField(placeholder: "Filter requests", text: $search, height: 28)
            .frame(maxWidth: 220)
        }
        GlassActionBar {
          GlassTextMenu(title: "Export", size: embedded ? .compact : .regular) {
            Button("Export JSON…") { export() }
            Button("Export HAR…") { exportHAR() }
          }
          .disabled(records.isEmpty)
          if !embedded {
            Button("Clear") {
              engine.live.transactions = []
              selected = nil
            }
            .buttonStyle(GlassButtonStyle())
            .disabled(engine.live.transactions.isEmpty)
          }
        }
      }
      GeometryReader { proxy in
        if let current {
          let spacing: CGFloat = 10
          let usable = max(260, proxy.size.height - spacing)
          let detailsHeight = max(130, usable * 0.45)
          let tableHeight = max(130, usable - detailsHeight)
          VStack(alignment: .leading, spacing: spacing) {
            requestTable
              .frame(height: tableHeight)
            HTTPDetails(row: current)
              .frame(minHeight: 130)
              .frame(height: detailsHeight)
          }
        } else {
          requestTable
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
      }
      .frame(minHeight: current == nil ? 160 : 270)
      GlassActionBar {
        Button("Inspect") { expanded = current }
          .buttonStyle(GlassButtonStyle())
          .disabled(current == nil)
        Button("Copy URL") { if let current { copyText(current.url) } }
          .buttonStyle(GlassButtonStyle())
          .disabled(current == nil)
        Button("Create Rule…") { if let host = current?.host { draft = ruleForHost(host) } }
          .buttonStyle(GlassButtonStyle())
          .disabled(current?.host == nil)
        Spacer()
      }
    }.sheet(item: $draft) { RuleEditor(engine: engine, draft: $0) }
      .sheet(item: $expanded) { row in HTTPDetailWindow(row: row) }
      .alert(
        "Export Requests",
        isPresented: Binding(get: { message != nil }, set: { if !$0 { message = nil } })
      ) {
        Button("OK") { message = nil }
      } message: {
        Text(message ?? "")
      }
  }
  private func export() {
    let panel = NSSavePanel()
    panel.nameFieldStringValue = "HTTP Capture.json"
    panel.allowedContentTypes = [.json]
    guard panel.runModal() == .OK, let url = panel.url else { return }
    let formatter = ISO8601DateFormatter()
    let data = records.map { r in
      [
        "time": formatter.string(from: r.time), "method": r.method, "url": r.url,
        "status": r.status, "responsePreview": r.details,
      ]
    }
    do {
      try JSONSerialization.data(
        withJSONObject: data, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
      ).write(to: url, options: .atomic)
    } catch { message = error.localizedDescription }
  }
  private func exportHAR() {
    do {
      try engine.exportHAR(records: records)
    } catch {
      message = error.localizedDescription
    }
  }
}
private struct HTTPDetailWindow: View {
  let row: HTTPRecord
  @Environment(\.dismiss) private var dismiss
  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Text("Request Details").font(.title2.bold())
      HTTPDetails(row: row)
      GlassActionBar {
        Button("Copy Details") { copyText(row.summary) }
          .buttonStyle(GlassButtonStyle(prominence: .standard))
        Spacer()
        Button("Done") { dismiss() }
          .buttonStyle(GlassButtonStyle(prominence: .accent))
          .keyboardShortcut(.defaultAction)
      }
    }.padding(22).frame(width: 620, height: 430)
  }
}
private struct HTTPDetails: View {
  let row: HTTPRecord
  var body: some View {
    ScrollView {
      Text(row.summary)
        .font(.system(.callout, design: .monospaced))
        .textSelection(.enabled)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
    }
    .glassSurface(cornerRadius: 10, level: .inset)
  }
}
