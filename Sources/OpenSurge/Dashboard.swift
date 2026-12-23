import Darwin
import SwiftUI

private enum SidebarGrouping: String, CaseIterable {
  case byClient = "By Client"
  case byHost = "By Host"
}

private enum SidebarSortOrder: String, CaseIterable {
  case activity = "Activity"
  case name = "Name"
  case traffic = "Traffic"
}

enum DashboardTab: String, CaseIterable, Identifiable {
  case recent = "Recent Requests"
  case active = "Active Connections"
  case dns = "DNS"
  case devices = "Devices"
  case traffic = "Traffic Statistics"
  case logbook = "Logbook"
  var id: Self { self }
}

private enum LogbookPane: String, CaseIterable {
  case events = "Event Log"
  case http = "HTTP Capture"
}

private struct SidebarFilterItem: Identifiable {
  let id: String
  let title: String
  var count: Int
  var traffic: Int64
}

struct Dashboard: View {
  @ObservedObject var engine: Engine
  var system: SystemProxy? = nil
  @Environment(\.colorScheme) private var scheme

  init(engine: Engine, system: SystemProxy? = nil, initialTab: DashboardTab = .recent) {
    _tab = State(initialValue: initialTab)
    self.engine = engine
    self.system = system
  }

  @State private var tab: DashboardTab
  @State private var grouping: SidebarGrouping = .byHost
  @State private var sidebarSort: SidebarSortOrder = .activity
  @State private var showFullPath = false
  @State private var sidebarLimit = 100
  @State private var sidebarFilter: String?
  @State private var search = ""

  @State private var history: [Connection] = []
  @State private var historyCursor = ""
  @State private var historyError = ""
  @State private var hiddenRecentKeys: Set<String> = []

  @State private var activeSelection: Connection.ID?
  @State private var recentSelection: Connection.ID?
  @State private var order = [KeyPathComparator(\Connection.start, order: .reverse)]
  @State private var updatesPaused = false
  @State private var pausedActive: [Connection]?
  @State private var pausedRecent: [Connection]?

  @State private var inspecting: Connection?
  @State private var inspectingArchived = false
  @State private var finishedInspection: Connection?
  @State private var ruleDraft: RuleDraft?
  @State private var closing: Set<String> = []
  @State private var alertMessage: String?

  @State private var logbookPane: LogbookPane = .events
  @State private var showingMitM = false
  @State private var showingRemote = false
  @State private var remote: RemoteDashboardClient?
  @State private var copiedDebugAddress = false
  @State private var liveDNSDisplayCount: Int?

  private var activeSource: [Connection] {
    pausedActive ?? engine.live.connections
  }

  private var recentSource: [Connection] {
    let rows = pausedRecent ?? history
    let hidden = hiddenRecentKeys
    return hidden.isEmpty ? rows : rows.filter { !hidden.contains($0.flowKey) }
  }

  private var sidebarItems: [SidebarFilterItem] {
    let byHost = grouping == .byHost
    let fullPath = showFullPath
    let sort = sidebarSort
    var items: [String: SidebarFilterItem] = [:]
    for rows in [activeSource, recentSource] {
      for row in rows {
        let key = byHost ? row.hostKey : row.clientKey
        if items[key] == nil {
          items[key] = SidebarFilterItem(id: key, title: byHost || fullPath ? key : row.shortClientName,
                                         count: 0, traffic: 0)
        }
        items[key]?.count += 1
        items[key]?.traffic += row.upload + row.download
      }
    }
    return items.values.sorted { lhs, rhs in
      switch sort {
      case .activity where lhs.count != rhs.count: return lhs.count > rhs.count
      case .traffic where lhs.traffic != rhs.traffic: return lhs.traffic > rhs.traffic
      default:
        // Host keys are network identifiers. Avoid locale collation on every packet snapshot.
        if byHost { return lhs.title < rhs.title }
        let order = lhs.title.localizedStandardCompare(rhs.title)
        return order == .orderedSame ? lhs.id < rhs.id : order == .orderedAscending
      }
    }
  }

  private func filteredConnections(archived: Bool) -> [Connection] {
    let base = archived ? recentSource : activeSource
    let search = self.search
    let sidebarFilter = self.sidebarFilter
    let grouping = self.grouping
    if sidebarFilter == nil && search.isEmpty {
      if order.count == 1, order.first?.keyPath == \Connection.start, order.first?.order == .reverse,
        zip(base, base.dropFirst()).allSatisfy({ $0.start >= $1.start }) { return base }
      return base.sorted(using: order)
    }
    return base.filter { c in
      let matchesSidebar: Bool
      if let sidebarFilter {
        matchesSidebar = (grouping == .byHost ? c.hostKey : c.clientKey) == sidebarFilter
      } else {
        matchesSidebar = true
      }
      return matchesSidebar && c.matches(search, archived: archived)
    }.sorted(using: order)
  }

  private func displayedItemCount(connectionCount: Int) -> Int {
    if showingRemote { return 0 }
    switch tab {
    case .recent, .active: return connectionCount
    case .dns: return liveDNSDisplayCount ?? dnsDisplayCount
    case .devices: return deviceSummaryRows.count
    case .traffic: return trafficItemCount
    case .logbook:
      return logbookPane == .events ? filteredEventEntries.count : filteredHTTPTransactions.count
    }
  }

  private var filteredHTTPTransactions: [HTTPRecord] {
    engine.live.transactions.filter { row in
      search.isEmpty
        || [row.url, row.method, row.status, row.details].contains {
          $0.localizedCaseInsensitiveContains(search)
        }
    }
  }

  private var filteredEventEntries: [Entry] {
    engine.live.entries.filter {
      search.isEmpty || $0.text.localizedCaseInsensitiveContains(search)
    }
  }

  private var dnsDisplayCount: Int {
    let observed = observedDNSRecords(from: activeSource + recentSource, search: search).count
    let hosts = ProfileDocument(engine.source).entries.filter {
      $0.section == "Host"
        && (search.isEmpty || $0.value.localizedCaseInsensitiveContains(search))
    }.count
    return observed + hosts
  }

  private var deviceSummaryRows: [ClientSummary] {
    let rows = ClientSummary.rows(activeSource + recentSource, by: .device)
    if search.isEmpty { return rows }
    return rows.filter { $0.id.localizedCaseInsensitiveContains(search) }
  }

  private var trafficItemCount: Int {
    activeSource.filter { search.isEmpty || $0.matches(search, archived: false) }.count
  }

  var body: some View {
    HStack(spacing: 0) {
      sidebar
      hairlineVertical
      mainArea
    }
    .ignoresSafeArea(.container, edges: .top)
    .background {
      ZStack {
        GlassWindowBackdrop(style: .dashboard)
        WindowGlassConfigurator()
      }
      .ignoresSafeArea()
    }
    .frame(minWidth: 860, minHeight: 540)
    .task(id: engine.running) {
      await pollHistoryLoop()
    }
    .onChange(of: grouping) { _, _ in
      sidebarFilter = nil
    }
    .sheet(item: $inspecting) { item in
      let archived = inspectingArchived
      let sameFlow: (Connection) -> Bool = { $0.id == item.id && $0.start == item.start }
      let live = !archived && engine.live.connections.contains(where: sameFlow)
      let current = (archived ? history : engine.live.connections).first(where: sameFlow) ?? item
      let resolved = finishedInspection ?? current
      ConnectionDetails(
        connection: resolved,
        active: live,
        onCreateRule: resolved.endpointHost.isEmpty ? nil : {
          inspecting = nil
          ruleDraft = ruleForHost(resolved.endpointHost)
        }
      )
      .task(id: live) {
        guard !archived, !live, engine.running, !item.start.isEmpty else { return }
        let result = try? await engine.api("/history")
        guard !Task.isCancelled, inspecting.map(sameFlow) == true else { return }
        let rows = result?["connections"] as? [[String: Any]] ?? []
        finishedInspection = rows.lazy.map(Connection.init).first(where: sameFlow)
      }
    }
    .sheet(item: $ruleDraft) { RuleEditor(engine: engine, draft: $0) }
    .sheet(isPresented: $showingMitM) { HostnamesEditor(engine: engine) }
    .alert(
      "Connection",
      isPresented: Binding(get: { alertMessage != nil }, set: { if !$0 { alertMessage = nil } })
    ) {
      Button("OK") { alertMessage = nil }
    } message: {
      Text(alertMessage ?? "")
    }
  }

  // MARK: - Sidebar

  private var sidebar: some View {
    VStack(alignment: .leading, spacing: 0) {
      VStack(alignment: .leading, spacing: 12) {
        GlassSegmentedPill(
          options: SidebarGrouping.allCases,
          selection: $grouping,
          style: .sidebarSwitch
        ) { $0.rawValue }

        VStack(alignment: .leading, spacing: 4) {
          Text("Requests")
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 8)

          sidebarRow(
            title: grouping == .byHost ? "All Hosts" : "All Clients",
            icon: grouping == .byHost ? "globe" : "desktopcomputer",
            selected: !showingRemote && sidebarFilter == nil
          ) {
            showingRemote = false
            sidebarFilter = nil
          }
        }
      }
      .padding(.top, 44)
      .padding(.horizontal, 12)
      .padding(.bottom, 10)

      HStack(spacing: 6) {
        Text(grouping == .byHost ? "Remote Hosts" : "Clients")
          .font(.system(size: 11, weight: .semibold))
          .foregroundStyle(.secondary)
        Spacer()
        GlassIconMenu(systemImage: "gearshape", size: .compact) {
          Menu("Sort By") {
            ForEach(SidebarSortOrder.allCases, id: \.self) { sort in
              Button {
                sidebarSort = sort
              } label: {
                if sidebarSort == sort {
                  Label(sort.rawValue, systemImage: "checkmark")
                } else {
                  Text(sort.rawValue)
                }
              }
            }
          }
          Toggle("Show Full Path", isOn: $showFullPath)
          Divider()
          Button(showingRemote ? "Switch to Local Dashboard" : "Switch to Remote Dashboard") {
            showingRemote.toggle()
          }
        }
        .help("Sidebar Options")
      }
      .padding(.horizontal, 20)
      .padding(.bottom, 6)

      ScrollView {
        LazyVStack(alignment: .leading, spacing: 2) {
          let items = sidebarItems
          if items.isEmpty {
            Text(engine.running ? "No recorded traffic yet" : "Start proxy to inspect traffic")
              .font(.system(size: 11.5))
              .foregroundStyle(.secondary)
              .padding(.horizontal, 10)
              .padding(.vertical, 8)
          } else {
            ForEach(items.prefix(sidebarLimit)) { item in
              sidebarRow(
                title: item.title,
                count: item.count,
                selected: !showingRemote && sidebarFilter == item.id
              ) {
                showingRemote = false
                sidebarFilter = item.id
                if tab != .recent && tab != .active {
                  tab = .recent
                }
              }
              .help(item.id)
            }
            if items.count > sidebarLimit {
              ProgressView().controlSize(.small).id(sidebarLimit)
                .onAppear { sidebarLimit += 100 }
            }
          }
        }
        .padding(.horizontal, 12)
        .padding(.bottom, 10)
      }

      hairlineHorizontal

      HStack(spacing: 6) {
        LuminousStatusDot(
          active: showingRemote ? (remote != nil) : engine.running,
          color: footerStatusColor,
          size: 7
        )
        Text(footerStatusTitle)
          .font(.system(size: 11.5, weight: .medium))
          .lineLimit(1)
          .foregroundStyle(.primary.opacity(0.88))
        Spacer(minLength: 4)
        Button(showingRemote ? "Local" : "Remote") {
          showingRemote.toggle()
        }
        .buttonStyle(GlassButtonStyle(prominence: showingRemote ? .accent : .standard, size: .compact, active: showingRemote))
        .help(showingRemote ? "Return to Local Dashboard" : "Open Remote Dashboard")
      }
      .padding(.horizontal, 12)
      .frame(height: 42)
      .background(.ultraThinMaterial.opacity(0.45))
    }
    .frame(width: 215)
    .background { GlassSidebarBackdrop(radius: 0) }
  }

  private var footerStatusColor: Color {
    let dark = scheme == .dark
    if showingRemote {
      return remote == nil ? GlassPalette.warning(dark: dark) : GlassPalette.success(dark: dark)
    }
    return engine.running ? GlassPalette.success(dark: dark) : GlassPalette.inactive(dark: dark)
  }

  private var footerStatusTitle: String {
    if showingRemote {
      return remote?.address.host ?? "Remote Server"
    }
    return "Local Engine"
  }

  private func sidebarRow(
    title: String,
    icon: String? = nil,
    count: Int? = nil,
    selected: Bool,
    action: @escaping () -> Void
  ) -> some View {
    DashboardSidebarRow(title: title, icon: icon, count: count, selected: selected, action: action)
  }

  // MARK: - Main Area

  private var mainArea: some View {
    let rows = !showingRemote && (tab == .recent || tab == .active)
      ? filteredConnections(archived: tab == .recent) : []
    return VStack(spacing: 0) {
      topBar
      hairlineHorizontal
      if !showingRemote && (tab == .recent || tab == .active) {
        DashboardOverview(engine: engine, enhanced: engine.enhanced,
          selectedHost: rows.first(where: { $0.id == (tab == .active ? activeSelection : recentSelection) })?.endpointHost
            ?? (grouping == .byHost ? sidebarFilter : nil) ?? "",
          showActive: {
            updatesPaused = false
            pausedRecent = nil
            pausedActive = nil
            search = ""
            sidebarFilter = nil
            tab = .active
          }, showTraffic: { tab = .traffic })
      }

      Group {
        if showingRemote {
          RemoteDashboard(client: $remote)
            .padding(14)
            .glassSurface(cornerRadius: 14, level: .card)
            .padding(12)
        } else {
          tabContent(rows: rows)
        }
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity)

      if !showingRemote {
        hairlineHorizontal
        GeometryReader { proxy in
          bottomBar(rows: rows, compact: proxy.size.width < (engine.debugPort == nil ? 850 : 1040))
        }
        .frame(height: 42)
      }
    }
  }

  private var topBar: some View {
    let tabBinding = Binding<DashboardTab>(
      get: { tab },
      set: { newValue in
        tab = newValue
        showingRemote = false
      }
    )

    return HStack(spacing: 12) {
      ViewThatFits(in: .horizontal) {
        GlassSegmentedPill(options: DashboardTab.allCases, selection: tabBinding, style: .toolbarTabs) {
          $0.rawValue
        }.fixedSize()
        Picker("Dashboard", selection: tabBinding) {
          ForEach(DashboardTab.allCases) { tab in Text(tab.rawValue).tag(tab) }
        }
        .labelsHidden().pickerStyle(.menu).fixedSize()
      }

      Spacer(minLength: 8)

      if showingRemote {
        Button("Back to Local") {
          showingRemote = false
        }
        .buttonStyle(GlassButtonStyle(size: .regular))
      } else {
        GlassFilterMenuSearchField(placeholder: "Filter", text: $search, height: 28) {
          filterPresetButton("All", value: "")
          Divider()
          filterPresetButton("HTTPS", value: "HTTPS")
          filterPresetButton("HTTP", value: "HTTP")
          filterPresetButton("UDP", value: "UDP")
          Divider()
          filterPresetButton("DIRECT", value: "DIRECT")
          filterPresetButton("REJECT", value: "REJECT")
          filterPresetButton("Failed", value: "Failed")
          Divider()
          Button("Clear Filter") { search = "" }
            .disabled(search.isEmpty)
        }
        .frame(minWidth: 150, maxWidth: 200)
      }
    }
    .padding(.horizontal, 14)
    .frame(height: 48)
    .background {
      Rectangle()
        .fill(.ultraThinMaterial.opacity(scheme == .dark ? 0.45 : 0.65))
    }
  }

  @ViewBuilder
  private func tabContent(rows: [Connection]) -> some View {
    switch tab {
    case .recent:
      connectionTableCard(rows: rows, archived: true, selection: $recentSelection)
        .padding(12)
    case .active:
      connectionTableCard(rows: rows, archived: false, selection: $activeSelection)
        .padding(12)
    case .dns:
      DNSDashboardView(
        engine: engine,
        connections: activeSource + recentSource,
        search: search,
        displayCount: $liveDNSDisplayCount
      )
      .padding(12)
    case .devices:
      DevicesDashboardView(
        engine: engine,
        connections: activeSource + recentSource,
        search: search,
        showFullPath: showFullPath,
        onInspect: { conn, archived in inspect(conn, archived: archived) },
        onCreateRule: { ruleDraft = ruleForHost($0.endpointHost) },
        onClose: { close($0) }
      )
      .padding(12)
    case .traffic:
      TrafficInspector(engine: engine, search: search)
        .padding(12)
    case .logbook:
      LogbookDashboardView(engine: engine, pane: $logbookPane, search: search)
        .padding(12)
    }
  }

  private func connectionTableCard(
    rows: [Connection],
    archived: Bool,
    selection: Binding<Connection.ID?>
  ) -> some View {
    VStack(spacing: 0) {
      if archived && !historyError.isEmpty {
        HStack(spacing: 6) {
          Image(systemName: "exclamationmark.triangle.fill")
            .foregroundStyle(GlassPalette.warning(dark: scheme == .dark))
          Text(historyError)
            .font(.caption)
            .foregroundStyle(.secondary)
          Spacer()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        hairlineHorizontal
      }

      DashboardConnectionTable(
        rows: rows,
        archived: archived,
        showFullPath: showFullPath,
        selection: selection,
        order: $order,
        canClose: canClose,
        onInspect: { inspect($0, archived: archived) },
        onCreateRule: { ruleDraft = ruleForHost($0.endpointHost) },
        onClose: { close($0) }
      )
    }
    .overlay {
      if rows.isEmpty {
        GlassEmptyState(
          icon: archived ? "clock.arrow.circlepath" : "arrow.left.arrow.right.circle",
          title: emptyMessage(archived: archived),
          subtitle: emptySubtitle(archived: archived)
        )
      }
    }
    .glassSurface(cornerRadius: 14, level: .card)
  }

  private func filterPresetButton(_ title: String, value: String) -> some View {
    let active = value.isEmpty ? search.isEmpty : search.caseInsensitiveCompare(value) == .orderedSame
    return Button {
      search = value
    } label: {
      if active {
        Label(title, systemImage: "checkmark")
      } else {
        Text(title)
      }
    }
  }

  private func emptyMessage(archived: Bool) -> String {
    if !engine.running && !archived && engine.live.connections.isEmpty {
      return "Engine stopped"
    }
    if !search.isEmpty || sidebarFilter != nil {
      return "No matching connections"
    }
    return archived ? "No recent requests" : "No active connections"
  }

  private func emptySubtitle(archived: Bool) -> String? {
    if !engine.running && !archived && engine.live.connections.isEmpty {
      return "Start the proxy to inspect live connections."
    }
    if !search.isEmpty || sidebarFilter != nil {
      return "Try clearing the active filter or sidebar selection."
    }
    return nil
  }

  // MARK: - Bottom Action Bar

  private func bottomBar(rows: [Connection], compact: Bool) -> some View {
    let selection = tab == .recent ? recentSelection : activeSelection
    let selectedTableConnection = selection.flatMap { id in rows.first { $0.id == id } }
    return HStack(spacing: 8) {
      GlassActionBar {
        Button { clearCurrentTab() } label: {
          if compact { Image(systemName: "trash") } else { Text("Clear") }
        }
          .help("Clear current tab")
          .buttonStyle(GlassButtonStyle())
          .disabled(!canClearCurrentTab)

        Button {
          Task { await reloadData() }
        } label: {
          if compact { Image(systemName: "arrow.clockwise") } else { Text("Reload") }
        }
        .help("Reload")
        .buttonStyle(GlassButtonStyle())

        Button {
          togglePauseUpdates()
        } label: {
          Label(
            updatesPaused ? "Resume" : "Pause",
            systemImage: updatesPaused ? "play.fill" : "pause.fill"
          )
        }
        .buttonStyle(
          GlassButtonStyle(
            prominence: updatesPaused ? .accent : .standard,
            size: .compact,
            active: updatesPaused
          )
        )
        .help(updatesPaused ? "Resume live updates" : "Pause live updates")

        let debugLabel = engine.debugPort != nil ? "Disable HTTP Capture" : "Enable HTTP Capture"
        Button(compact ? "Capture" : debugLabel) {
          if engine.debugPort != nil {
            engine.stopDebugger()
          } else {
            Task { await engine.startDebugger() }
          }
        }
        .buttonStyle(
          GlassButtonStyle(
            prominence: engine.debugPort != nil ? .accent : .standard,
            active: engine.debugPort != nil
          )
        )
        .disabled(engine.busy || engine.debugStarting)
        .help(debugLabel)

        Button(
          compact ? "MitM" : engine.profile.decryptHosts.isEmpty
            ? "Enable MitM" : "MitM (\(engine.profile.decryptHosts.count))"
        ) {
          showingMitM = true
        }
        .buttonStyle(
          GlassButtonStyle(
            prominence: !engine.profile.decryptHosts.isEmpty && engine.debugPort != nil
              ? .accent : .standard
          )
        )

        GlassTextMenu(title: compact ? "Proxy" : "Proxy Control") {
          Button(engine.running ? "Stop Proxy" : "Start Proxy") {
            Task {
              if engine.running {
                do {
                  try system?.set(false, port: engine.port)
                  engine.stop()
                } catch {
                  engine.error = error.localizedDescription
                }
              } else {
                await engine.start()
              }
            }
          }
          .disabled(engine.busy)

          Menu("Outbound Mode") {
            ForEach(["rule", "global", "direct"], id: \.self) { mode in
              Button {
                Task {
                  do { try await engine.setMode(mode) } catch {
                    engine.error = error.localizedDescription
                  }
                }
              } label: {
                if engine.mode == mode {
                  Label(modeLabel(mode), systemImage: "checkmark")
                } else {
                  Text(modeLabel(mode))
                }
              }
            }
          }
          .disabled(engine.busy)

          Divider()

          Button(updatesPaused ? "Resume Updates" : "Pause Updates") {
            togglePauseUpdates()
          }

          Button("Inspect Selected") {
            if let conn = selectedTableConnection {
              inspect(conn, archived: tab == .recent)
            }
          }
          .disabled(selectedTableConnection == nil)

          if tab == .active {
            Button("Close Selected Connection") {
              if let conn = selectedTableConnection { close(conn) }
            }
            .disabled(!(selectedTableConnection.map(canClose) ?? false))
          }

          Divider()

          Button(showingRemote ? "Local Dashboard" : "Remote Dashboard") {
            showingRemote.toggle()
          }
        }
      }

      Spacer()

      if let debugPort = engine.debugPort {
        Button {
          copyDebugAddress(port: debugPort)
        } label: {
          HStack(spacing: 5) {
            Circle()
              .fill(GlassPalette.success(dark: scheme == .dark))
              .frame(width: 6, height: 6)
            if compact { Image(systemName: copiedDebugAddress ? "checkmark" : "doc.on.doc") }
            else { Text(copiedDebugAddress ? "Copied 127.0.0.1:\(debugPort)" : "Debug 127.0.0.1:\(debugPort)")
              .font(.system(size: 11, weight: .medium).monospacedDigit()) }
          }
        }
        .buttonStyle(GlassButtonStyle(size: .compact, pill: true))
        .help("Click to copy HTTP debug listener address 127.0.0.1:\(debugPort)")
      }

      if updatesPaused && !compact {
        let warning = GlassPalette.warning(dark: scheme == .dark)
        Text("PAUSED")
          .font(.system(size: 10.5, weight: .semibold).monospacedDigit())
          .foregroundStyle(warning)
          .padding(.horizontal, 8)
          .padding(.vertical, 4)
          .background(
            RoundedRectangle(cornerRadius: GlassRadius.pill, style: .continuous)
              .fill(warning.opacity(scheme == .dark ? 0.14 : 0.10))
          )
          .overlay(
            RoundedRectangle(cornerRadius: GlassRadius.pill, style: .continuous)
              .strokeBorder(warning.opacity(0.32), lineWidth: 0.5)
          )
      }

      Text(displayedItemCountLabel(connectionCount: rows.count))
        .font(.system(size: 11, weight: .medium).monospacedDigit())
        .foregroundStyle(.secondary)
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .background(
          RoundedRectangle(cornerRadius: GlassRadius.pill, style: .continuous)
            .fill(Color.primary.opacity(scheme == .dark ? 0.05 : 0.04))
        )
        .overlay(
          RoundedRectangle(cornerRadius: GlassRadius.pill, style: .continuous)
            .strokeBorder(Color.primary.opacity(scheme == .dark ? 0.10 : 0.08), lineWidth: 0.5)
        )
    }
    .padding(.horizontal, 14)
    .frame(height: 42)
    .background {
      Rectangle()
        .fill(.ultraThinMaterial.opacity(scheme == .dark ? 0.45 : 0.65))
    }
  }

  // MARK: - Actions & Polling

  private func displayedItemCountLabel(connectionCount: Int) -> String {
    let displayedItemCount = displayedItemCount(connectionCount: connectionCount)
    switch tab {
    case .recent, .active: return plural(displayedItemCount, "connection")
    case .devices: return plural(displayedItemCount, "device")
    case .logbook: return plural(displayedItemCount, logbookPane == .events ? "entry" : "request", logbookPane == .events ? "entries" : nil)
    default: return plural(displayedItemCount, "item")
    }
  }

  private func copyDebugAddress(port: Int) {
    copyText("127.0.0.1:\(port)")
    copiedDebugAddress = true
    Task {
      try? await Task.sleep(for: .seconds(1.5))
      copiedDebugAddress = false
    }
  }

  private var canClearCurrentTab: Bool {
    switch tab {
    case .recent: return !recentSource.isEmpty
    case .logbook: return logbookPane == .events ? !engine.live.entries.isEmpty : !engine.live.transactions.isEmpty
    default: return !search.isEmpty || sidebarFilter != nil
    }
  }

  private func clearCurrentTab() {
    switch tab {
    case .recent:
      hiddenRecentKeys.formUnion(recentSource.map(\.flowKey))
      recentSelection = nil
    case .logbook:
      if logbookPane == .events {
        engine.live.entries = []
      } else {
        engine.live.transactions = []
      }
    default:
      search = ""
      sidebarFilter = nil
    }
  }

  private func togglePauseUpdates() {
    if updatesPaused {
      updatesPaused = false
      pausedActive = nil
      pausedRecent = nil
    } else {
      updatesPaused = true
      pausedActive = engine.live.connections
      pausedRecent = history
    }
  }

  private func pollHistoryLoop() async {
    historyCursor = ""
    guard engine.running else {
      history = []
      historyError = ""
      return
    }
    while !Task.isCancelled {
      await fetchHistory()
      do { try await Task.sleep(for: .seconds(1)) } catch { return }
    }
  }

  private func fetchHistory() async {
    guard engine.running else { return }
    let previous = historyCursor
    do {
      let result = try await engine.recentHistory(after: previous)
      guard !Task.isCancelled, historyCursor == previous else { return }
      if let rows = result.rows {
        history = rows
        if !hiddenRecentKeys.isEmpty {
          hiddenRecentKeys.formIntersection((rows + (pausedRecent ?? [])).map(\.flowKey))
        }
        historyCursor = result.cursor
      }
      if !historyError.isEmpty { historyError = "" }
    } catch {
      if !Task.isCancelled { historyError = error.localizedDescription }
    }
  }

  private func reloadData() async {
    hiddenRecentKeys.removeAll()
    if updatesPaused {
      pausedActive = engine.live.connections
    }
    await fetchHistory()
    if updatesPaused {
      pausedRecent = history
    }
    if engine.running {
      await engine.loadGroups()
    }
  }

  private func inspect(_ c: Connection, archived: Bool) {
    finishedInspection = nil
    inspectingArchived = archived
    inspecting = c
  }

  private func canClose(_ c: Connection) -> Bool {
    engine.running
      && !closing.contains(c.id)
      && engine.live.connections.contains(where: { $0.id == c.id && $0.start == c.start })
  }

  private func close(_ c: Connection) {
    guard canClose(c), let id = c.id.addingPercentEncoding(withAllowedCharacters: .alphanumerics)
    else { return }
    closing.insert(c.id)
    Task {
      defer { closing.remove(c.id) }
      do { _ = try await engine.api("/connections/" + id, method: "DELETE") } catch {
        alertMessage = error.localizedDescription
      }
    }
  }

  private var hairlineVertical: some View {
    Rectangle()
      .fill(Color.primary.opacity(scheme == .dark ? 0.14 : 0.09))
      .frame(width: 1)
  }

  private var hairlineHorizontal: some View {
    Rectangle()
      .fill(Color.primary.opacity(scheme == .dark ? 0.14 : 0.09))
      .frame(height: 1)
  }
}

// MARK: - Surge-style 10-Column Connection Table

private struct DashboardConnectionTable: View {
  @Environment(\.colorScheme) private var scheme
  let rows: [Connection]
  let archived: Bool
  let showFullPath: Bool
  @Binding var selection: Connection.ID?
  @Binding var order: [KeyPathComparator<Connection>]
  let canClose: (Connection) -> Bool
  let onInspect: (Connection) -> Void
  let onCreateRule: (Connection) -> Void
  let onClose: (Connection) -> Void

  var body: some View {
    GeometryReader { bounds in
      ConnectionGrid(model: self, compact: bounds.size.width < 920, dark: scheme == .dark)
    }
  }
}

// Reuse AppKit cells when connections enter and leave the snapshot. The stable
// selection belongs to the connection ID, never to its current row number.
private struct ConnectionGrid: NSViewRepresentable {
  let model: DashboardConnectionTable
  let compact: Bool
  let dark: Bool

  enum Field: String, CaseIterable {
    case id = "ID"
    case date = "Date"
    case client = "Client"
    case rule = "Rule"
    case policy = "Policy"
    case up = "Up"
    case down = "Down"
    case duration = "Duration"
    case method = "Method"
    case host = "Destination"

    var width: CGFloat {
      switch self {
      case .id: 68
      case .date: 80
      case .client: 108
      case .rule: 88
      case .policy: 112
      case .up, .down: 78
      case .duration: 82
      case .method: 76
      case .host: 140
      }
    }

    var comparator: KeyPathComparator<Connection>? {
      switch self {
      case .id: KeyPathComparator(\.id)
      case .date: KeyPathComparator(\.start)
      case .client: KeyPathComparator(\.process)
      case .rule: KeyPathComparator(\.rule)
      case .policy: KeyPathComparator(\.policy)
      case .up: KeyPathComparator(\.upload)
      case .down: KeyPathComparator(\.download)
      case .method: KeyPathComparator(\.methodLabel)
      case .host: KeyPathComparator(\.host)
      case .duration: nil
      }
    }
  }

  func makeCoordinator() -> Coordinator { Coordinator(self) }

  func makeNSView(context: Context) -> NSScrollView {
    let scroll = NSScrollView()
    scroll.backgroundColor = .controlBackgroundColor
    scroll.hasVerticalScroller = true
    scroll.hasHorizontalScroller = true
    scroll.autohidesScrollers = true
    let table = NSTableView()
    table.wantsLayer = true
    scroll.contentView.drawsBackground = false
    table.backgroundColor = .clear
    table.style = .plain
    table.usesAlternatingRowBackgroundColors = true
    table.rowHeight = 22
    table.intercellSpacing = NSSize(width: 2, height: 1)
    table.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
    table.allowsColumnReordering = false
    table.delegate = context.coordinator
    table.dataSource = context.coordinator
    table.target = context.coordinator
    table.doubleAction = #selector(Coordinator.inspect(_:))
    let menu = NSMenu()
    menu.delegate = context.coordinator
    menu.autoenablesItems = false
    table.menu = menu
    scroll.documentView = table
    table.frame.size.width = scroll.contentSize.width
    table.autoresizingMask = [.width]
    context.coordinator.table = table
    return scroll
  }

  func updateNSView(_ scroll: NSScrollView, context: Context) {
    context.coordinator.update(self)
  }

  @MainActor
  final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate, NSMenuDelegate {
    weak var table: NSTableView?
    var grid: ConnectionGrid
    var applying = false
    var now = Date()
    private let bytes: ByteCountFormatter = {
      let formatter = ByteCountFormatter()
      formatter.countStyle = .decimal
      formatter.zeroPadsFractionDigits = false
      return formatter
    }()
    init(_ grid: ConnectionGrid) { self.grid = grid }

    func update(_ next: ConnectionGrid) {
      guard let table else { return }
      applying = true
      defer { applying = false }
      let rebuild = table.tableColumns.isEmpty || grid.compact != next.compact
      grid = next
      now = Date()
      if rebuild {
        table.tableColumns.forEach { table.removeTableColumn($0) }
        let fields: [Field] =
          grid.compact ? [.client, .rule, .policy, .up, .down, .host] : Field.allCases
        for field in fields {
          let column = NSTableColumn(identifier: .init(field.rawValue))
          column.title = field.rawValue
          column.minWidth = field == .host ? 90 : 46
          column.width = field.width
          if field.comparator != nil {
            column.sortDescriptorPrototype = NSSortDescriptor(key: field.rawValue, ascending: true)
          }
          table.addTableColumn(column)
        }
        table.sizeLastColumnToFit()
      }
      let descriptors = grid.model.order.compactMap { comparator -> NSSortDescriptor? in
        guard
          let field = Field.allCases.first(where: { $0.comparator?.keyPath == comparator.keyPath })
        else { return nil }
        return NSSortDescriptor(key: field.rawValue, ascending: comparator.order == .forward)
      }
      if table.sortDescriptors != descriptors { table.sortDescriptors = descriptors }
      if rebuild {
        table.reloadData()
      } else {
        if table.numberOfRows != grid.model.rows.count { table.noteNumberOfRowsChanged() }
        let visible = table.rows(in: table.visibleRect)
        for row in visible.location..<NSMaxRange(visible) where grid.model.rows.indices.contains(row) {
          for (index, column) in table.tableColumns.enumerated() {
            if let cell = table.view(atColumn: index, row: row, makeIfNecessary: false)
              as? NSTextField,
              let field = Field(rawValue: column.identifier.rawValue)
            {
              configure(cell, field, grid.model.rows[row])
            }
          }
        }
      }
      let selected = grid.model.selection.flatMap { id in grid.model.rows.firstIndex { $0.id == id }
      }
      if let selected {
        if selected != table.selectedRow {
          table.selectRowIndexes(IndexSet(integer: selected), byExtendingSelection: false)
        }
      } else if table.selectedRow != -1 {
        table.deselectAll(nil)
      }
    }

    func numberOfRows(in tableView: NSTableView) -> Int { grid.model.rows.count }

    func tableView(
      _ tableView: NSTableView, sortDescriptorsDidChange oldDescriptors: [NSSortDescriptor]
    ) {
      guard !applying else { return }
      let order = tableView.sortDescriptors.compactMap {
        descriptor -> KeyPathComparator<Connection>? in
        guard let key = descriptor.key, var comparator = Field(rawValue: key)?.comparator else {
          return nil
        }
        comparator.order = descriptor.ascending ? .forward : .reverse
        return comparator
      }
      if !order.isEmpty { grid.model.order = order }
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
      guard !applying, let table else { return }
      let row = table.selectedRow
      grid.model.selection = grid.model.rows.indices.contains(row) ? grid.model.rows[row].id : nil
    }

    func tableView(_ tableView: NSTableView, viewFor column: NSTableColumn?, row: Int) -> NSView? {
      guard let column, let field = Field(rawValue: column.identifier.rawValue),
        grid.model.rows.indices.contains(row)
      else { return nil }
      let cell: NSTextField
      if let reused = tableView.makeView(withIdentifier: column.identifier, owner: self) as? NSTextField {
        cell = reused
      } else {
        cell = NSTextField(labelWithString: "")
        cell.identifier = column.identifier
        cell.lineBreakMode =
          field == .host || field == .client ? .byTruncatingMiddle : .byTruncatingTail
        cell.maximumNumberOfLines = 1
        cell.font = .monospacedDigitSystemFont(ofSize: 12, weight: .regular)
      }
      configure(cell, field, grid.model.rows[row])
      return cell
    }

    func configure(_ cell: NSTextField, _ field: Field, _ c: Connection) {
      let text: String
      switch field {
      case .id:
        text = "● " + (c.id.isEmpty ? "—" : c.id)
        let label = NSMutableAttributedString(string: text)
        label.addAttribute(
          .foregroundColor,
          value: NSColor(c.statusDotColor(archived: grid.model.archived, dark: grid.dark)),
          range: NSRange(location: 0, length: 1))
        cell.attributedStringValue = label
      case .date: text = c.startTimeLabel
      case .client: text = c.displayClient(fullPath: grid.model.showFullPath)
      case .rule: text = c.rule.isEmpty ? "—" : c.rule
      case .policy:
        text = c.policy.isEmpty ? "—" : c.policy
        cell.textColor =
          c.hasSemanticPolicyColor ? NSColor(c.policyColor(dark: grid.dark)) : .labelColor
      case .up: text = c.upload == 0 ? "0 B" : bytes.string(fromByteCount: c.upload)
      case .down: text = c.download == 0 ? "0 B" : bytes.string(fromByteCount: c.download)
      case .duration:
        text = c.durationLabel(archived: grid.model.archived, now: now)
        cell.textColor = .secondaryLabelColor
      case .method:
        text = c.methodLabel
        cell.textColor =
          c.methodTintColor(dark: grid.dark).map { NSColor($0) } ?? .secondaryLabelColor
      case .host: text = c.host
      }
      if cell.stringValue != text { cell.stringValue = text }
      let help = field == .client ? c.clientKey : text
      if cell.toolTip != help { cell.toolTip = help }
    }

    @objc func inspect(_ sender: NSTableView) {
      guard grid.model.rows.indices.contains(sender.clickedRow) else { return }
      grid.model.onInspect(grid.model.rows[sender.clickedRow])
    }

    // Retain the clicked connection while the menu is open, even if traffic reorders the rows.
    func menuNeedsUpdate(_ menu: NSMenu) {
      menu.removeAllItems()
      guard let table else { return }
      let row = table.clickedRow >= 0 ? table.clickedRow : table.selectedRow
      guard grid.model.rows.indices.contains(row) else { return }
      let connection = grid.model.rows[row]
      func add(_ title: String, _ selector: Selector, enabled: Bool = true) {
        let item = menu.addItem(withTitle: title, action: selector, keyEquivalent: "")
        item.target = self
        item.representedObject = connection
        item.isEnabled = enabled
      }
      add("Inspect Connection", #selector(inspectItem))
      add("Copy Destination", #selector(copyItem))
      add("Create Rule for Host…", #selector(ruleItem))
      if !grid.model.archived {
        menu.addItem(.separator())
        add("Close Connection", #selector(closeItem), enabled: grid.model.canClose(connection))
      }
    }

    @objc func inspectItem(_ item: NSMenuItem) {
      if let c = item.representedObject as? Connection { grid.model.onInspect(c) }
    }
    @objc func copyItem(_ item: NSMenuItem) {
      if let c = item.representedObject as? Connection { copyText(c.host) }
    }
    @objc func ruleItem(_ item: NSMenuItem) {
      if let c = item.representedObject as? Connection { grid.model.onCreateRule(c) }
    }
    @objc func closeItem(_ item: NSMenuItem) {
      if let c = item.representedObject as? Connection, !grid.model.archived,
        grid.model.canClose(c)
      {
        grid.model.onClose(c)
      }
    }
  }
}

// MARK: - Sidebar Row

private struct DashboardSidebarRow: View {
  @Environment(\.colorScheme) private var scheme
  @State private var hovered = false

  let title: String
  var icon: String? = nil
  var count: Int? = nil
  let selected: Bool
  let action: () -> Void

  var body: some View {
    Button(action: action) {
      HStack(spacing: 7) {
        if let icon {
          Image(systemName: icon)
            .font(.system(size: 11.5, weight: .medium))
            .frame(width: 14)
        }
        Text(title)
          .font(.system(size: 12.5, weight: selected ? .semibold : .regular))
          .lineLimit(1)
          .truncationMode(.middle)
        Spacer(minLength: 4)
        if let count {
          Text("\(count)")
            .font(.system(size: 10.5, weight: .medium).monospacedDigit())
            .foregroundStyle(selected ? AnyShapeStyle(.white.opacity(0.85)) : AnyShapeStyle(.secondary))
        }
      }
      .foregroundStyle(selected ? AnyShapeStyle(.white) : AnyShapeStyle(.primary.opacity(0.88)))
      .padding(.horizontal, 9)
      .frame(height: 26)
      .frame(maxWidth: .infinity, alignment: .leading)
      .background {
        let dark = scheme == .dark
        let shape = RoundedRectangle(cornerRadius: 7, style: .continuous)
        if selected {
          shape
            .fill(GlassPalette.accent(dark: dark))
            .overlay {
              shape.strokeBorder(
                LinearGradient(
                  colors: [
                    Color.white.opacity(dark ? 0.26 : 0.36),
                    Color.white.opacity(dark ? 0.04 : 0.08),
                  ],
                  startPoint: .top,
                  endPoint: .bottom
                ),
                lineWidth: 0.75
              )
            }
        } else if hovered {
          shape
            .fill(Color.primary.opacity(dark ? 0.08 : 0.055))
        }
      }
      .contentShape(Rectangle())
    }
    .buttonStyle(.plain)
    .animation(.easeOut(duration: 0.12), value: hovered)
    .onHover { hovered = $0 }
  }
}

// MARK: - DNS, Devices, Logbook Subviews

private struct DNSResolutionRow: Identifiable {
  let id: String
  let host: String
  let ip: String
  let source: String
  let detail: String
  let sortRank: Int
}

private func parseCachedDNSRows(_ payload: [String: Any], search: String) -> [DNSResolutionRow] {
  let rawEntries =
    payload["dnsCache"] as? [[String: Any]]
    ?? payload["cache"] as? [[String: Any]]
    ?? payload["entries"] as? [[String: Any]]
    ?? payload["records"] as? [[String: Any]]
    ?? []
  let now = Date().timeIntervalSince1970
  return rawEntries.enumerated().compactMap { index, entry in
    let host =
      (entry["domain"] as? String)
      ?? (entry["host"] as? String)
      ?? (entry["name"] as? String)
      ?? ""
    guard !host.isEmpty else { return nil }
    let addresses: String
    if let list = entry["data"] as? [String], !list.isEmpty {
      addresses = list.joined(separator: ", ")
    } else if let list = entry["addresses"] as? [String], !list.isEmpty {
      addresses = list.joined(separator: ", ")
    } else if let list = entry["ips"] as? [String], !list.isEmpty {
      addresses = list.joined(separator: ", ")
    } else {
      addresses = (entry["ip"] as? String) ?? (entry["address"] as? String) ?? "—"
    }
    let detail: String
    if let ttl = entry["ttl"] as? Int {
      detail = "\(max(0, ttl))s TTL"
    } else if let ttl = entry["ttl"] as? Double {
      detail = "\(max(0, Int(ttl)))s TTL"
    } else if let expires = entry["expiresTime"] as? Double {
      let remaining = expires > 1_000_000_000 ? Int(max(0, expires - now)) : Int(max(0, expires))
      detail = "\(remaining)s TTL"
    } else if let expiresText = entry["expires"] as? String, !expiresText.isEmpty {
      detail = expiresText
    } else {
      detail = "Cached"
    }
    let upstream = (entry["source"] as? String) ?? (entry["server"] as? String) ?? "DNS Cache"
    if !search.isEmpty
      && ![host, addresses, upstream, detail].contains(where: {
        $0.localizedCaseInsensitiveContains(search)
      })
    {
      return nil
    }
    return DNSResolutionRow(
      id: "cache|\(host)|\(addresses)|\(index)",
      host: host,
      ip: addresses,
      source: upstream,
      detail: detail,
      sortRank: 1_000_000
    )
  }
}

private struct ObservedDNSRow: Identifiable {
  let id: String
  let host: String
  let ip: String
  let count: Int
  let policy: String
}

@MainActor
private func observedDNSRecords(from connections: [Connection], search: String) -> [ObservedDNSRow] {
  let pairs = connections.filter { !$0.endpointHost.isEmpty && !$0.destinationIP.isEmpty }
  let grouped = Dictionary(grouping: pairs) { "\($0.endpointHost)|\($0.destinationIP)" }
  return grouped.compactMap { key, values in
    guard let first = values.first else { return nil }
    let row = ObservedDNSRow(
      id: key,
      host: first.endpointHost,
      ip: first.destinationIP,
      count: values.count,
      policy: first.policy
    )
    if !search.isEmpty
      && ![row.host, row.ip, row.policy].contains(where: { $0.localizedCaseInsensitiveContains(search) })
    {
      return nil
    }
    return row
  }.sorted { lhs, rhs in
    if lhs.count != rhs.count { return lhs.count > rhs.count }
    return lhs.host.localizedStandardCompare(rhs.host) == .orderedAscending
  }
}

private struct DNSDashboardView: View {
  @ObservedObject var engine: Engine
  let connections: [Connection]
  let search: String
  @Binding var displayCount: Int?

  @State private var cachedPayload: [String: Any] = [:]
  @State private var flushing = false
  @State private var dnsMessage = ""

  private func mergedResolutions(observed: [ObservedDNSRow]) -> [DNSResolutionRow] {
    let cached = parseCachedDNSRows(cachedPayload, search: search)
    let cachedHosts = Set(cached.map { $0.host.lowercased() })
    let fallbackObserved = observed.filter { !cachedHosts.contains($0.host.lowercased()) }.map {
      DNSResolutionRow(
        id: "obs|\($0.id)",
        host: $0.host,
        ip: $0.ip,
        source: $0.policy.isEmpty ? "Observed" : $0.policy,
        detail: plural($0.count, "hit"),
        sortRank: $0.count
      )
    }
    return cached + fallbackObserved
  }

  var body: some View {
    let staticHosts = ProfileDocument(engine.source).entries.filter {
      $0.section == "Host"
        && (search.isEmpty || $0.value.localizedCaseInsensitiveContains(search))
    }
    let observed = observedDNSRecords(from: connections, search: search)
    let resolutions = mergedResolutions(observed: observed)

    VStack(spacing: 12) {
      HStack(spacing: 12) {
        VStack(alignment: .leading, spacing: 6) {
          Text("Configured DNS Servers")
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(.secondary)
          if engine.profile.dns.isEmpty && engine.profile.encryptedDNS.isEmpty {
            Text("System DNS")
              .font(.system(size: 13, weight: .medium))
          } else {
            let servers = (engine.profile.dns + engine.profile.encryptedDNS).filter {
              search.isEmpty || $0.localizedCaseInsensitiveContains(search)
            }
            Text(servers.isEmpty ? "No matching servers" : servers.joined(separator: "  ·  "))
              .font(.system(size: 12.5, weight: .medium).monospaced())
              .lineLimit(2)
              .textSelection(.enabled)
          }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .glassSurface(cornerRadius: 12, level: .card)

        VStack(alignment: .leading, spacing: 6) {
          Text("Static [Host] Mappings")
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(.secondary)
          Text(plural(staticHosts.count, "entry", "entries"))
            .font(.system(size: 13, weight: .semibold).monospacedDigit())
          if let sample = staticHosts.first?.assignment {
            Text("\(sample.name) → \(sample.value)")
              .font(.system(size: 11.5).monospaced())
              .foregroundStyle(.secondary)
              .lineLimit(1)
          }
        }
        .frame(width: 240, alignment: .leading)
        .padding(12)
        .glassSurface(cornerRadius: 12, level: .card)
      }

      HStack(spacing: 12) {
        VStack(alignment: .leading, spacing: 8) {
          Text("Static Host Mappings")
            .font(.headline)
            .padding(.horizontal, 12)
            .padding(.top, 10)
          Table(staticHosts) {
            TableColumn("Hostname") { Text($0.assignment?.name ?? "").lineLimit(1).help($0.assignment?.name ?? "").textSelection(.enabled) }
              .width(min: 62, ideal: 76)
            TableColumn("Address") { Text($0.assignment?.value ?? "").monospacedDigit().lineLimit(1).help($0.assignment?.value ?? "").textSelection(.enabled) }
              .width(min: 64, ideal: 80)
          }
          .scrollContentBackground(.hidden)
          .alternatingRowBackgrounds(.enabled)
          .overlay {
            if staticHosts.isEmpty {
              GlassEmptyState(icon: "list.bullet.rectangle", title: "No static [Host] mappings")
            }
          }
        }
        .frame(minWidth: 190, idealWidth: 205, maxWidth: 210)
        .glassSurface(cornerRadius: 14, level: .card)

        VStack(alignment: .leading, spacing: 8) {
          HStack(spacing: 8) {
            Text("DNS Cache & Resolutions")
              .font(.headline)
            if !dnsMessage.isEmpty {
              Text(dnsMessage)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            }
            Spacer()
            Button("Flush Cache") {
              Task { await flushCache() }
            }
            .buttonStyle(GlassButtonStyle(size: .compact))
            .disabled(!engine.running || engine.busy || flushing)
          }
          .padding(.horizontal, 12)
          .padding(.top, 10)

          Table(resolutions) {
            TableColumn("Host") { Text($0.host).lineLimit(1).help($0.host).textSelection(.enabled) }
              .width(min: 58, ideal: 76)
            TableColumn("Resolved IP") {
              Text($0.ip).monospacedDigit().lineLimit(1).help($0.ip).textSelection(.enabled)
            }
            .width(min: 76, ideal: 92)
            TableColumn("Source") { Text($0.source).lineLimit(1).help($0.source) }
              .width(min: 52, ideal: 62)
            TableColumn("Detail") {
              Text($0.detail).monospacedDigit().foregroundStyle(.secondary).lineLimit(1).help($0.detail)
            }
            .width(min: 50, ideal: 60)
          }
          .scrollContentBackground(.hidden)
          .alternatingRowBackgrounds(.enabled)
          .overlay {
            if resolutions.isEmpty {
              GlassEmptyState(
                icon: "network",
                title: "No DNS resolutions yet",
                subtitle: engine.running
                  ? "Cached and observed DNS resolutions will appear here."
                  : "Start the proxy to inspect live cached DNS entries."
              )
            }
          }
        }
        .glassSurface(cornerRadius: 14, level: .card)
      }
    }
    .onAppear {
      displayCount = staticHosts.count + resolutions.count
    }
    .onDisappear {
      displayCount = nil
    }
    .onChange(of: staticHosts.count + resolutions.count) { _, newValue in
      displayCount = newValue
    }
    .task(id: engine.running) {
      guard engine.running else {
        cachedPayload = [:]
        dnsMessage = ""
        return
      }
      while !Task.isCancelled {
        await refreshDNS()
        do { try await Task.sleep(for: .seconds(2)) } catch { return }
      }
    }
  }

  private func refreshDNS() async {
    guard engine.running else { return }
    do {
      let result = try await engine.api("/v1/dns")
      guard !Task.isCancelled else { return }
      cachedPayload = result
      dnsMessage = ""
    } catch {
      if !Task.isCancelled { dnsMessage = error.localizedDescription }
    }
  }

  private func flushCache() async {
    guard engine.running, !flushing else { return }
    flushing = true
    defer { flushing = false }
    do {
      _ = try await engine.api("/v1/dns/flush", method: "POST")
      cachedPayload = [:]
      dnsMessage = "Cache flushed"
      await refreshDNS()
    } catch {
      dnsMessage = error.localizedDescription
    }
  }
}

private struct DevicesDashboardView: View {
  @ObservedObject var engine: Engine
  let connections: [Connection]
  let search: String
  let showFullPath: Bool
  let onInspect: (Connection, Bool) -> Void
  let onCreateRule: (Connection) -> Void
  let onClose: (Connection) -> Void

  @State private var selectedDevice: String?
  @State private var detailSelection: Connection.ID?
  @State private var sortOrder = [KeyPathComparator(\ClientSummary.download, order: .reverse)]
  @State private var detailOrder = [KeyPathComparator(\Connection.start, order: .reverse)]

  var body: some View {
    let devices = ClientSummary.rows(connections, by: .device).filter {
      search.isEmpty || $0.id.localizedCaseInsensitiveContains(search)
    }.sorted(using: sortOrder)
    GeometryReader { geo in
      VStack(spacing: 12) {
        Table(devices, selection: $selectedDevice, sortOrder: $sortOrder) {
          TableColumn("Device IP", value: \.id)
            .width(min: 145, ideal: 188)
          TableColumn("Connections", value: \.count) {
            Text("\($0.count)").monospacedDigit()
          }
          .width(min: 95, ideal: 115)
          TableColumn("Upload", value: \.upload) {
            Text(sizeText($0.upload)).monospacedDigit()
          }
          .width(min: 80, ideal: 100)
          TableColumn("Download", value: \.download) {
            Text(sizeText($0.download)).monospacedDigit()
          }
          .width(min: 80, ideal: 100)
        }
        .scrollContentBackground(.hidden)
        .alternatingRowBackgrounds(.enabled)
        .overlay {
          if devices.isEmpty {
            GlassEmptyState(icon: "desktopcomputer", title: "No devices recorded")
          }
        }
        .glassSurface(cornerRadius: 14, level: .card)
        .frame(
          height: selectedDevice == nil
            ? nil : max(150, min(240, geo.size.height * 0.36))
        )
        .frame(maxHeight: selectedDevice == nil ? .infinity : nil)

        if let selectedDevice {
          let deviceConnections = connections.filter {
            TrafficDimension.device.key($0) == selectedDevice
              && (search.isEmpty || $0.matches(search, archived: false))
          }.sorted(using: detailOrder)
          VStack(alignment: .leading, spacing: 8) {
            HStack {
              Text(selectedDevice).font(.headline)
              Text("· \(plural(deviceConnections.count, "connection"))")
                .font(.callout)
                .foregroundStyle(.secondary)
              Spacer()
              Button("Clear Selection") { self.selectedDevice = nil }
                .buttonStyle(GlassButtonStyle(size: .compact))
            }
            .padding(.horizontal, 12)
            .padding(.top, 10)

            DashboardConnectionTable(
              rows: deviceConnections,
              archived: false,
              showFullPath: showFullPath,
              selection: $detailSelection,
              order: $detailOrder,
              canClose: { c in engine.running && engine.live.connections.contains(where: { $0.id == c.id && $0.start == c.start }) },
              onInspect: { c in onInspect(c, !engine.live.connections.contains(where: { $0.id == c.id && $0.start == c.start })) },
              onCreateRule: onCreateRule,
              onClose: onClose
            )
          }
          .frame(minHeight: 250, maxHeight: .infinity)
          .glassSurface(cornerRadius: 14, level: .card)
        }
      }
    }
  }
}

private struct LogbookDashboardView: View {
  @Environment(\.colorScheme) private var scheme
  @ObservedObject var engine: Engine
  @Binding var pane: LogbookPane
  let search: String
  @State private var selectedEntry: UUID?
  @State private var copiedListener = false

  var body: some View {
    VStack(spacing: 10) {
      HStack {
        GlassSegmentedPill(
          options: LogbookPane.allCases,
          selection: $pane,
          style: .toolbarTabs
        ) { $0.rawValue }
        Spacer()
      }

      if pane == .events {
        let rows = engine.live.entries.filter {
          search.isEmpty || $0.text.localizedCaseInsensitiveContains(search)
        }
        VStack(spacing: 0) {
          Table(rows, selection: $selectedEntry) {
            TableColumn("Time") { Text($0.time, style: .time).monospacedDigit() }
              .width(min: 80, ideal: 95)
            TableColumn("Event", value: \.text)
          }
          .scrollContentBackground(.hidden)
          .alternatingRowBackgrounds(.enabled)
          .overlay {
            if rows.isEmpty {
              GlassEmptyState(icon: "doc.text.magnifyingglass", title: "No log entries")
            }
          }
          if let entry = rows.first(where: { $0.id == selectedEntry }) {
            Divider()
            Text(entry.text)
              .font(.system(.caption, design: .monospaced))
              .textSelection(.enabled)
              .frame(maxWidth: .infinity, alignment: .leading)
              .padding(10)
          }
        }
        .glassSurface(cornerRadius: 14, level: .card)
      } else {
        httpCaptureBanner
        HTTPTable(engine: engine, externalSearch: search, embedded: true)
      }
    }
  }

  private var httpCaptureBanner: some View {
    let dark = scheme == .dark
    return HStack(spacing: 10) {
      Circle()
        .fill(engine.debugPort != nil ? GlassPalette.success(dark: dark) : GlassPalette.inactive(dark: dark))
        .frame(width: 7, height: 7)
      if let debugPort = engine.debugPort {
        VStack(alignment: .leading, spacing: 2) {
          Text("HTTP Capture listening on 127.0.0.1:\(debugPort)")
            .font(.system(size: 12.5, weight: .semibold).monospacedDigit())
          Text("Configure a client or curl with http://127.0.0.1:\(debugPort) to capture HTTP/HTTPS requests.")
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        Spacer()
        Button(copiedListener ? "Copied" : "Copy Address") {
          copyText("127.0.0.1:\(debugPort)")
          copiedListener = true
          Task {
            try? await Task.sleep(for: .seconds(1.5))
            copiedListener = false
          }
        }
        .buttonStyle(GlassButtonStyle(size: .compact))
        Button("Disable") {
          engine.stopDebugger()
        }
        .buttonStyle(GlassButtonStyle(size: .compact))
        .disabled(engine.busy || engine.debugStarting)
      } else {
        VStack(alignment: .leading, spacing: 2) {
          Text("HTTP Capture is disabled")
            .font(.system(size: 12.5, weight: .semibold))
          Text("Start the local HTTP debug proxy to inspect request and response bodies.")
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        Spacer()
        Button("Enable HTTP Capture") {
          Task { await engine.startDebugger() }
        }
        .buttonStyle(GlassButtonStyle(prominence: .accent, size: .compact))
        .disabled(engine.busy || engine.debugStarting)
      }
    }
    .padding(.horizontal, 12)
    .padding(.vertical, 9)
    .glassSurface(cornerRadius: 12, level: .card)
  }
}

// MARK: - Preserved Compatibility Helpers & Views

struct RecentConnections: View {
  @ObservedObject var engine: Engine
  @State private var history: [Connection] = []
  @State private var message = ""

  var body: some View {
    VStack(alignment: .leading) {
      if !message.isEmpty { Text(message).foregroundStyle(.secondary) }
      ConnectionBrowser(engine: engine, connections: history, archived: true)
    }.task(id: engine.running) {
      history = []
      guard engine.running else { return }
      var cursor = ""
      while !Task.isCancelled {
        do {
          let result = try await engine.recentHistory(after: cursor)
          guard !Task.isCancelled else { return }
          if let rows = result.rows { history = rows }
          cursor = result.cursor
          if !message.isEmpty { message = "" }
        } catch {
          if !Task.isCancelled { message = error.localizedDescription }
        }
        do { try await Task.sleep(for: .seconds(1)) } catch { return }
      }
    }
  }
}

private func displayProcessName(_ path: String) -> String {
  guard !path.isEmpty else { return "Unknown process" }
  // A signing identifier or process name is often not a file. Never stat it on the UI thread.
  guard let slash = path.lastIndex(of: "/") else { return path }
  let name = path[path.index(after: slash)...]
  return name.isEmpty ? path : String(name)
}

@MainActor
private enum ConnectionDateHelper {
  static let isoWithFractional: ISO8601DateFormatter = {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return f
  }()

  static let isoBasic: ISO8601DateFormatter = {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime]
    return f
  }()

  static let clockTime: DateFormatter = {
    let f = DateFormatter()
    f.dateFormat = "HH:mm:ss"
    return f
  }()

  private static var dates = [String: Date]()
  static func parse(_ raw: String) -> Date? {
    if let date = dates[raw] { return date }
    guard let date = decode(raw) else { return nil }
    if dates.count >= 2048 { dates.removeAll(keepingCapacity: true) }
    dates[raw] = date
    return date
  }

  private static func decode(_ raw: String) -> Date? {
    guard !raw.isEmpty else { return nil }
    if let date = isoWithFractional.date(from: raw) { return date }
    if let dot = raw.firstIndex(of: ".") {
      let afterDot = raw.index(after: dot)
      if let tz = raw[afterDot...].firstIndex(where: { $0 == "Z" || $0 == "+" || $0 == "-" }) {
        let frac = String(raw[afterDot..<tz].prefix(3))
        let normalized = String(raw[..<dot]) + "." + frac.padding(toLength: 3, withPad: "0", startingAt: 0) + String(raw[tz...])
        if let date = isoWithFractional.date(from: normalized) { return date }
      }
    }
    return isoBasic.date(from: raw)
  }
}

extension Connection {
  fileprivate var hostKey: String {
    let name = endpointHost
    return name.isEmpty ? host : name
  }

  fileprivate var clientKey: String {
    if !process.isEmpty { return process }
    return source.isEmpty ? "Unknown" : source
  }

  fileprivate var shortClientName: String {
    if !process.isEmpty { return displayProcessName(process) }
    return source.isEmpty ? "Unknown" : source
  }

  fileprivate func displayClient(fullPath: Bool) -> String {
    fullPath ? clientKey : shortClientName
  }

  fileprivate var flowKey: String {
    id + "|" + start + "|" + host
  }

  fileprivate var methodLabel: String {
    let lowerInbound = inboundType.lowercased()
    let lowerNetwork = network.lowercased()
    if lowerInbound.contains("socks") { return "SOCKS" }
    if lowerNetwork == "udp" { return "UDP" }
    if host.hasSuffix(":443") || host.lowercased().hasPrefix("https://") || lowerInbound.contains("https") {
      return "HTTPS"
    }
    if host.hasSuffix(":80") || host.lowercased().hasPrefix("http://") || lowerInbound.contains("http") {
      return "HTTP"
    }
    if !network.isEmpty { return network.uppercased() }
    if !inboundType.isEmpty { return inboundType.uppercased() }
    return "TCP"
  }

  @MainActor
  fileprivate var startTimeLabel: String {
    guard let date = ConnectionDateHelper.parse(start) else {
      return start.isEmpty ? "—" : start
    }
    return ConnectionDateHelper.clockTime.string(from: date)
  }

  @MainActor
  fileprivate func durationLabel(archived: Bool, now: Date) -> String {
    guard let startDate = ConnectionDateHelper.parse(start) else { return "—" }
    let endDate = (!end.isEmpty ? ConnectionDateHelper.parse(end) : nil) ?? (archived ? nil : now)
    guard let endDate else { return "—" }
    let seconds = max(0, endDate.timeIntervalSince(startDate))
    if seconds < 1 {
      return String(format: "%.0fms", seconds * 1000)
    }
    if seconds < 60 {
      return String(format: "%.1fs", seconds)
    }
    let total = Int(seconds)
    if total < 3600 {
      return "\(total / 60)m \(total % 60)s"
    }
    return "\(total / 3600)h \((total % 3600) / 60)m"
  }

  fileprivate func statusDotColor(archived: Bool, dark: Bool) -> Color {
    if !archived && (status.isEmpty || status == "Active") {
      return GlassPalette.success(dark: dark)
    }
    let text = archived ? archivedStatus : status
    if text.localizedCaseInsensitiveContains("fail") || text.localizedCaseInsensitiveContains("reject") {
      return GlassPalette.danger(dark: dark)
    }
    if text == "Completed" {
      return GlassPalette.accent(dark: dark)
    }
    return GlassPalette.inactive(dark: dark)
  }

  fileprivate func methodTintColor(dark: Bool) -> Color? {
    switch methodLabel {
    case "HTTPS": return GlassPalette.cyan(dark: dark)
    case "HTTP": return GlassPalette.warning(dark: dark)
    case "UDP", "QUIC", "STUN": return GlassPalette.indigo(dark: dark)
    default: return nil
    }
  }

  fileprivate var hasSemanticPolicyColor: Bool {
    let upper = policy.uppercased()
    return upper == "DIRECT" || upper.hasPrefix("REJECT")
  }

  fileprivate func policyColor(dark: Bool) -> Color {
    let upper = policy.uppercased()
    if upper == "DIRECT" {
      return GlassPalette.success(dark: dark)
    }
    if upper.hasPrefix("REJECT") {
      return GlassPalette.danger(dark: dark)
    }
    return .primary
  }

  // A paused active row can outlive its entry in the core's registry. Only
  // report a specific terminal result when the core supplied it.
  var archivedStatus: String {
    status.isEmpty || status == "Active" ? "Closed" : status
  }

  func detailRows(active: Bool) -> [(String, String)] {
    [
      ("Status", active ? "Active" : archivedStatus), ("Error", failure),
      ("Destination", host), ("Destination IP", destinationIP), ("Source", source),
      ("Source Port", sourcePort), ("Process", process), ("Protocol", network.uppercased()),
      ("Inbound", inboundType), ("Rule", rule), ("Policy", policy), ("Started", start), ("Ended", end),
      ("Upload", sizeText(upload)), ("Download", sizeText(download)), ("Connection ID", id),
    ]
    .filter { !$0.1.isEmpty }
  }

  func matches(_ search: String, archived: Bool) -> Bool {
    search.isEmpty
      || [host, destinationIP, source, process, network, inboundType, methodLabel, rule, policy,
          archived ? archivedStatus : status, failure]
        .contains { $0.localizedCaseInsensitiveContains(search) }
  }
}

func ruleForHost(_ host: String) -> RuleDraft {
  var v4 = in_addr()
  var v6 = in6_addr()
  if inet_pton(AF_INET, host, &v4) == 1 { return RuleDraft(type: "IP-CIDR", value: host + "/32") }
  if inet_pton(AF_INET6, host, &v6) == 1 {
    return RuleDraft(type: "IP-CIDR6", value: host + "/128")
  }
  return RuleDraft(type: "DOMAIN", value: host)
}

struct ConnectionBrowser: View {
  @ObservedObject var engine: Engine
  let connections: [Connection]
  var archived = false
  var title: String? = nil
  var onClearSelection: (() -> Void)? = nil

  @State private var selection: Connection.ID?
  @State private var search = ""
  @State private var paused: [Connection]?
  @State private var inspecting: Connection?
  @State private var finishedInspection: Connection?
  @State private var draft: RuleDraft?
  @State private var errorMessage: String?
  @State private var closing: Set<String> = []
  @State private var order = [KeyPathComparator(\Connection.host)]

  private var visible: [Connection] {
    (paused ?? connections).filter { $0.matches(search, archived: archived) }.sorted(using: order)
  }
  var body: some View {
    let visible = self.visible
    let selected = selection.flatMap { id in visible.first { $0.id == id } }
    VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 8) {
        if let title {
          Text(title)
            .font(.headline)
            .lineLimit(1)
            .truncationMode(.middle)
          Text("· \(plural(visible.count, "connection"))")
            .font(.callout)
            .foregroundStyle(.secondary)
        } else {
          Text(plural(visible.count, "connection"))
            .foregroundStyle(.secondary)
        }
        Spacer()
        GlassSearchField(placeholder: "Filter connections", text: $search, height: 24)
          .frame(maxWidth: 220)
        Button {
          if paused != nil { paused = nil } else { paused = connections }
        } label: {
          Label(paused == nil ? "Pause List" : "Resume List", systemImage: paused == nil ? "pause" : "play")
        }
        .buttonStyle(
          GlassButtonStyle(
            prominence: paused == nil ? .standard : .accent,
            size: .compact,
            active: paused != nil
          )
        )
        .help("Pause or resume updates to the table")

        if let onClearSelection {
          Button("Clear Selection", action: onClearSelection)
            .buttonStyle(GlassButtonStyle(size: .compact))
        }
      }

      Table(visible, selection: $selection, sortOrder: $order) {
        TableColumn("Destination", value: \.host).width(min: 115, ideal: 190)
        TableColumn("Status", value: archived ? \.archivedStatus : \.status)
          .width(min: 65, ideal: 85)
        TableColumn("Process", value: \.process) { c in
          Text(c.shortClientName)
            .lineLimit(1)
            .help(c.process)
        }
        .width(min: 76, ideal: 104)
        TableColumn("Policy", value: \.policy)
          .width(min: 85, ideal: 120)
        TableColumn("Rule", value: \.rule)
          .width(min: 80, ideal: 115)
        TableColumn("Upload", value: \.upload) {
          Text(sizeText($0.upload))
            .monospacedDigit()
            .frame(maxWidth: .infinity, alignment: .trailing)
        }
        .width(min: 64, ideal: 80)
        TableColumn("Download", value: \.download) {
          Text(sizeText($0.download))
            .monospacedDigit()
            .frame(maxWidth: .infinity, alignment: .trailing)
        }
        .width(min: 68, ideal: 84)
      }
      .scrollContentBackground(.hidden)
      .alternatingRowBackgrounds(.enabled)
      .overlay {
        if visible.isEmpty {
          GlassEmptyState(
            icon: "arrow.left.arrow.right.circle",
            title: search.isEmpty ? "No connections" : "No matching connections"
          )
        }
      }
      .contextMenu(forSelectionType: String.self) { keys in
        if let c = visible.first(where: { keys.contains($0.id) }) {
          Button("Inspect Connection") { inspect(c) }
          Button("Copy Destination") { copyText(c.host) }
          Button("Create Rule for Host…") { draft = ruleForHost(c.endpointHost) }
          if !archived {
            Divider()
            Button("Close Connection") { close(c) }.disabled(!canClose(c))
          }
        }
      } primaryAction: { keys in
        if let c = visible.first(where: { keys.contains($0.id) }) { inspect(c) }
      }

      GlassActionBar {
        Button("Inspect") { if let selected { inspect(selected) } }
          .buttonStyle(GlassButtonStyle())
          .disabled(selected == nil)
        Button("Copy Destination") { if let selected { copyText(selected.host) } }
          .buttonStyle(GlassButtonStyle())
          .disabled(selected == nil)
        Spacer()
        if !archived {
          let closeEnabled = selected.map(canClose) ?? false
          Button("Close Connection") { if let selected { close(selected) } }
            .buttonStyle(GlassButtonStyle(prominence: closeEnabled ? .destructive : .standard))
            .disabled(!closeEnabled)
        }
      }
    }
    .sheet(item: $inspecting) { item in
      let sameFlow: (Connection) -> Bool = { $0.id == item.id && $0.start == item.start }
      let live = !archived && engine.live.connections.contains(where: sameFlow)
      let current = connections.first(where: sameFlow) ?? item
      let resolved = finishedInspection ?? current
      ConnectionDetails(
        connection: resolved,
        active: live,
        onCreateRule: resolved.endpointHost.isEmpty ? nil : {
          inspecting = nil
          draft = ruleForHost(resolved.endpointHost)
        }
      )
      .task(id: live) {
        guard !archived, !live, engine.running, !item.start.isEmpty else { return }
        let result = try? await engine.api("/history")
        guard !Task.isCancelled, inspecting.map(sameFlow) == true else { return }
        let rows = result?["connections"] as? [[String: Any]] ?? []
        finishedInspection = rows.lazy.map(Connection.init).first(where: sameFlow)
      }
    }
    .sheet(item: $draft) { RuleEditor(engine: engine, draft: $0) }
    .alert(
      "Connection",
      isPresented: Binding(get: { errorMessage != nil }, set: { if !$0 { errorMessage = nil } })
    ) {
      Button("OK") { errorMessage = nil }
    } message: {
      Text(errorMessage ?? "")
    }
  }

  private func inspect(_ c: Connection) {
    finishedInspection = nil
    inspecting = c
  }
  private func canClose(_ c: Connection) -> Bool {
    engine.running && !closing.contains(c.id) && connections.contains(where: { $0.id == c.id })
  }
  private func close(_ c: Connection) {
    guard canClose(c), let id = c.id.addingPercentEncoding(withAllowedCharacters: .alphanumerics)
    else { return }
    closing.insert(c.id)
    Task {
      defer { closing.remove(c.id) }
      do { _ = try await engine.api("/connections/" + id, method: "DELETE") } catch {
        errorMessage = error.localizedDescription
      }
    }
  }
}

private struct ConnectionDetails: View {
  let connection: Connection
  let active: Bool
  var onCreateRule: (() -> Void)? = nil
  @Environment(\.dismiss) private var dismiss

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        Text("Connection Details").font(.title2.bold())
        Spacer()
        Label(active ? "Active" : connection.archivedStatus, systemImage: "circle.fill")
          .labelStyle(StatusStyle(active: active))
      }
      ScrollView {
        Grid(alignment: .leading, horizontalSpacing: 22, verticalSpacing: 8) {
          ForEach(connection.detailRows(active: active), id: \.0) { label, value in
            GridRow {
              Text(label).foregroundStyle(.secondary)
              Text(value).textSelection(.enabled)
            }
          }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
      }
      .glassSurface(cornerRadius: 12, level: .inset)

      GlassActionBar {
        Button("Copy Details") {
          copyText(connection.detailRows(active: active).map { $0.0 + ": " + $0.1 }.joined(separator: "\n"))
        }
        .buttonStyle(GlassButtonStyle())
        if let onCreateRule {
          Button("Create Rule for Host…") {
            dismiss()
            onCreateRule()
          }
          .buttonStyle(GlassButtonStyle())
        }
        Spacer()
        Button("Done") { dismiss() }
          .buttonStyle(GlassButtonStyle(prominence: .accent))
          .keyboardShortcut(.defaultAction)
      }
    }
    .padding(22)
    .frame(width: 520, height: 460)
  }
}

private enum TrafficDimension: String, CaseIterable {
  case process = "Process"
  case device = "Device"
  case host = "Host"
  case policy = "Policy"
  func key(_ c: Connection) -> String {
    switch self {
    case .process: return c.process.isEmpty ? "Unknown process" : c.process
    case .device: return c.source.isEmpty ? "Unknown device" : c.source
    case .host: return c.endpointHost
    case .policy: return c.policy.isEmpty ? "—" : c.policy
    }
  }
}

private struct ClientSummary: Identifiable {
  let id: String
  let count: Int
  let upload, download: Int64
  static func rows(_ connections: [Connection], by dimension: TrafficDimension) -> [ClientSummary] {
    Dictionary(grouping: connections, by: dimension.key).map { key, values in
      ClientSummary(
        id: key, count: values.count, upload: values.reduce(0) { $0 + $1.upload },
        download: values.reduce(0) { $0 + $1.download })
    }.sorted {
      let a = $0.upload + $0.download
      let b = $1.upload + $1.download
      return a == b ? $0.id.localizedStandardCompare($1.id) == .orderedAscending : a > b
    }
  }
}

private struct TrafficInspector: View {
  @Environment(\.colorScheme) private var scheme
  @ObservedObject var engine: Engine
  var search = ""
  @State private var dimension = TrafficDimension.host
  @State private var period = "Today"
  @State private var sortOrder = [KeyPathComparator(\ClientSummary.download, order: .reverse)]

  var body: some View {
    let dark = scheme == .dark
    let totals = engine.live.traffic.totals(period == "Today" ? .day : .month)
    let summaryRows = ClientSummary.rows(engine.live.connections, by: dimension).filter {
      search.isEmpty || $0.id.localizedCaseInsensitiveContains(search)
    }.sorted(using: sortOrder)

    VStack(alignment: .leading, spacing: 12) {
      HStack(spacing: 12) {
        trafficMetricCard(title: "Upload", value: sizeText(totals.0), icon: "arrow.up.circle.fill", tint: GlassPalette.accent(dark: dark))
        trafficMetricCard(title: "Download", value: sizeText(totals.1), icon: "arrow.down.circle.fill", tint: GlassPalette.cyan(dark: dark))
        trafficMetricCard(title: "Active Flows", value: "\(engine.live.connections.count)", icon: "arrow.left.arrow.right.circle.fill", tint: GlassPalette.success(dark: dark))
        Spacer(minLength: 4)
        GlassSegmentedPill(
          options: ["Today", "Month"],
          selection: $period,
          style: .toolbarTabs
        ) { $0 == "Today" ? "Today" : "This Month" }
      }
      .padding(12)
      .glassSurface(cornerRadius: 14, level: .card)

      VStack(alignment: .leading, spacing: 10) {
        HStack {
          Text("Active Connections").font(.headline)
          Spacer()
          GlassSegmentedPill(
            options: TrafficDimension.allCases,
            selection: $dimension,
            style: .toolbarTabs
          ) { $0.rawValue }
        }
        Table(summaryRows, sortOrder: $sortOrder) {
          TableColumn(dimension.rawValue, value: \.id) { row in
            Text(dimension == .process ? displayProcessName(row.id) : row.id)
              .lineLimit(1)
              .help(row.id)
          }
          TableColumn("Connections", value: \.count) { Text("\($0.count)").monospacedDigit() }
            .width(min: 95, ideal: 115)
          TableColumn("Upload", value: \.upload) { Text(sizeText($0.upload)).monospacedDigit() }
            .width(min: 80, ideal: 100)
          TableColumn("Download", value: \.download) { Text(sizeText($0.download)).monospacedDigit() }
            .width(min: 80, ideal: 100)
        }
        .scrollContentBackground(.hidden)
        .alternatingRowBackgrounds(.enabled)
        .overlay {
          if summaryRows.isEmpty {
            GlassEmptyState(icon: "chart.bar", title: "No matching active connections")
          }
        }
      }
      .padding(12)
      .glassSurface(cornerRadius: 14, level: .card)
    }
  }

  private func trafficMetricCard(title: String, value: String, icon: String, tint: Color) -> some View {
    HStack(spacing: 10) {
      Image(systemName: icon)
        .font(.system(size: 18))
        .foregroundStyle(tint)
      VStack(alignment: .leading, spacing: 2) {
        Text(title)
          .font(.system(size: 11, weight: .medium))
          .foregroundStyle(.secondary)
        Text(value)
          .font(.system(size: 15, weight: .semibold).monospacedDigit())
      }
    }
    .padding(.horizontal, 12)
    .padding(.vertical, 8)
    .glassSurface(cornerRadius: 10, level: .inset)
  }
}

struct Clients: View {
  @ObservedObject var engine: Engine
  let devices: Bool
  @State private var selected: String?
  @State private var sortOrder = [KeyPathComparator(\ClientSummary.download, order: .reverse)]
  private var dimension: TrafficDimension { devices ? .device : .process }

  init(engine: Engine, devices: Bool, selected: String? = nil) {
    self.engine = engine
    self.devices = devices
    _selected = State(initialValue: selected)
  }

  var body: some View {
    let clients = ClientSummary.rows(engine.live.connections, by: dimension).sorted(using: sortOrder)
    GeometryReader { geo in
      VStack(spacing: 12) {
        Table(clients, selection: $selected, sortOrder: $sortOrder) {
          TableColumn(devices ? "Device" : "Process", value: \.id) { row in
            Text(devices ? row.id : displayProcessName(row.id))
              .lineLimit(1)
              .truncationMode(.middle)
              .help(row.id)
          }
          .width(min: 130, ideal: 210)
          TableColumn("Active Connections", value: \.count) {
            Text("\($0.count)").monospacedDigit()
          }
          .width(min: 110, ideal: 125, max: 145)
          TableColumn("Upload", value: \.upload) {
            Text(sizeText($0.upload)).monospacedDigit()
          }
          .width(min: 80, ideal: 95)
          TableColumn("Download", value: \.download) {
            Text(sizeText($0.download)).monospacedDigit()
          }
          .width(min: 80, ideal: 95)
        }
        .scrollContentBackground(.hidden)
        .alternatingRowBackgrounds(.enabled)
        .overlay {
          if clients.isEmpty {
            GlassEmptyState(
              icon: devices ? "wifi.router" : "apple.terminal",
              title: "No active connections"
            )
          }
        }
        .glassSurface(cornerRadius: 14, level: .card)
        .frame(height: selected == nil ? nil : max(150, min(250, geo.size.height * 0.36)))
        .frame(maxHeight: selected == nil ? .infinity : nil)

        if let selected {
          ConnectionBrowser(
            engine: engine,
            connections: engine.live.connections.filter { dimension.key($0) == selected },
            title: devices ? selected : displayProcessName(selected),
            onClearSelection: { self.selected = nil }
          )
          .padding(12)
          .frame(minHeight: 260, maxHeight: .infinity)
          .glassSurface(cornerRadius: 14, level: .card)
        }
      }
    }
    .onChange(of: devices) { _, _ in selected = nil }
  }
}
