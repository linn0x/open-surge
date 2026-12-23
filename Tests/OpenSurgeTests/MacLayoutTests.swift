import AppKit
import SwiftUI
import XCTest

@testable import OpenSurge

@MainActor final class MacLayoutTests: XCTestCase {
  func testOverviewAndScriptLibraryRenderAtWindowSize() throws {
    _ = NSApplication.shared
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    let store = ProfileStore(directory: directory)
    try """
    [Script]
    Connection panel = script-path=panel.js
    Refresh overnight = type=cron,cronexp="0 2 * * *",script-path=refresh.js
    Local resolver = type=dns,script-path=dns.js
    [Rule]
    FINAL,DIRECT
    """.write(to: store.url(for: ProfileStore.defaultName), atomically: true, encoding: .utf8)
    let engine = Engine(profileDirectory: directory)
    XCTAssertEqual(engine.profile.ruleScripts.count, 3)
    engine.running = true
    engine.status = "Running"
    engine.network = "Wi-Fi"
    engine.latency = 24
    engine.live.traffic.record(up: 148_000_000, down: 642_000_000, at: Date())
    engine.live.upHistory = [
      12_000, 18_500, 24_000, 42_000, 31_000, 56_000, 49_000, 72_000, 64_000, 91_000, 84_000,
      118_000, 95_000, 142_000, 128_000, 108_000,
    ]
    engine.live.downHistory = [
      48_000, 96_000, 140_000, 210_000, 185_000, 320_000, 410_000, 380_000, 520_000, 460_000,
      610_000, 540_000, 680_000, 740_000, 620_000, 590_000,
    ]
    engine.live.connections = [
      Connection([
        "id": "101",
        "status": "Active",
        "start": "2026-11-24T22:40:00Z",
        "upload": Int64(33_792),
        "download": Int64(88_064),
        "rule": "FINAL",
        "rulePayload": "",
        "chains": ["Select", "DIRECT"],
        "metadata": [
          "host": "api.apple-cloudkit.com",
          "destinationPort": "443",
          "destinationIP": "17.248.192.11",
          "sourceIP": "127.0.0.1",
          "sourcePort": "52411",
          "process": "",
          "network": "tcp",
          "type": "HTTP",
        ],
      ]),
      Connection([
        "id": "102",
        "status": "Active",
        "start": "2026-11-24T22:41:12Z",
        "upload": Int64(45_056),
        "download": Int64(48_128),
        "rule": "DOMAIN-SUFFIX",
        "rulePayload": "microsoft.com",
        "chains": ["Proxy", "HK-01"],
        "metadata": [
          "host": "edge.microsoft.com",
          "destinationPort": "443",
          "destinationIP": "20.112.250.133",
          "sourceIP": "127.0.0.1",
          "sourcePort": "52419",
          "process": "/Applications/Microsoft Edge.app/Contents/Frameworks/Microsoft Edge Helper.app/Contents/MacOS/Microsoft Edge Helper",
          "network": "tcp",
          "type": "SOCKS5",
        ],
      ]),
      Connection([
        "id": "103",
        "status": "Active",
        "start": "2026-11-24T22:42:05Z",
        "upload": Int64(18_432),
        "download": Int64(73_728),
        "rule": "FINAL",
        "rulePayload": "",
        "chains": ["Select", "DIRECT"],
        "metadata": [
          "host": "1rpc.io",
          "destinationPort": "443",
          "destinationIP": "104.26.10.233",
          "sourceIP": "127.0.0.1",
          "sourcePort": "52431",
          "process": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
          "network": "tcp",
          "type": "HTTPS",
        ],
      ]),
    ]
    try render(
      ScriptLibrary(engine: engine), name: "scripts", size: NSSize(width: 660, height: 460))
    try render(
      Overview(engine: engine, system: SystemProxy(), manageDevices: {}).padding(20),
      name: "overview", size: NSSize(width: 760, height: 565))
    try render(
      Overview(engine: engine, system: SystemProxy(), manageDevices: {}).padding(20).background(GlassWindowBackdrop(style: .main)),
      name: "overview-dark", size: NSSize(width: 760, height: 565), appearance: .darkAqua)
    for (name, appearance) in [("active-light", NSAppearance.Name.aqua), ("active-dark", .darkAqua)] {
      try render(Dashboard(engine: engine, initialTab: .active),
        name: name, size: NSSize(width: 1180, height: 680), appearance: appearance)
    }
    try render(Dashboard(engine: engine, initialTab: .active),
      name: "active-compact", size: NSSize(width: 860, height: 540), appearance: .aqua)
    try render(
      Dashboard(engine: engine),
      name: "dashboard-dark", size: NSSize(width: 1180, height: 680), appearance: .darkAqua)
    try render(
      Dashboard(engine: engine),
      name: "dashboard-light", size: NSSize(width: 1180, height: 680), appearance: .aqua)
    try render(
      Clients(engine: engine, devices: false, selected: "Unknown process").padding(20),
      name: "clients-selected", size: NSSize(width: 980, height: 660), appearance: .aqua)
    try render(
      MainView(engine: engine, system: SystemProxy()),
      name: "main-activity", size: NSSize(width: 1200, height: 820), appearance: .aqua)
    try render(
      MainView(engine: engine, system: SystemProxy()),
      name: "main-activity-dark", size: NSSize(width: 1200, height: 820), appearance: .darkAqua)
    try render(
      AIIntegration(engine: engine)
        .padding(20)
        .background(GlassWindowBackdrop(style: .main)),
      name: "cli-hub-dark", size: NSSize(width: 980, height: 760), appearance: .darkAqua)
    try render(
      AIIntegration(engine: engine)
        .padding(20)
        .background(GlassWindowBackdrop(style: .main)),
      name: "cli-hub-light", size: NSSize(width: 980, height: 760), appearance: .aqua)
  }

  func testTrafficDoesNotInvalidateUnrelatedWindows() {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: directory) }
    let engine = Engine(profileDirectory: directory)
    var updates = 0
    let subscription = engine.objectWillChange.sink { updates += 1 }
    defer { subscription.cancel() }
    let changed = expectation(description: "Connection readers still receive changes")
    withObservationTracking {
      _ = engine.live.connections.count
    } onChange: {
      changed.fulfill()
    }
    engine.live.connections = [Connection(["id": "fixture"])]
    engine.live.entries.append(Entry(text: "fixture"))
    engine.live.upHistory.append(1)
    engine.live.hits[1] = 1
    wait(for: [changed], timeout: 1)
    XCTAssertEqual(updates, 0)
    engine.running = true
    XCTAssertEqual(updates, 1)
  }

  func testTrayMenuDoesNotRefreshWhileTrafficIsUpdating() {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: directory) }
    let engine = Engine(profileDirectory: directory)
    let menu = TrayMenuState(engine: engine)
    var updates = 0
    let subscription = menu.objectWillChange.sink { updates += 1 }
    defer { subscription.cancel() }

    for n in 1...10 {
      engine.live.download = Int64(n)
      engine.live.downHistory.append(Int64(n))
      engine.live.connections = []
      engine.groupSelections["Proxy"] = "Node \(n)"
      engine.live.entries = []
    }
    XCTAssertEqual(updates, 0)
    engine.running = true
    engine.running = true
    engine.busy = true
    XCTAssertEqual(updates, 2)
  }

  func testEnhancedModeApprovalSettingsURLsIncludeSystemExtensionPanes() {
    let urls = EnhancedModeController.approvalSettingsURLs.map(\.absoluteString)
    XCTAssertFalse(urls.isEmpty)
    XCTAssertTrue(urls.contains { $0.contains("preference.security") })
  }

  func testDashboardKeepsSelectionAndMenuTargetDuringUpdates() throws {
    _ = NSApplication.shared
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: directory) }
    let engine = Engine(profileDirectory: directory)
    func row(_ id: String, _ bytes: Int64) -> Connection {
      Connection(["id": id, "download": bytes, "metadata": ["host": id, "destinationPort": "443"]])
    }
    let first = row("first", 9)
    let second = row("second", 20)
    engine.live.connections = [first, second]
    let size = NSSize(width: 1180, height: 680)
    let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: .borderless,
      backing: .buffered, defer: false)
    window.isReleasedWhenClosed = false
    defer { window.close() }
    let host = NSHostingView(rootView: Dashboard(engine: engine, initialTab: .active)
      .frame(width: size.width, height: size.height))
    window.contentView = host
    host.layoutSubtreeIfNeeded()
    let table = try XCTUnwrap(host.dashboardConnectionTable)
    func value(_ column: String, _ row: Int) -> String? {
      let index = table.column(withIdentifier: .init(column))
      return (table.view(atColumn: index, row: row, makeIfNecessary: true) as? NSTextField)?.stringValue
    }
    XCTAssertEqual(table.numberOfRows, 2)
    table.selectRowIndexes([1], byExtendingSelection: false)
    let menu = try XCTUnwrap(table.menu)
    menu.delegate?.menuNeedsUpdate?(menu)
    let item = try XCTUnwrap(menu.item(withTitle: "Inspect Connection"))
    XCTAssertEqual((item.representedObject as? Connection)?.id, "second")
    table.sortDescriptors = [NSSortDescriptor(key: "Down", ascending: false)]
    host.layoutSubtreeIfNeeded()
    XCTAssertEqual(value("Destination", 0), "second:443")
    XCTAssertEqual(table.selectedRow, 0)
    engine.live.connections = [row("third", 90), row("second", 42), first]
    host.layoutSubtreeIfNeeded()
    XCTAssertEqual(table.numberOfRows, 3)
    XCTAssertEqual(table.selectedRow, 1)
    XCTAssertEqual(value("Down", 1), sizeText(42))
    engine.live.connections = [first]
    host.layoutSubtreeIfNeeded()
    XCTAssertEqual(table.numberOfRows, 1)
    XCTAssertEqual(table.selectedRow, -1)
    XCTAssertEqual(value("Destination", 0), "first:443")
    XCTAssertEqual((item.representedObject as? Connection)?.id, "second")
    engine.live.connections = []
    host.layoutSubtreeIfNeeded()
    XCTAssertEqual(table.numberOfRows, 0)
  }

  func testCompactWindows() throws {
    _ = NSApplication.shared
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    let store = ProfileStore(directory: directory)
    let longName = "🇸🇬 新加坡低延迟专线测试节点 Singapore Long Name 1234567890"
    try store.save("""
    [Proxy]
    \(longName) = http, localhost, 8080
    [Proxy Group]
    ☁️ 海外媒体流量分组与备用自动选择组 Long group name = select, \(longName), DIRECT
    [Rule]
    FINAL,DIRECT
    """, named: ProfileStore.defaultName)
    let engine = Engine(profileDirectory: directory)
    let system = SystemProxy()
    XCTAssertEqual(engine.profile.groups.count, 1)
    for page in Page.allCases {
      try autoreleasepool {
        try render(MainView(engine: engine, system: system, initialPage: page),
          name: "compact-" + page.rawValue, size: NSSize(width: 900, height: 660))
      }
    }
    engine.running = true
    engine.status = "Running"
    engine.network = "Wi-Fi"
    engine.groupSelections = ["☁️ 海外媒体流量分组与备用自动选择组 Long group name": longName]
    engine.live.connections = [
      Connection(["id": "test", "status": "Active", "chains": [longName],
        "metadata": ["host": "a-very-long-subdomain.example.org", "process": "Browser", "destinationPort": "443"],
        "upload": Int64(123456789), "download": Int64(987654321)])
    ]
    for page in Page.allCases {
      try autoreleasepool {
        try render(MainView(engine: engine, system: system, initialPage: page),
          name: "running-" + page.rawValue, size: NSSize(width: 900, height: 660), appearance: .darkAqua)
      }
    }
    try render(ProfileLibrary(engine: engine), name: "profiles", size: NSSize(width: 550, height: 380))
    try render(ModulesView(engine: engine), name: "modules", size: NSSize(width: 590, height: 360))
    try render(ProfileEditor(engine: engine), name: "editor", size: NSSize(width: 580, height: 440))
    try render(GatewayPanel(engine: engine), name: "gateway", size: NSSize(width: 720, height: 525))
    try render(ScriptLibrary(engine: engine), name: "small-scripts", size: NSSize(width: 440, height: 300))
    for tab in DashboardTab.allCases {
      try render(Dashboard(engine: engine, initialTab: tab), name: "small-" + tab.rawValue,
                 size: NSSize(width: 860, height: 540))
    }
    for width in [1150, 1180] {
      try render(Dashboard(engine: engine, initialTab: .active), name: "active-\(width)",
        size: NSSize(width: width, height: 680))
    }
    try render(TrayPolicyPicker(engine: engine), name: "small-tray", size: NSSize(width: 490, height: 380))
  }

  private func render<V: View>(
    _ view: V, name: String, size: NSSize, appearance: NSAppearance.Name = .aqua
  ) throws {
    let bounds = NSRect(origin: .zero, size: size)
    let host = NSHostingView(
      rootView: view
        .environment(\.colorScheme, appearance == .darkAqua ? .dark : .light)
        .frame(width: size.width, height: size.height)
        .background(Color(nsColor: .windowBackgroundColor)))
    host.frame = bounds
    let window = NSWindow(
      contentRect: bounds, styleMask: [.borderless], backing: .buffered, defer: false)
    window.isReleasedWhenClosed = false
    window.appearance = NSAppearance(named: appearance)
    window.contentView = host
    defer { window.close() }
    host.layoutSubtreeIfNeeded()
    func checkTableWidths(_ view: NSView) {
      if let table = view as? NSTableView, let clip = table.enclosingScrollView?.contentView,
         clip.bounds.width > 0 {
        if name.hasPrefix("active-") || name == "small-Active Connections" {
          XCTAssertNotNil(table.view(atColumn: 0, row: 0, makeIfNecessary: false))
        }
        XCTAssertLessThanOrEqual(table.frame.width, clip.bounds.width + 1,
          "\(name) has offscreen columns: \(table.tableColumns.map(\.title))")
      }
      view.subviews.forEach(checkTableWidths)
    }
    checkTableWidths(host)
    window.display()
    host.displayIfNeeded()
    CATransaction.flush()
    let bitmap = try XCTUnwrap(host.bitmapImageRepForCachingDisplay(in: bounds))
    host.cacheDisplay(in: bounds, to: bitmap)
    let png = try XCTUnwrap(bitmap.representation(using: .png, properties: [:]))
    XCTAssertGreaterThanOrEqual(bitmap.pixelsWide, Int(size.width))
    XCTAssertGreaterThan(png.count, 6_000)
    if let path = ProcessInfo.processInfo.environment["OPEN_SURGE_UI_SNAPSHOTS"] {
      let output = URL(fileURLWithPath: path, isDirectory: true)
      try FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)
      try png.write(to: output.appendingPathComponent(name + ".png"), options: .atomic)
    }
  }
}

@MainActor extension NSView {
  var dashboardConnectionTable: NSTableView? {
    if let table = self as? NSTableView, table.tableColumns.last?.title == "Destination" {
      return table
    }
    return subviews.lazy.compactMap(\.dashboardConnectionTable).first
  }
}
