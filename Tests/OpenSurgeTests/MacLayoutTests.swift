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
    engine.latency = 24
    engine.traffic.record(up: 148_000_000, down: 642_000_000, at: Date())
    engine.upHistory = [
      12_000, 18_500, 24_000, 42_000, 31_000, 56_000, 49_000, 72_000, 64_000, 91_000, 84_000,
      118_000, 95_000, 142_000, 128_000, 108_000,
    ]
    engine.downHistory = [
      48_000, 96_000, 140_000, 210_000, 185_000, 320_000, 410_000, 380_000, 520_000, 460_000,
      610_000, 540_000, 680_000, 740_000, 620_000, 590_000,
    ]
    engine.connections = [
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

  func testTrayMenuDoesNotRefreshWhileTrafficIsUpdating() {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: directory) }
    let engine = Engine(profileDirectory: directory)
    let menu = TrayMenuState(engine: engine)
    var updates = 0
    let subscription = menu.objectWillChange.sink { updates += 1 }
    defer { subscription.cancel() }

    for n in 1...10 {
      engine.download = Int64(n)
      engine.downHistory.append(Int64(n))
      engine.connections = []
      engine.groupSelections["Proxy"] = "Node \(n)"
      engine.entries = []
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
