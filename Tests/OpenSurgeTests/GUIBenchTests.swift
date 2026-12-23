import AppKit
import SwiftUI
import XCTest

@testable import OpenSurge

@MainActor final class GUIBenchTests: XCTestCase {
  func testMenuBarOnly() throws {
    _ = NSApplication.shared
    let savedPolicy = NSApp.activationPolicy()
    let suite = UUID().uuidString
    let prefs = try XCTUnwrap(UserDefaults(suiteName: suite))
    defer { prefs.removePersistentDomain(forName: suite) }
    XCTAssertTrue(DockVisibility.apply(menuBarOnly: true, defaults: prefs))
    XCTAssertEqual(NSApp.activationPolicy(), .accessory)
    XCTAssertTrue(prefs.bool(forKey: DockVisibility.key))
    XCTAssertTrue(DockVisibility.apply(menuBarOnly: false, defaults: prefs))
    XCTAssertEqual(NSApp.activationPolicy(), .regular)
    XCTAssertFalse(prefs.bool(forKey: DockVisibility.key))
    NSApp.setActivationPolicy(savedPolicy)
  }

  func testLayoutUnderLoad() throws {
    try XCTSkipUnless(
      ProcessInfo.processInfo.environment["GUI_OUT"] != nil,
      "Set GUI_OUT to an existing output directory to run layout benchmarks")
    _ = NSApplication.shared
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let names = (1...82).map { "Node \($0)" }
    let nodes = names.map { "\($0) = http, localhost, 8080" }
    let groups = (1...27).map { "Group \($0) = select, " + names.joined(separator: ", ") }
    let source = ["[Proxy]"] + nodes + ["[Proxy Group]"] + groups + ["[Rule]", "FINAL,DIRECT"]
    try ProfileStore(directory: dir).save(
      source.joined(separator: "\n"), named: ProfileStore.defaultName)
    let engine = Engine(profileDirectory: dir)
    XCTAssertEqual(engine.profile.groups.count, 27)
    // Construct snapshots outside the timed layout pass, just as the engine decodes off-main.
    func snapshot(_ generation: Int) -> [Connection] {
      (0..<1500).map { offset in
        let i = offset + generation * 10
        return Connection([
          "id": String(i),
          "metadata": [
            "host": "host-\(i).example", "process": "client-\(i%120)", "destinationPort": "443",
          ], "download": Int64(i + generation * 1024),
        ])
      }
    }
    let data = snapshot(0)
    let churn = ProcessInfo.processInfo.environment["GUI_CHURN"] == "1"
    let frames = churn ? (1...12).map(snapshot) : Array(repeating: data, count: 12)
    func run<V: View>(_ name: String, _ v: V, width: CGFloat = 980, height: CGFloat = 680) throws {
      engine.live.connections = data
      let rect = NSRect(x: 0, y: 0, width: width, height: height)
      let window = NSWindow(
        contentRect: rect, styleMask: .borderless, backing: .buffered, defer: false)
      window.isReleasedWhenClosed = false
      defer { window.close() }
      let start = CACurrentMediaTime()
      let host = NSHostingView(
        rootView: v.frame(width: width, height: height).background(
          Color(nsColor: .windowBackgroundColor)))
      window.contentView = host
      host.frame = rect
      host.layoutSubtreeIfNeeded()
      let first = CACurrentMediaTime() - start
      var times = [Double]()
      for i in 1...12 {
        let tick = CACurrentMediaTime()
        engine.live.connections = frames[i - 1]
        engine.live.downHistory.append(Int64(i))
        engine.live.entries.insert(Entry(text: "test"), at: 0)
        host.layoutSubtreeIfNeeded()
        times.append((CACurrentMediaTime() - tick) * 1000)
      }
      // Validate cell reuse independently of elapsed time. A fast but stale table
      // must fail this benchmark, including after scrolling beyond the first page.
      if name == "dashboard-active" {
        let table = try XCTUnwrap(host.dashboardConnectionTable)
        let expected = try XCTUnwrap(frames.last)
        XCTAssertEqual(table.numberOfRows, expected.count)
        let column = table.column(withIdentifier: .init("Destination"))
        for row in [0, expected.count - 1, 0] {
          table.scrollRowToVisible(row)
          host.layoutSubtreeIfNeeded()
          let field = try XCTUnwrap(table.view(atColumn: column, row: row, makeIfNecessary: true) as? NSTextField)
          XCTAssertEqual(field.stringValue, expected[row].host)
        }
      }
      let sorted = times.sorted()
      print(
        "GUIBENCH", name, "open ms", first * 1000, "tick median ms", (sorted[5] + sorted[6]) / 2,
        "max",
        times.max()!)
      if let path = ProcessInfo.processInfo.environment["GUI_OUT"] {
        window.display()
        host.displayIfNeeded()
        CATransaction.flush()
        let bitmap = try XCTUnwrap(host.bitmapImageRepForCachingDisplay(in: rect))
        host.cacheDisplay(in: rect, to: bitmap)
        try bitmap.representation(using: .png, properties: [:])?.write(
          to: URL(fileURLWithPath: path + "/" + name + ".png"))
      }
    }
    try run("activity", Activity(engine: engine, edit: {}, policy: {}))
    try run("tray", TrayPolicyPicker(engine: engine), width: 530, height: 440)
    try run("connections", ConnectionBrowser(engine: engine, connections: data))
    try run("policy", Policies(engine: engine))
    engine.running = true
    engine.status = "Running"
    engine.groupSelections = Dictionary(
      uniqueKeysWithValues: (1...27).map { ("Group \($0)", "Node \($0)") })
    try run("policy-active", Policies(engine: engine), width: 660, height: 540)
    try run("tray-root", Tray(engine: engine, system: SystemProxy()), width: 304, height: 450)
    try run("dashboard", Dashboard(engine: engine), width: 1180, height: 680)
    try run(
      "dashboard-active", Dashboard(engine: engine, initialTab: .active), width: 1180, height: 680)
  }
}
