import AppKit
import Combine
import SwiftUI
#if canImport(Sparkle)
import Sparkle

@MainActor private enum AppUpdates {
  static let controller = SPUStandardUpdaterController(
    startingUpdater: true, updaterDelegate: nil, userDriverDelegate: nil)
}
#endif

enum Page: String, CaseIterable, Identifiable {
  case activity = "Activity"
  case overview = "Overview"
  case devices = "Device Connectivity"
  case ai = "CLI & MCP"
  case process = "Process"
  case device = "Device"
  case policy = "Policy"
  case rule = "Rule"
  case capture = "Capture"
  case decrypt = "Decrypt"
  case rewrite = "Rewrite"
  case more = "More"
  var id: Self { self }
  var icon: String {
    switch self {
    case .activity: return "waveform.path.ecg.rectangle"
    case .overview: return "square.grid.2x2"
    case .devices: return "point.3.connected.trianglepath.dotted"
    case .ai: return "terminal"
    case .process: return "apple.terminal"
    case .device: return "wifi.router"
    case .policy: return "arrow.triangle.branch"
    case .rule: return "checklist"
    case .capture: return "viewfinder"
    case .decrypt: return "lock.open"
    case .rewrite: return "pencil.and.outline"
    case .more: return "switch.2"
    }
  }
}

@MainActor enum DockVisibility {
  static let key = "menuBarOnly"

  @discardableResult
  static func apply(menuBarOnly: Bool, defaults: UserDefaults = .standard) -> Bool {
    guard NSApp.setActivationPolicy(menuBarOnly ? .accessory : .regular) else { return false }
    defaults.set(menuBarOnly, forKey: key)
    return true
  }
}

@MainActor final class AppDelegate: NSObject, NSApplicationDelegate {
  let engine = Engine()
  let system = SystemProxy()

  private func disableSystemProxyIfNeeded() {
    guard system.enabled else { return }
    do { try system.restoreAutomatically(port: engine.port) } catch {
      engine.error = error.localizedDescription
    }
  }

  func applicationDidFinishLaunching(_ notification: Notification) {
    #if canImport(Sparkle)
    _ = AppUpdates.controller
    #endif
    DockVisibility.apply(menuBarOnly: UserDefaults.standard.bool(forKey: DockVisibility.key))
    NSApp.activate(ignoringOtherApps: true)
    engine.onWillStop = { [weak self] in self?.disableSystemProxyIfNeeded() }
    engine.onUnexpectedExit = { [weak self] in self?.disableSystemProxyIfNeeded() }
    if system.enabled {
      do { try system.restoreAutomatically(port: engine.port) } catch {
        engine.error =
          "Restore the previous system proxy in Overview. " + error.localizedDescription
      }
    }
  }
  func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

  func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    if system.enabled {
      do { try system.set(false, port: engine.port) } catch {
        engine.error = error.localizedDescription
        return .terminateCancel
      }
    }
    engine.stop()
    return .terminateNow
  }
}
struct OpenSurgeApp: App {
  @NSApplicationDelegateAdaptor(AppDelegate.self) var app
  var body: some Scene {
    Window("Open Surge", id: "main") {
      MainView(engine: app.engine, system: app.system)
    }.windowStyle(.hiddenTitleBar).defaultSize(width: 1243, height: 916)
    Window("Modules", id: "modules") {
      ModulesView(engine: app.engine)
        .engineErrorAlert(engine: app.engine)
    }.defaultSize(width: 650, height: 430)
    Window("Profiles", id: "profiles") {
      ProfileLibrary(engine: app.engine)
        .engineErrorAlert(engine: app.engine)
    }.windowResizability(.contentSize)
    Window("Scripts & Panels", id: "scripts") {
      ScriptLibrary(engine: app.engine)
        .engineErrorAlert(engine: app.engine)
    }.defaultSize(width: 660, height: 460)
    Window("Open Surge Dashboard", id: "dashboard") {
      Dashboard(engine: app.engine, system: app.system)
        .engineErrorAlert(engine: app.engine)
    }.windowStyle(.hiddenTitleBar).defaultSize(width: 1180, height: 680)
    MenuBarExtra("Open Surge", systemImage: "waveform.path.ecg.rectangle") {
      Tray(engine: app.engine, system: app.system)
    }.menuBarExtraStyle(.window)
  }
}

// Redraw the menu commands independently of the engine's live traffic samples.
final class TrayMenuState: ObservableObject {
  let objectWillChange = ObservableObjectPublisher()
  let engine: Engine
  private var subscription: AnyCancellable?

  @MainActor init(engine: Engine) {
    self.engine = engine
    subscription = Publishers.CombineLatest4(
      engine.$status.removeDuplicates(), engine.$running.removeDuplicates(),
      engine.$busy.removeDuplicates(), engine.$mode.removeDuplicates()
    )
    .combineLatest(engine.$profileName.removeDuplicates(), engine.$profileNames.removeDuplicates())
    .dropFirst()
    .sink { [weak self] _ in self?.objectWillChange.send() }
  }
}

struct Tray: View {
  @Environment(\.dismissWindow) private var dismissWindow
  @AppStorage(DockVisibility.key) private var menuBarOnly = false
  @State private var choosingPolicies = false
  @State private var panelAnchor = NSView()
  @StateObject private var menu: TrayMenuState
  @ObservedObject private var system: SystemProxy
  @ObservedObject private var enhanced: EnhancedModeController
  @Environment(\.openWindow) private var openWindow

  init(engine: Engine, system: SystemProxy) {
    _menu = StateObject(wrappedValue: TrayMenuState(engine: engine))
    self.system = system
    self.enhanced = engine.enhanced
  }

  private var engine: Engine { menu.engine }

  var body: some View {
    VStack(spacing: 0) {
      if choosingPolicies {
        HStack(spacing: 8) {
          Button { choosingPolicies = false } label: {
            Image(systemName: "chevron.backward").frame(width: 24, height: 24).contentShape(Rectangle())
          }
          .buttonStyle(.plain)
          .accessibilityLabel("Back")
          .help("Back to Open Surge menu")
          .keyboardShortcut("[", modifiers: .command)
          Text("Proxy Groups").font(.headline)
          Spacer()
        }
        .padding(.horizontal, 10).padding(.vertical, 5)
        Divider()
        TrayPolicyPicker(engine: engine)
      } else {
        commands
      }
    }
    .frame(width: choosingPolicies ? 490 : 304, height: choosingPolicies ? 416 : nil)
    .background(TrayPanelAnchor(view: panelAnchor).frame(width: 0, height: 0))
  }

  private var commands: some View {
    VStack(alignment: .leading, spacing: 1) {
      Text(engine.status)
        .font(.caption).foregroundStyle(.secondary).lineLimit(2)
        .padding(.horizontal, 9).padding(.vertical, 5)
      command("Set as System Proxy", "network", checked: system.enabled) {
        closePanel()
        setSystemProxy(!system.enabled, engine: engine, system: system)
      }
      .disabled(engine.busy)
      command(enhanced.awaitingApproval ? "Enhanced Mode (Awaiting Approval)" : "Enhanced Mode",
              "point.3.connected.trianglepath.dotted", checked: enhanced.active) {
        closePanel()
        setEnhancedMode(!enhanced.active, engine: engine, controller: enhanced)
      }
      .disabled(!enhanced.available || (enhanced.busy && !enhanced.awaitingApproval) || engine.busy)
      command(engine.running ? "Stop Proxy" : "Start Proxy", engine.running ? "stop.circle" : "play.circle") {
        closePanel()
        Task {
          if engine.running {
            do {
              try system.set(false, port: engine.port)
              engine.stop()
            } catch { engine.error = error.localizedDescription }
          } else {
            await engine.start()
          }
        }
      }
      .disabled(engine.busy)
      Divider().padding(.vertical, 3)
      TrayCommandLabel(title: "Outbound Mode", icon: "arrow.triangle.branch", detail: modeLabel(engine.mode), hasChildren: true)
        .overlay {
          Menu {
            ForEach(["direct", "global", "rule"], id: \.self) { mode in
              Button {
                closePanel()
                Task {
                  do { try await engine.setMode(mode) } catch { engine.error = error.localizedDescription }
                }
              } label: {
                if engine.mode == mode { Label(modeLabel(mode), systemImage: "checkmark") }
                else { Text(modeLabel(mode)) }
              }
            }
          } label: {
            Color.clear.frame(maxWidth: .infinity, maxHeight: .infinity).contentShape(Rectangle())
          }
          .menuStyle(.borderlessButton).menuIndicator(.hidden)
          .accessibilityLabel("Outbound Mode")
        }
        .disabled(engine.busy)
      TrayCommandLabel(title: "Profile", icon: "doc.text", detail: engine.profileName, hasChildren: true)
        .overlay {
          Menu {
            ProfileMenu(engine: engine, didSelect: closePanel)
            Divider()
            Button("Modules…") { open("modules") }
            Button("Manage Profiles…") { open("profiles") }
          } label: {
            Color.clear.frame(maxWidth: .infinity, maxHeight: .infinity).contentShape(Rectangle())
          }
          .menuStyle(.borderlessButton).menuIndicator(.hidden)
          .accessibilityLabel("Profile")
        }
      Button { choosingPolicies = true } label: {
        TrayCommandLabel(title: "Proxy Groups", icon: "square.stack.3d.up", hasChildren: true)
      }
      Divider().padding(.vertical, 3)
      command("Open Surge", "macwindow") { open("main") }
      command("Scripts & Panels…", "curlybraces") { open("scripts") }
      command("Dashboard", "gauge.with.dots.needle.67percent") { open("dashboard") }
      Divider().padding(.vertical, 3)
      command("Menu Bar Only", "menubar.rectangle", checked: menuBarOnly) {
        closePanel()
        let enable = !menuBarOnly
        guard DockVisibility.apply(menuBarOnly: enable) else {
          open("main")
          engine.error = "macOS could not change Dock visibility."
          return
        }
        if enable {
          dismissWindow(id: "main")
        }
      }
      #if canImport(Sparkle)
      command("Check for Updates…", "arrow.triangle.2.circlepath") {
        closePanel()
        AppUpdates.controller.checkForUpdates(nil)
      }
      command("Automatic Updates", "arrow.down.circle",
              checked: AppUpdates.controller.updater.automaticallyChecksForUpdates) {
        closePanel()
        let updater = AppUpdates.controller.updater
        let enabled = !updater.automaticallyChecksForUpdates
        updater.automaticallyChecksForUpdates = enabled
        updater.automaticallyDownloadsUpdates = enabled
      }
      #endif
      command("Quit Open Surge", "power") { NSApp.terminate(nil) }
    }
    .padding(8)
    .buttonStyle(.plain)
  }

  private func command(_ title: String, _ icon: String, checked: Bool = false, action: @escaping () -> Void) -> some View {
    Button(action: action) { TrayCommandLabel(title: title, icon: icon, checked: checked) }
  }

  private func closePanel() { panelAnchor.window?.close() }

  private func open(_ id: String) {
    closePanel()
    NSApp.activate(ignoringOtherApps: true)
    openWindow(id: id)
  }
}

private struct TrayPanelAnchor: NSViewRepresentable {
  let view: NSView
  func makeNSView(context: Context) -> NSView { view }
  func updateNSView(_ view: NSView, context: Context) {}
}

private struct TrayCommandLabel: View {
  let title: String
  let icon: String
  var detail: String?
  var checked = false
  var hasChildren = false
  @State private var hover = false
  @Environment(\.isEnabled) private var enabled

  var body: some View {
    HStack(spacing: 8) {
      Image(systemName: icon).frame(width: 17).foregroundStyle(.secondary)
      Text(title).lineLimit(1).layoutPriority(1)
      Spacer(minLength: 4)
      if let detail { Text(detail).font(.caption).foregroundStyle(.secondary).lineLimit(1) }
      if checked { Image(systemName: "checkmark").foregroundStyle(Color.accentColor) }
      if hasChildren { Image(systemName: "chevron.right").font(.caption2).foregroundStyle(.secondary) }
    }
    .padding(.horizontal, 8).frame(height: 26)
    .background(hover && enabled ? Color.primary.opacity(0.07) : .clear, in: RoundedRectangle(cornerRadius: 5))
    .contentShape(Rectangle())
    .onHover { hover = $0 }
    .accessibilityElement(children: .ignore)
    .accessibilityLabel(title)
    .accessibilityValue(checked ? "On" : detail ?? "")
  }
}

let indigo = GlassPalette.indigo(dark: false)
let cyan = GlassPalette.cyan(dark: false)
struct Surface<Content: View>: View {
  @ViewBuilder var content: () -> Content
  var body: some View {
    content()
      .padding(16)
      .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
      .glassSurface(cornerRadius: 18, level: .card)
  }
}

private struct SidebarNavButton: View {
  @Environment(\.colorScheme) private var scheme
  @State private var hovered = false

  let title: String
  let icon: String
  var trailingIcon: String? = nil
  var selected: Bool = false
  let action: () -> Void

  var body: some View {
    let dark = scheme == .dark
    let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
    Button(action: action) {
      HStack(spacing: 9) {
        Image(systemName: icon)
          .font(.system(size: 14, weight: .medium))
          .foregroundStyle(selected ? Color.white : .secondary)
          .frame(width: 16)
        Text(title)
          .font(.system(size: 13, weight: selected ? .semibold : .medium))
          .foregroundStyle(selected ? Color.white : Color.primary)
          .lineLimit(1)
        Spacer()
        if let trailingIcon {
          Image(systemName: trailingIcon)
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(.secondary)
        }
      }
      .padding(.horizontal, 9)
      .frame(height: 34)
      .background {
        if selected {
          shape.fill(LinearGradient(
            colors: [Color(red: 0.26, green: 0.36, blue: 0.90), Color(red: 0.10, green: 0.42, blue: 0.86)],
            startPoint: .leading, endPoint: .trailing))
        } else if hovered {
          shape.fill(Color.white.opacity(dark ? 0.10 : 0.46))
        }
      }
      .overlay {
        if selected {
          shape.strokeBorder(.white.opacity(0.28), lineWidth: 1)
        } else if hovered {
          shape.strokeBorder(
            dark ? Color.white.opacity(0.10) : Color.black.opacity(0.06),
            lineWidth: 0.75
          )
        }
      }
      .clipShape(shape)
      .contentShape(shape)
    }
    .buttonStyle(.plain)
    .animation(.easeOut(duration: 0.12), value: hovered)
    .onHover { hovered = $0 }
    .accessibilityAddTraits(selected ? .isSelected : [])
    .help(title)
  }
}

struct MainView: View {
  @ObservedObject var engine: Engine
  @ObservedObject var system: SystemProxy
  @ObservedObject private var enhanced: EnhancedModeController

  init(engine: Engine, system: SystemProxy, initialPage: Page = .activity) {
    _page = State(initialValue: initialPage)
    self.engine = engine
    self.system = system
    enhanced = engine.enhanced
  }

  @State private var page: Page
  @State var editing = false
  @State private var showingWarnings = false
  @Environment(\.openWindow) var openWindow
  @Environment(\.colorScheme) var scheme
  var body: some View {
    HStack(alignment: .top, spacing: 0) {
      VStack(alignment: .leading, spacing: 0) {
        nav(.activity)
        nav(.overview)
        nav(.devices)
        nav(.ai)
        section("Clients")
        nav(.process)
        nav(.device)
        section("Proxies")
        nav(.policy)
        nav(.rule)
        section("HTTP")
        nav(.capture)
        nav(.decrypt)
        nav(.rewrite)
        Spacer(minLength: 8)
        HStack(spacing: 6) {
          Button {
            openWindow(id: "profiles")
          } label: {
            Label("Profiles", systemImage: "folder")
              .frame(maxWidth: .infinity)
          }
          .buttonStyle(GlassButtonStyle(size: .compact))
          .help("Manage Profiles")

          Button {
            openWindow(id: "modules")
          } label: {
            Label("Modules", systemImage: "puzzlepiece.extension")
              .frame(maxWidth: .infinity)
          }
          .buttonStyle(GlassButtonStyle(size: .compact))
          .help("Manage Modules")
        }
        .padding(.bottom, 6)
        nav(.more)
        Divider().padding(.horizontal, 6).padding(.vertical, 7)
        SidebarNavButton(
          title: "Dashboard",
          icon: "gauge.with.dots.needle.50percent",
          trailingIcon: "arrow.up.forward.square"
        ) {
          openWindow(id: "dashboard")
        }
      }
      .padding(.top, 45)
      .padding(.horizontal, 9)
      .padding(.bottom, 10)
      .frame(width: 206)
      .frame(maxHeight: .infinity, alignment: .topLeading)
      .background { GlassSidebarBackdrop(radius: 22) }
      .padding(.leading, 8)
      .padding(.vertical, 8)
      VStack(alignment: .leading, spacing: 0) {
        HStack(spacing: 8) {
          if page == .activity {
            Button {
              Task {
                if engine.running {
                  engine.stop()
                } else {
                  await engine.start()
                }
              }
            } label: {
              Label(
                engine.status,
                systemImage: "circle.fill"
              )
              .labelStyle(StatusStyle(active: engine.running))
            }
            .buttonStyle(.plain)
            .disabled(engine.busy)
            .help(engine.running ? "Stop Core Proxy" : "Start Core Proxy")

            if !engine.profileWarnings.isEmpty {
              warningsPill
            }

            Spacer()

            Button {
              setSystemProxy(!system.enabled, engine: engine, system: system)
            } label: {
              statusChip("System Proxy", system.enabled)
            }
            .buttonStyle(.plain)
            .disabled(engine.busy)
            .help(system.enabled ? "Disable System Proxy" : "Enable System Proxy")

            Button {
              setEnhancedMode(!enhanced.active, engine: engine, controller: enhanced)
            } label: {
              statusChip("Enhanced Mode", enhanced.active)
            }
            .buttonStyle(.plain)
            .disabled(
              !enhanced.available
                || (enhanced.busy && !enhanced.awaitingApproval)
                || engine.busy
            )
            .help(
              enhanced.available
                ? (enhanced.awaitingApproval
                  ? "Open macOS Settings to approve Enhanced Mode"
                  : (enhanced.active ? "Disable Enhanced Mode" : "Enable Enhanced Mode"))
                : "Developer-signed system extension required for Enhanced Mode"
            )
          } else {
            Spacer()
            if !engine.profileWarnings.isEmpty {
              warningsPill
            }
          }
        }.frame(height: 23)
        HStack {
          Text(page.rawValue).font(.system(size: 28, weight: .bold, design: .rounded))
          if page == .policy {
            Spacer()
            PolicyHeaderActions(engine: engine, edit: { editing = true })
          }
        }
        .padding(.top, 11).padding(.bottom, 13)
        if !engine.profileIncludes.isEmpty
          && [.policy, .rule, .rewrite, .decrypt, .more].contains(page)
        {
          HStack {
            Text(
              "Detached sections · "
                + engine.profileIncludes.map(\.lastPathComponent).joined(separator: ", ")
            )
            .foregroundStyle(.secondary).lineLimit(1)
            Spacer()
            Button("Edit a Snapshot…") { editing = true }
              .buttonStyle(GlassButtonStyle(size: .compact))
          }.padding(.bottom, 8)
        }
        switch page {
        case .activity:
          Activity(engine: engine, edit: { editing = true }, policy: { page = .policy })
        case .ai:
          AIIntegration(engine: engine)
        case .overview: Overview(engine: engine, system: system, manageDevices: { page = .devices })
        case .devices: DeviceConnectivity(engine: engine, editProfile: { editing = true })
        case .policy: Policies(engine: engine)
        case .rule: Rules(engine: engine)
        case .process, .device: Clients(engine: engine, devices: page == .device)
        case .capture: CapturePage(engine: engine)
        case .decrypt, .rewrite:
          HTTPSettings(engine: engine, decrypt: page == .decrypt, edit: { editing = true })
        case .more: More(engine: engine, edit: { editing = true })
        }
      }.padding(.top, 7).padding(.leading, 14).padding(.trailing, 16).padding(.bottom, 15)
    }
    .ignoresSafeArea(.container, edges: .top)
    .frame(minWidth: 900, minHeight: 660)
    .background {
      ZStack {
        WindowGlassConfigurator()
        GlassWindowBackdrop(style: .main)
      }
      .ignoresSafeArea()
    }
    .sheet(isPresented: $editing) { ProfileEditor(engine: engine) }
    .engineErrorAlert(engine: engine)
  }

  private var warningsPill: some View {
    let warningColor = GlassPalette.warning(dark: scheme == .dark)
    return Button {
      showingWarnings.toggle()
    } label: {
      HStack(spacing: 5) {
        Image(systemName: "exclamationmark.triangle.fill")
          .font(.system(size: 10))
          .foregroundStyle(warningColor)
        Text("\(engine.profileWarnings.count) compatibility notices")
          .font(.system(size: 11, weight: .semibold))
          .lineLimit(1)
      }
      .padding(.horizontal, 10)
      .padding(.vertical, 4)
      .glassSurface(cornerRadius: 99, level: .pill)
    }
    .buttonStyle(.plain)
    .popover(isPresented: $showingWarnings, arrowEdge: .bottom) {
      VStack(alignment: .leading, spacing: 8) {
        Text("Profile Compatibility Notices")
          .font(.system(size: 13, weight: .semibold))
        Divider()
        ScrollView {
          VStack(alignment: .leading, spacing: 6) {
            ForEach(Array(engine.profileWarnings.enumerated()), id: \.offset) { _, warning in
              HStack(alignment: .top, spacing: 6) {
                Image(systemName: "exclamationmark.triangle.fill")
                  .font(.system(size: 10.5))
                  .foregroundStyle(warningColor)
                  .padding(.top, 2)
                Text(warning)
                  .font(.system(size: 12))
                  .fixedSize(horizontal: false, vertical: true)
              }
            }
          }
        }
        .frame(maxHeight: 240)
      }
      .padding(14)
      .frame(width: 360, alignment: .leading)
    }
  }

  func nav(_ p: Page) -> some View {
    SidebarNavButton(title: p.rawValue, icon: p.icon, selected: page == p) {
      page = p
    }
  }
  func section(_ title: String) -> some View {
    Text(title.uppercased())
      .font(.system(size: 10.5, weight: .semibold))
      .tracking(0.6)
      .foregroundStyle(.secondary)
      .padding(.leading, 8)
      .padding(.top, 12)
      .padding(.bottom, 5)
  }
  func statusChip(_ text: String, _ active: Bool) -> some View {
    return HStack(spacing: 4) {
      LuminousStatusDot(active: active, size: 7)
      Text(text).font(.system(size: 11, weight: .semibold))
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 3.5)
    .glassSurface(cornerRadius: 99, level: .pill)
  }
}
struct StatusStyle: LabelStyle {
  let active: Bool
  func makeBody(configuration: Configuration) -> some View {
    StatusPillContent(active: active, configuration: configuration)
  }
}

private struct StatusPillContent: View {
  @Environment(\.colorScheme) private var scheme
  let active: Bool
  let configuration: StatusStyle.Configuration

  var body: some View {
    HStack(spacing: 4) {
      LuminousStatusDot(active: active, size: 6.5)
      configuration.title.font(.system(size: 11, weight: .medium)).lineLimit(1)
    }
    .padding(.horizontal, 9)
    .padding(.vertical, 3.5)
    .glassSurface(cornerRadius: 99, level: .pill)
  }
}
struct MiniGraph: View {
  let values: [Int64], color: Color
  var gradientColors: [Color]? = nil
  var body: some View {
    let colors = gradientColors ?? [color]
    Canvas { context, size in
      for fraction in [0.25, 0.65] {
        var guide = Path()
        let y = max(1, (size.height - 2) * fraction)
        guide.move(to: CGPoint(x: 0, y: y))
        guide.addLine(to: CGPoint(x: size.width, y: y))
        context.stroke(
          guide,
          with: .color(.secondary.opacity(0.20)),
          style: StrokeStyle(lineWidth: 0.6, dash: [2, 3])
        )
      }
      let range = max(1, values.max() ?? 1)
      let samples = Array(repeating: Int64(0), count: max(0, 60 - values.count)) + values
      var path = Path()
      var lastPoint: CGPoint? = nil
      for (i, n) in samples.enumerated() {
        let pt = CGPoint(
          x: size.width * CGFloat(i) / CGFloat(max(1, samples.count - 1)),
          y: size.height - 2 - (size.height - 6) * CGFloat(n) / CGFloat(range))
        if i == 0 { path.move(to: pt) } else { path.addLine(to: pt) }
        lastPoint = pt
      }
      let strokeShading: GraphicsContext.Shading = .linearGradient(
        Gradient(colors: colors),
        startPoint: .zero,
        endPoint: CGPoint(x: size.width, y: 0)
      )
      context.stroke(
        path,
        with: .linearGradient(
          Gradient(colors: colors.map { $0.opacity(0.24) }),
          startPoint: .zero,
          endPoint: CGPoint(x: size.width, y: 0)
        ),
        style: StrokeStyle(lineWidth: 5.5, lineCap: .round, lineJoin: .round)
      )
      context.stroke(
        path,
        with: strokeShading,
        style: StrokeStyle(lineWidth: 2.2, lineCap: .round, lineJoin: .round)
      )
      if let end = lastPoint, (samples.last ?? 0) > 0 {
        let lead = colors.last ?? color
        let halo = CGRect(x: end.x - 4.5, y: end.y - 4.5, width: 9, height: 9)
        let dot = CGRect(x: end.x - 2.2, y: end.y - 2.2, width: 4.4, height: 4.4)
        context.fill(Path(ellipseIn: halo), with: .color(lead.opacity(0.32)))
        context.fill(Path(ellipseIn: dot), with: .color(lead))
      }
      path.addLine(to: CGPoint(x: size.width, y: size.height))
      path.addLine(to: CGPoint(x: 0, y: size.height))
      path.closeSubpath()
      let areaLead = colors.first ?? color
      let areaTail = colors.last ?? color
      context.fill(
        path,
        with: .linearGradient(
          Gradient(colors: [areaLead.opacity(0.24), areaTail.opacity(0.10), .clear]),
          startPoint: .zero,
          endPoint: CGPoint(x: 0, y: size.height)
        )
      )
    }
  }
}
func smallTitle(_ text: String) -> some View {
  Text(text.uppercased()).font(.system(size: 11, weight: .semibold)).tracking(0.25).foregroundStyle(.secondary)
}
func metric(_ text: String) -> some View {
  Text(text).font(.system(size: 30, weight: .semibold, design: .rounded)).monospacedDigit().lineLimit(1)
    .minimumScaleFactor(0.6)
}

struct Activity: View {
  @ObservedObject var engine: Engine
  let edit: () -> Void, policy: () -> Void
  @State var grouping = "Client"
  @Environment(\.openWindow) private var openWindow
  @Environment(\.colorScheme) private var scheme
  @State var period = "Today"
  var body: some View {
    let dark = scheme == .dark
    let violetColor = GlassPalette.violet(dark: dark)
    let uploadColor = GlassPalette.indigo(dark: dark)
    let accentColor = GlassPalette.accent(dark: dark)
    let downloadColor = GlassPalette.cyan(dark: dark)
    let successColor = GlassPalette.success(dark: dark)
    VStack(spacing: 14) {
      HStack(spacing: 12) {
        infoTile("Network", engine.network)
          .frame(maxWidth: .infinity)
        ZStack {
          infoTile("Profile", engine.profileName, indicator: "chevron.up.chevron.down")
          Menu {
            ProfileMenu(engine: engine)
            Divider()
            Button("Edit Active Profile…", action: edit)
            Button("Manage Profiles…") { openWindow(id: "profiles") }
          } label: {
            Color.clear
              .frame(maxWidth: .infinity, maxHeight: .infinity)
              .contentShape(Rectangle())
          }
          .menuStyle(.borderlessButton)
          .menuIndicator(.hidden)
          .opacity(0.015)
        }
        .frame(maxWidth: .infinity)
        .frame(height: 52)
        ZStack {
          infoTile("Mode", modeLabel(engine.mode), indicator: "chevron.up.chevron.down")
          Menu {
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
            Divider()
            Button("Policy Groups…", action: policy)
          } label: {
            Color.clear
              .frame(maxWidth: .infinity, maxHeight: .infinity)
              .contentShape(Rectangle())
          }
          .menuStyle(.borderlessButton)
          .menuIndicator(.hidden)
          .opacity(0.015)
        }
        .frame(maxWidth: .infinity)
        .frame(height: 52)
        .disabled(engine.busy)
        let externalDisabled = !engine.running || engine.lookingUpAddress
        ZStack {
          infoTile(
            "External IP",
            engine.lookingUpAddress ? "…" : engine.externalAddress,
            indicator: "arrow.clockwise",
            indicatorOpacity: externalDisabled ? 0.35 : 1.0
          )
          Button {
            Task { await engine.lookupExternalAddress() }
          } label: {
            Color.clear
              .frame(maxWidth: .infinity, maxHeight: .infinity)
              .contentShape(Rectangle())
          }
          .buttonStyle(.plain)
          .disabled(externalDisabled)
        }
        .frame(maxWidth: .infinity)
        .frame(height: 52)
        .help("Check the exit address with Cloudflare")
      }.padding(.bottom, 4)
      GeometryReader { geom in
        let half = (geom.size.width - 14) / 2
        let height = min(240, max(138, (geom.size.height - 28) / 3))
        VStack(spacing: 14) {
          HStack(spacing: 14) {
            Surface {
              VStack(alignment: .leading) {
                HStack {
                  smallTitle("Internet latency")
                  Spacer()
                  Button(engine.probing ? "Testing…" : "Diagnostics") {
                    Task { await engine.probe() }
                  }
                  .buttonStyle(GlassButtonStyle(size: .compact))
                  .disabled(!engine.running || engine.probing)
                }
                metric(engine.latency.map { "\($0) ms" } ?? "—")
                Spacer()
                HStack {
                  info("Network", engine.network)
                  Divider().frame(height: 27)
                  info("DNS", engine.profile.dns.first ?? "System")
                }
              }
            }.frame(width: half)
            speed("Upload", engine.live.upHistory, uploadColor, gradient: [violetColor, uploadColor, accentColor])
            speed("Download", engine.live.downHistory, downloadColor, gradient: [accentColor, downloadColor, successColor])
          }.frame(height: height)
          HStack(spacing: 14) {
            VStack(spacing: 14) {
              Surface {
                VStack(alignment: .leading) {
                  HStack {
                    smallTitle("Active connections")
                    Spacer()
                    LuminousStatusDot(active: engine.running, size: 8)
                  }
                  metric("\(engine.live.connections.count)")
                  Spacer()
                  HStack {
                    info(
                      "Processes",
                      "\(Set(engine.live.connections.map(\.process).filter{!$0.isEmpty}).count)")
                    Divider().frame(height: 26)
                    info("Devices", "\(Set(engine.live.connections.map(\.source)).count)")
                  }
                }
              }
              Surface {
                VStack(alignment: .leading) {
                  HStack {
                    smallTitle("Total traffic")
                    Spacer()
                    GlassSegmentedPill(
                      options: ["Today", "Month"],
                      selection: $period,
                      style: .compact
                    ) { $0.uppercased() }
                  }
                  let totals = engine.live.traffic.totals(period == "Today" ? .day : .month)
                  metric(sizeText(totals.0 + totals.1))
                  Spacer()
                  HStack {
                    info("Upload", sizeText(totals.0), dot: uploadColor)
                    info("Download", sizeText(totals.1), dot: downloadColor)
                  }
                  GeometryReader { g in
                    let total = totals.0 + totals.1
                    ZStack(alignment: .leading) {
                      Capsule().fill(
                        total > 0
                          ? AnyShapeStyle(
                            LinearGradient(
                              colors: [accentColor, downloadColor],
                              startPoint: .leading,
                              endPoint: .trailing
                            )
                          )
                          : AnyShapeStyle(Color.secondary.opacity(0.15))
                      )
                      Capsule().fill(
                        LinearGradient(
                          colors: [violetColor, uploadColor],
                          startPoint: .leading,
                          endPoint: .trailing
                        )
                      ).frame(
                        width: total > 0 ? g.size.width * CGFloat(totals.0) / CGFloat(total) : 0)
                    }
                  }.frame(height: 9)
                }
              }
            }.frame(width: half)
            Surface {
              VStack(alignment: .leading, spacing: 10) {
                smallTitle("Traffic")
                HourlyTraffic(values: engine.live.traffic.today).frame(height: 66)
                GlassSegmentedPill(
                  options: ["Client", "Domain", "Policy"],
                  selection: $grouping,
                  style: .compact
                ) { $0.uppercased() }
                let totals = trafficRanking()
                if totals.isEmpty {
                  Text("No active connections").foregroundStyle(.secondary).font(.caption).padding(
                    .top, 4)
                } else {
                  ScrollView {
                    LazyVStack(spacing: 0) {
                      ForEach(totals, id: \.key) { item in
                        let display = (grouping == "Client" && item.key.hasPrefix("/"))
                          ? URL(fileURLWithPath: item.key).lastPathComponent
                          : item.key
                        HStack {
                          Text(display).lineLimit(1)
                          Spacer()
                          Text(sizeText(item.value))
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                        }
                        .font(.callout)
                        .padding(.vertical, 6)
                        .help(display != item.key ? item.key : "")
                        Divider()
                      }
                    }
                  }
                }
                Spacer()
              }
            }
          }.frame(height: height * 2 + 14)
        }
      }
    }
  }
  private func trafficRanking() -> [(key: String, value: Int64)] {
    var totals: [String: Int64] = [:]
    for flow in engine.live.connections {
      let key: String
      switch grouping {
      case "Client": key = flow.process.isEmpty ? flow.source : flow.process
      case "Policy": key = flow.policy
      default: key = flow.host
      }
      totals[key, default: 0] += flow.upload + flow.download
    }
    return totals.sorted { $0.value == $1.value ? $0.key < $1.key : $0.value > $1.value }
  }

  func infoTile(
    _ title: String, _ value: String, indicator: String? = nil, indicatorOpacity: Double = 1.0
  ) -> some View {
    HStack(spacing: 8) {
      VStack(alignment: .leading, spacing: 3) {
        smallTitle(title)
        Text(value)
          .font(.system(size: 14.5, weight: .semibold))
          .lineLimit(1)
          .minimumScaleFactor(0.65)
      }
      Spacer(minLength: 4)
      if let indicator {
        Image(systemName: indicator)
          .font(.system(size: 10.5, weight: .semibold))
          .foregroundStyle(.secondary)
          .opacity(indicatorOpacity)
      }
    }
    .padding(.horizontal, 12)
    .frame(maxWidth: .infinity)
    .frame(height: 52)
    .help(value)
    .glassSurface(cornerRadius: 12, level: .card)
    .contentShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
  }
  func info(_ title: String, _ value: String, dot: Color? = nil) -> some View {
    VStack(alignment: .leading, spacing: 4) {
      HStack(spacing: 5) {
        if let dot {
          Circle().fill(dot).frame(width: 6, height: 6)
        }
        smallTitle(title)
      }
      Text(value).font(.system(size: 15, weight: .semibold)).lineLimit(1).minimumScaleFactor(0.65)
    }.frame(maxWidth: .infinity, alignment: .leading)
  }
  func speed(_ title: String, _ history: [Int64], _ color: Color, gradient: [Color]? = nil) -> some View {
    Surface {
      VStack(alignment: .leading) {
        smallTitle(title)
        metric(sizeText(history.last ?? 0) + "/s")
        Spacer()
        MiniGraph(values: history, color: color, gradientColors: gradient).frame(maxHeight: 95)
      }
    }
  }
}
func modeLabel(_ mode: String) -> String {
  ["rule": "Rule-Based Proxy", "global": "Global Proxy", "direct": "Direct Outbound"][mode] ?? mode
}

struct HourlyTraffic: View {
  @Environment(\.colorScheme) private var scheme
  let values: [Int64]
  var body: some View {
    let dark = scheme == .dark
    let rawPeak = values.max() ?? 0
    let barColor = GlassPalette.cyan(dark: dark)
    let barTop = GlassPalette.cyan(dark: dark)
    let barMid = GlassPalette.accent(dark: dark)
    let barBottom = GlassPalette.violet(dark: dark)
    VStack(spacing: 2) {
      ZStack(alignment: .topTrailing) {
        Canvas { ctx, s in
          for fraction in [0.0, 0.5, 1.0] {
            var path = Path()
            let y = max(1, (s.height - 2) * fraction)
            path.move(to: CGPoint(x: 0, y: y))
            path.addLine(to: CGPoint(x: s.width, y: y))
            ctx.stroke(
              path, with: .color(.secondary.opacity(0.4)),
              style: StrokeStyle(lineWidth: 0.6, dash: [1, 3]))
          }
          let peak = max(1, rawPeak)
          for (i, n) in values.enumerated() {
            let x = (CGFloat(i) + 0.5) * s.width / 24
            let h = max(1, s.height * CGFloat(n) / CGFloat(peak))
            let rect = CGRect(x: x - 2, y: s.height - h, width: 4, height: h)
            ctx.fill(
              Path(roundedRect: rect, cornerRadius: 2),
              with: n == 0
                ? .color(barColor.opacity(0.32))
                : .linearGradient(
                  Gradient(colors: [barTop, barMid, barBottom]),
                  startPoint: CGPoint(x: x, y: s.height - h),
                  endPoint: CGPoint(x: x, y: s.height)
                )
            )
          }
        }
        Text(sizeText(rawPeak))
          .font(.system(size: 9))
          .foregroundStyle(.secondary)
          .monospacedDigit()
          .padding(.top, 2)
          .padding(.trailing, 2)
      }
      HStack {
        ForEach(["12AM", "6AM", "12PM", "6PM"], id: \.self) { t in
          Text(t).font(.system(size: 9)).foregroundStyle(.secondary).frame(
            maxWidth: .infinity, alignment: .leading)
        }
      }
    }
  }
}
