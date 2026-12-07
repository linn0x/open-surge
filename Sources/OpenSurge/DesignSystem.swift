import AppKit
import SwiftUI

struct VisualEffectBackground: NSViewRepresentable {
  var material: NSVisualEffectView.Material = .underWindowBackground
  var blendingMode: NSVisualEffectView.BlendingMode = .behindWindow
  var state: NSVisualEffectView.State = .followsWindowActiveState

  func makeNSView(context: Context) -> NSVisualEffectView {
    let view = NSVisualEffectView()
    view.material = material
    view.blendingMode = blendingMode
    view.state = state
    view.isEmphasized = false
    return view
  }

  func updateNSView(_ view: NSVisualEffectView, context: Context) {
    if view.material != material { view.material = material }
    if view.blendingMode != blendingMode { view.blendingMode = blendingMode }
    if view.state != state { view.state = state }
  }
}

struct WindowGlassConfigurator: NSViewRepresentable {
  func makeNSView(context: Context) -> NSView {
    let view = NSView(frame: .zero)
    DispatchQueue.main.async { [weak view] in
      configure(view?.window)
    }
    return view
  }

  func updateNSView(_ view: NSView, context: Context) {
    DispatchQueue.main.async { [weak view] in
      configure(view?.window)
    }
  }

  private func configure(_ window: NSWindow?) {
    guard let window, window.styleMask.contains(.titled) else { return }
    if window.isOpaque { window.isOpaque = false }
    if window.backgroundColor != .clear { window.backgroundColor = .clear }
    if !window.titlebarAppearsTransparent { window.titlebarAppearsTransparent = true }
  }
}

enum GlassRadius {
  static let card: CGFloat = 14
  static let surface: CGFloat = 18
  static let inset: CGFloat = 10
  static let control: CGFloat = 7
  static let pill: CGFloat = 99
}

let glassStatusDotSize: CGFloat = 7

enum GlassPalette {
  static func accent(dark: Bool) -> Color {
    dark ? Color(red: 0.28, green: 0.55, blue: 1.00) : Color(red: 0.15, green: 0.39, blue: 0.92)
  }

  static func indigo(dark: Bool) -> Color {
    dark ? Color(red: 0.48, green: 0.51, blue: 1.00) : Color(red: 0.35, green: 0.36, blue: 0.90)
  }

  static func violet(dark: Bool) -> Color {
    dark ? Color(red: 0.56, green: 0.42, blue: 1.00) : Color(red: 0.44, green: 0.24, blue: 0.88)
  }

  static func rose(dark: Bool) -> Color {
    dark ? Color(red: 0.94, green: 0.45, blue: 0.72) : Color(red: 0.84, green: 0.22, blue: 0.52)
  }

  static func cyan(dark: Bool) -> Color {
    dark ? Color(red: 0.13, green: 0.83, blue: 0.93) : Color(red: 0.03, green: 0.57, blue: 0.70)
  }

  static func auroraColors(dark: Bool) -> [Color] {
    [violet(dark: dark), accent(dark: dark), cyan(dark: dark), rose(dark: dark)]
  }

  static func auroraGradient(dark: Bool) -> LinearGradient {
    LinearGradient(
      colors: [violet(dark: dark), accent(dark: dark), cyan(dark: dark)],
      startPoint: .topLeading,
      endPoint: .bottomTrailing
    )
  }

  static func prismStroke(dark: Bool) -> LinearGradient {
    LinearGradient(
      colors: [
        violet(dark: dark).opacity(dark ? 0.55 : 0.42),
        cyan(dark: dark).opacity(dark ? 0.45 : 0.35),
        rose(dark: dark).opacity(dark ? 0.32 : 0.24),
      ],
      startPoint: .topLeading,
      endPoint: .bottomTrailing
    )
  }

  static func success(dark: Bool) -> Color {
    dark ? Color(red: 0.20, green: 0.83, blue: 0.60) : Color(red: 0.06, green: 0.73, blue: 0.51)
  }

  static func warning(dark: Bool) -> Color {
    dark ? Color(red: 0.98, green: 0.75, blue: 0.14) : Color(red: 0.85, green: 0.47, blue: 0.02)
  }

  static func danger(dark: Bool) -> Color {
    dark ? Color(red: 0.97, green: 0.44, blue: 0.44) : Color(red: 0.86, green: 0.15, blue: 0.15)
  }

  static func inactive(dark: Bool) -> Color {
    dark ? Color(red: 0.39, green: 0.45, blue: 0.55) : Color(red: 0.58, green: 0.64, blue: 0.72)
  }

  static func sidebarTint(dark: Bool) -> Color {
    dark
      ? Color(red: 0.06, green: 0.08, blue: 0.12).opacity(0.62)
      : Color(red: 0.84, green: 0.88, blue: 0.94).opacity(0.50)
  }

  static func cardTint(dark: Bool) -> Color {
    dark
      ? Color(red: 0.13, green: 0.16, blue: 0.22).opacity(0.62)
      : Color.white.opacity(0.78)
  }

  static func insetTint(dark: Bool) -> Color {
    dark
      ? Color(red: 0.06, green: 0.08, blue: 0.12).opacity(0.55)
      : Color(red: 0.87, green: 0.90, blue: 0.95).opacity(0.45)
  }
}

struct GlassWindowBackdrop: View {
  enum Style {
    case main
    case dashboard
  }

  @Environment(\.colorScheme) private var scheme
  var style: Style = .main

  var body: some View {
    let dark = scheme == .dark
    ZStack {
      VisualEffectBackground(material: .underWindowBackground, blendingMode: .behindWindow)
      LinearGradient(
        colors: dark
          ? [
            Color(red: 0.055, green: 0.071, blue: 0.106),
            Color(red: 0.075, green: 0.094, blue: 0.141),
            Color(red: 0.063, green: 0.078, blue: 0.125),
          ]
          : [
            Color(red: 0.875, green: 0.906, blue: 0.957),
            Color(red: 0.918, green: 0.937, blue: 0.969),
            Color(red: 0.894, green: 0.910, blue: 0.961),
          ],
        startPoint: .topLeading,
        endPoint: .bottomTrailing
      )
      .opacity(dark ? (style == .dashboard ? 0.90 : 0.86) : (style == .dashboard ? 0.78 : 0.72))

      RadialGradient(
        colors: [
          GlassPalette.violet(dark: dark).opacity(dark ? 0.13 : 0.075),
          .clear,
        ],
        center: UnitPoint(x: 0.18, y: 0.08),
        startRadius: 20,
        endRadius: 560
      )

      RadialGradient(
        colors: [
          GlassPalette.accent(dark: dark).opacity(dark ? 0.11 : 0.07),
          .clear,
        ],
        center: .topTrailing,
        startRadius: 40,
        endRadius: 680
      )

      RadialGradient(
        colors: [
          GlassPalette.cyan(dark: dark).opacity(dark ? 0.09 : 0.065),
          .clear,
        ],
        center: .bottomLeading,
        startRadius: 30,
        endRadius: 620
      )

      RadialGradient(
        colors: [
          GlassPalette.rose(dark: dark).opacity(dark ? 0.055 : 0.035),
          .clear,
        ],
        center: UnitPoint(x: 0.88, y: 0.85),
        startRadius: 20,
        endRadius: 520
      )
    }
    .ignoresSafeArea()
  }
}

enum GlassSurfaceLevel {
  case window
  case sidebar
  case card
  case inset
  case pill
}

struct GlassSurfaceModifier: ViewModifier {
  @Environment(\.colorScheme) private var scheme
  let cornerRadius: CGFloat
  let level: GlassSurfaceLevel

  func body(content: Content) -> some View {
    let dark = scheme == .dark
    let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
    content
      .background {
        ZStack {
          shape.fill(material)
          shape.fill(tint(dark: dark))
        }
      }
      .clipShape(shape)
      .overlay {
        ZStack {
          if !dark && (level == .card || level == .pill) {
            shape.strokeBorder(Color.black.opacity(0.065), lineWidth: 0.5)
          }
          shape.strokeBorder(
            LinearGradient(
              colors: [
                Color.white.opacity(topBorderOpacity(dark: dark)),
                Color.white.opacity(bottomBorderOpacity(dark: dark)),
              ],
              startPoint: .topLeading,
              endPoint: .bottomTrailing
            ),
            lineWidth: 0.75
          )
        }
      }
      .shadow(
        color: shadowColor(dark: dark),
        radius: shadowRadius,
        x: 0,
        y: shadowY
      )
  }

  private var material: Material {
    switch level {
    case .window: return .ultraThinMaterial
    case .sidebar: return .ultraThinMaterial
    case .card: return .thinMaterial
    case .inset: return .ultraThinMaterial
    case .pill: return .thinMaterial
    }
  }

  private func tint(dark: Bool) -> Color {
    switch level {
    case .window:
      return dark ? Color(red: 0.07, green: 0.09, blue: 0.14).opacity(0.45) : Color.white.opacity(0.32)
    case .sidebar:
      return GlassPalette.sidebarTint(dark: dark)
    case .card:
      return GlassPalette.cardTint(dark: dark)
    case .inset:
      return GlassPalette.insetTint(dark: dark)
    case .pill:
      return dark ? Color(red: 0.15, green: 0.19, blue: 0.27).opacity(0.62) : Color.white.opacity(0.68)
    }
  }

  private func topBorderOpacity(dark: Bool) -> Double {
    switch level {
    case .window, .sidebar: return dark ? 0.14 : 0.45
    case .card: return dark ? 0.20 : 0.85
    case .inset: return dark ? 0.10 : 0.40
    case .pill: return dark ? 0.22 : 0.82
    }
  }

  private func bottomBorderOpacity(dark: Bool) -> Double {
    switch level {
    case .window, .sidebar: return dark ? 0.04 : 0.12
    case .card: return dark ? 0.05 : 0.22
    case .inset: return dark ? 0.03 : 0.10
    case .pill: return dark ? 0.06 : 0.24
    }
  }

  private func shadowColor(dark: Bool) -> Color {
    switch level {
    case .card: return dark ? Color.black.opacity(0.34) : Color(red: 0.12, green: 0.18, blue: 0.30).opacity(0.08)
    case .pill: return dark ? Color.black.opacity(0.22) : Color(red: 0.12, green: 0.18, blue: 0.30).opacity(0.05)
    default: return .clear
    }
  }

  private var shadowRadius: CGFloat {
    switch level {
    case .card: return 10
    case .pill: return 4
    default: return 0
    }
  }

  private var shadowY: CGFloat {
    switch level {
    case .card: return 4
    case .pill: return 1
    default: return 0
    }
  }
}

extension View {
  func glassSurface(cornerRadius: CGFloat = 14, level: GlassSurfaceLevel = .card) -> some View {
    modifier(GlassSurfaceModifier(cornerRadius: cornerRadius, level: level))
  }
}

enum GlassButtonProminence {
  case standard
  case accent
  case aurora
  case destructive
  case subtle
}

enum GlassButtonSize {
  case regular
  case compact

  var height: CGFloat {
    switch self {
    case .regular: return 28
    case .compact: return 24
    }
  }

  var fontSize: CGFloat {
    switch self {
    case .regular: return 12
    case .compact: return 11.5
    }
  }

  var horizontalPadding: CGFloat {
    switch self {
    case .regular: return 10
    case .compact: return 8
    }
  }

  var cornerRadius: CGFloat {
    switch self {
    case .regular: return 7
    case .compact: return 6
    }
  }
}

struct GlassButtonStyle: ButtonStyle {
  var prominence: GlassButtonProminence = .standard
  var size: GlassButtonSize = .regular
  var iconOnly: Bool = false
  var pill: Bool = false
  var active: Bool = false

  func makeBody(configuration: Configuration) -> some View {
    GlassButtonBody(
      configuration: configuration,
      prominence: prominence,
      size: size,
      iconOnly: iconOnly,
      pill: pill,
      active: active
    )
  }
}

private struct GlassButtonBody: View {
  @Environment(\.isEnabled) private var isEnabled
  @Environment(\.colorScheme) private var scheme
  @State private var hovered = false

  let configuration: ButtonStyleConfiguration
  let prominence: GlassButtonProminence
  let size: GlassButtonSize
  let iconOnly: Bool
  let pill: Bool
  let active: Bool

  var body: some View {
    let dark = scheme == .dark
    let radius = pill ? size.height / 2 : size.cornerRadius
    let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
    let isPressed = configuration.isPressed

    configuration.label
      .font(.system(size: size.fontSize, weight: .medium))
      .lineLimit(1)
      .foregroundStyle(foreground(dark: dark))
      .padding(.horizontal, iconOnly ? 0 : size.horizontalPadding)
      .frame(width: iconOnly ? size.height : nil, height: size.height)
      .background {
        ZStack {
          if prominence == .subtle && !hovered && !isPressed && !active {
            Color.clear
          } else if prominence == .aurora && isEnabled {
            shape.fill(GlassPalette.auroraGradient(dark: dark))
              .opacity(isPressed ? 0.84 : (hovered ? 0.96 : 0.90))
          } else {
            shape.fill(backgroundFill(dark: dark, pressed: isPressed))
            if prominence == .standard || prominence == .subtle {
              shape.fill(.ultraThinMaterial.opacity(dark ? 0.45 : 0.65))
            }
          }
        }
      }
      .overlay {
        if prominence == .aurora && isEnabled {
          shape.strokeBorder(Color.white.opacity(dark ? 0.34 : 0.46), lineWidth: 0.75)
        } else if prominence != .subtle || hovered || isPressed || active {
          shape.strokeBorder(borderColor(dark: dark), lineWidth: 0.75)
        }
      }
      .clipShape(shape)
      .shadow(
        color: (prominence == .aurora && isEnabled)
          ? GlassPalette.violet(dark: dark).opacity(dark ? 0.36 : 0.24)
          : .clear,
        radius: 6,
        x: 0,
        y: 2
      )
      .contentShape(shape)
      .scaleEffect(isPressed ? 0.975 : 1.0)
      .opacity(isEnabled ? 1.0 : ((active || prominence == .accent || prominence == .aurora) ? 1.0 : 0.48))
      .animation(.easeOut(duration: 0.12), value: hovered)
      .animation(.easeOut(duration: 0.08), value: isPressed)
      .onHover { over in
        hovered = over
      }
  }

  private func foreground(dark: Bool) -> Color {
    if !isEnabled && (active || prominence == .accent || prominence == .aurora) {
      return dark ? Color.white.opacity(0.40) : Color.primary.opacity(0.38)
    }
    if active || prominence == .accent || prominence == .aurora {
      return .white
    }
    if prominence == .destructive {
      return GlassPalette.danger(dark: dark)
    }
    return dark ? Color.white.opacity(0.92) : Color.primary.opacity(0.88)
  }

  private func backgroundFill(dark: Bool, pressed: Bool) -> Color {
    if !isEnabled && (active || prominence == .accent || prominence == .aurora) {
      return dark ? Color.white.opacity(0.08) : Color.black.opacity(0.06)
    }
    if active || prominence == .accent {
      let base = GlassPalette.accent(dark: dark)
      if pressed { return base.opacity(0.82) }
      if hovered { return base.opacity(0.92) }
      return base
    }
    if prominence == .destructive {
      let base = GlassPalette.danger(dark: dark)
      if pressed { return base.opacity(dark ? 0.28 : 0.20) }
      if hovered { return base.opacity(dark ? 0.20 : 0.14) }
      return base.opacity(dark ? 0.14 : 0.09)
    }
    if prominence == .subtle {
      if pressed { return dark ? Color.white.opacity(0.16) : Color.black.opacity(0.09) }
      return dark ? Color.white.opacity(0.10) : Color.black.opacity(0.055)
    }
    if pressed {
      return dark ? Color.white.opacity(0.18) : Color.black.opacity(0.09)
    }
    if hovered {
      return dark ? Color.white.opacity(0.14) : Color.white.opacity(0.88)
    }
    return dark ? Color(red: 0.17, green: 0.21, blue: 0.29).opacity(0.75) : Color.white.opacity(0.70)
  }

  private func borderColor(dark: Bool) -> Color {
    if !isEnabled && (active || prominence == .accent) {
      return dark ? Color.white.opacity(0.12) : Color.black.opacity(0.09)
    }
    if active || prominence == .accent {
      return Color.white.opacity(dark ? 0.26 : 0.34)
    }
    if prominence == .destructive {
      return GlassPalette.danger(dark: dark).opacity(dark ? 0.42 : 0.35)
    }
    return dark ? Color.white.opacity(hovered ? 0.22 : 0.14) : Color.black.opacity(hovered ? 0.15 : 0.10)
  }
}

struct GlassToggleButton: View {
  let title: String
  var systemImage: String? = nil
  @Binding var isOn: Bool
  var size: GlassButtonSize = .regular
  var pill: Bool = false

  var body: some View {
    Button {
      isOn.toggle()
    } label: {
      if let systemImage {
        Label(title, systemImage: systemImage)
      } else {
        Text(title)
      }
    }
    .buttonStyle(
      GlassButtonStyle(
        prominence: isOn ? .accent : .standard,
        size: size,
        pill: pill,
        active: isOn
      )
    )
  }
}

struct GlassIconMenu<Content: View>: View {
  @Environment(\.isEnabled) private var isEnabled
  @Environment(\.colorScheme) private var scheme
  @State private var hovered = false

  let systemImage: String
  var size: GlassButtonSize = .regular
  @ViewBuilder let content: () -> Content

  var body: some View {
    let dark = scheme == .dark
    let shape = RoundedRectangle(cornerRadius: size.cornerRadius, style: .continuous)

    Menu {
      content()
    } label: {
      Image(systemName: systemImage)
        .font(.system(size: size.fontSize, weight: .medium))
        .foregroundStyle(dark ? Color.white.opacity(0.92) : Color.primary.opacity(0.88))
        .frame(width: size.height, height: size.height)
    }
    .menuStyle(.borderlessButton)
    .menuIndicator(.hidden)
    .frame(width: size.height, height: size.height)
    .background {
      ZStack {
        shape.fill(
          dark
            ? Color.white.opacity(hovered ? 0.13 : 0.075)
            : Color.white.opacity(hovered ? 0.76 : 0.56)
        )
        shape.fill(.ultraThinMaterial.opacity(dark ? 0.45 : 0.65))
      }
    }
    .overlay {
      shape.strokeBorder(
        dark
          ? Color.white.opacity(hovered ? 0.22 : 0.14)
          : Color.black.opacity(hovered ? 0.16 : 0.11),
        lineWidth: 0.75
      )
    }
    .clipShape(shape)
    .contentShape(shape)
    .opacity(isEnabled ? 1.0 : 0.42)
    .animation(.easeOut(duration: 0.12), value: hovered)
    .onHover { hovered = $0 }
  }
}

struct GlassTextMenu<Content: View>: View {
  @Environment(\.isEnabled) private var isEnabled
  @Environment(\.colorScheme) private var scheme
  @State private var hovered = false

  let title: String
  var systemImage: String? = nil
  var size: GlassButtonSize = .regular
  @ViewBuilder let content: () -> Content

  var body: some View {
    let dark = scheme == .dark
    let shape = RoundedRectangle(cornerRadius: size.cornerRadius, style: .continuous)

    Menu {
      content()
    } label: {
      HStack(spacing: 5) {
        if let systemImage {
          Image(systemName: systemImage)
        }
        Text(title)
        Image(systemName: "chevron.down")
          .font(.system(size: 8.5, weight: .semibold))
          .foregroundStyle(.secondary)
      }
      .font(.system(size: size.fontSize, weight: .medium))
      .foregroundStyle(dark ? Color.white.opacity(0.92) : Color.primary.opacity(0.88))
      .padding(.horizontal, size.horizontalPadding)
      .frame(height: size.height)
    }
    .menuStyle(.borderlessButton)
    .menuIndicator(.hidden)
    .fixedSize()
    .frame(height: size.height)
    .background {
      ZStack {
        shape.fill(
          dark
            ? Color.white.opacity(hovered ? 0.13 : 0.075)
            : Color.white.opacity(hovered ? 0.76 : 0.56)
        )
        shape.fill(.ultraThinMaterial.opacity(dark ? 0.45 : 0.65))
      }
    }
    .overlay {
      shape.strokeBorder(
        dark
          ? Color.white.opacity(hovered ? 0.22 : 0.14)
          : Color.black.opacity(hovered ? 0.16 : 0.11),
        lineWidth: 0.75
      )
    }
    .clipShape(shape)
    .contentShape(shape)
    .opacity(isEnabled ? 1.0 : 0.42)
    .animation(.easeOut(duration: 0.12), value: hovered)
    .onHover { hovered = $0 }
  }
}

struct GlassActionBar<Content: View>: View {
  @ViewBuilder var content: () -> Content

  var body: some View {
    HStack(alignment: .center, spacing: 6) {
      content()
    }
  }
}

struct GlassSearchField: View {
  @Environment(\.colorScheme) private var scheme
  let placeholder: String
  @Binding var text: String
  var height: CGFloat = 28
  var showFilterChevron: Bool = false

  var body: some View {
    let dark = scheme == .dark
    let shape = RoundedRectangle(cornerRadius: height / 2, style: .continuous)

    HStack(spacing: 5) {
      HStack(spacing: 2) {
        Image(systemName: "magnifyingglass")
          .font(.system(size: 11.5, weight: .medium))
        if showFilterChevron {
          Image(systemName: "chevron.down")
            .font(.system(size: 7.5, weight: .bold))
        }
      }
      .foregroundStyle(.secondary)

      TextField(placeholder, text: $text)
        .textFieldStyle(.plain)
        .font(.system(size: 12))

      if !text.isEmpty {
        Button {
          text = ""
        } label: {
          Image(systemName: "xmark.circle.fill")
            .font(.system(size: 11))
            .foregroundStyle(.secondary)
        }
        .buttonStyle(.plain)
        .help("Clear search")
      }
    }
    .padding(.horizontal, 9)
    .frame(height: height)
    .background {
      ZStack {
        shape.fill(dark ? Color.white.opacity(0.06) : Color.white.opacity(0.55))
        shape.fill(.ultraThinMaterial.opacity(0.55))
      }
    }
    .overlay {
      shape.strokeBorder(
        dark ? Color.white.opacity(0.13) : Color.black.opacity(0.10),
        lineWidth: 0.75
      )
    }
  }
}

enum GlassSegmentedStyle {
  case toolbarTabs
  case sidebarSwitch
  case compact
}

struct GlassSegmentedPill<Option: Hashable>: View {
  @Environment(\.colorScheme) private var scheme
  let options: [Option]
  @Binding var selection: Option
  var style: GlassSegmentedStyle = .toolbarTabs
  let title: (Option) -> String

  var body: some View {
    let dark = scheme == .dark
    let height: CGFloat = style == .sidebarSwitch ? 26 : (style == .compact ? 24 : 30)
    let radius: CGFloat = style == .sidebarSwitch ? 7 : (style == .compact ? 12 : 15)
    let fontSize: CGFloat = style == .sidebarSwitch ? 11.5 : (style == .compact ? 11 : 12)
    let hPad: CGFloat = style == .sidebarSwitch ? 12 : (style == .compact ? 10 : 13)
    let outerShape = RoundedRectangle(cornerRadius: radius, style: .continuous)

    HStack(spacing: 0) {
      ForEach(Array(options.enumerated()), id: \.offset) { index, option in
        let isSelected = option == selection
        let nextSelected = index + 1 < options.count && options[index + 1] == selection

        Button {
          withAnimation(.easeOut(duration: 0.16)) {
            selection = option
          }
        } label: {
          Text(title(option))
            .font(.system(size: fontSize, weight: isSelected ? .semibold : .medium))
            .lineLimit(1)
            .foregroundStyle(labelColor(isSelected: isSelected, dark: dark))
            .padding(.horizontal, hPad)
            .frame(maxWidth: style == .sidebarSwitch ? .infinity : nil)
            .frame(height: height - 4)
            .background {
              if isSelected {
                RoundedRectangle(cornerRadius: max(5, radius - 2), style: .continuous)
                  .fill(activeFill(dark: dark))
                  .overlay {
                    RoundedRectangle(cornerRadius: max(5, radius - 2), style: .continuous)
                      .strokeBorder(
                        Color.white.opacity(style == .sidebarSwitch ? 0.22 : (dark ? 0.18 : 0.65)),
                        lineWidth: 0.6
                      )
                  }
                  .shadow(color: Color.black.opacity(dark ? 0.22 : 0.08), radius: 2, y: 1)
              }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)

        if index + 1 < options.count && !isSelected && !nextSelected && style != .sidebarSwitch {
          Rectangle()
            .fill(dark ? Color.white.opacity(0.11) : Color.black.opacity(0.10))
            .frame(width: 1, height: style == .compact ? 11 : 13)
        }
      }
    }
    .padding(2)
    .frame(height: height)
    .background {
      ZStack {
        outerShape.fill(dark ? Color.white.opacity(0.055) : Color.black.opacity(0.045))
        outerShape.fill(.ultraThinMaterial.opacity(0.55))
      }
    }
    .overlay {
      outerShape.strokeBorder(
        dark ? Color.white.opacity(0.12) : Color.black.opacity(0.09),
        lineWidth: 0.75
      )
    }
    .clipShape(outerShape)
  }

  private func labelColor(isSelected: Bool, dark: Bool) -> Color {
    if style == .sidebarSwitch && isSelected {
      return .white
    }
    if isSelected {
      return dark ? .white : .primary
    }
    return dark ? Color.white.opacity(0.76) : Color.primary.opacity(0.72)
  }

  private func activeFill(dark: Bool) -> Color {
    if style == .sidebarSwitch {
      return GlassPalette.accent(dark: dark)
    }
    return dark ? Color.white.opacity(0.17) : Color.white.opacity(0.94)
  }
}

struct GlassTextField: View {
  @Environment(\.colorScheme) private var scheme
  let placeholder: String
  @Binding var text: String
  var height: CGFloat = 28
  var monospaced: Bool = false

  var body: some View {
    let dark = scheme == .dark
    let shape = RoundedRectangle(cornerRadius: GlassRadius.control, style: .continuous)

    TextField(placeholder, text: $text)
      .textFieldStyle(.plain)
      .font(.system(size: 12, design: monospaced ? .monospaced : .default))
      .padding(.horizontal, 9)
      .frame(height: height)
      .background {
        ZStack {
          shape.fill(dark ? Color.white.opacity(0.06) : Color.white.opacity(0.62))
          shape.fill(.ultraThinMaterial.opacity(0.55))
        }
      }
      .overlay {
        shape.strokeBorder(
          dark ? Color.white.opacity(0.14) : Color.black.opacity(0.11),
          lineWidth: 0.75
        )
      }
      .clipShape(shape)
  }
}

struct GlassFilterMenuSearchField<FilterMenu: View>: View {
  @Environment(\.colorScheme) private var scheme
  let placeholder: String
  @Binding var text: String
  var height: CGFloat = 28
  @ViewBuilder let filterMenu: () -> FilterMenu

  var body: some View {
    let dark = scheme == .dark
    let shape = RoundedRectangle(cornerRadius: height / 2, style: .continuous)

    HStack(spacing: 5) {
      Menu {
        filterMenu()
      } label: {
        HStack(spacing: 2) {
          Image(systemName: "magnifyingglass")
            .font(.system(size: 11.5, weight: .medium))
          Image(systemName: "chevron.down")
            .font(.system(size: 7.5, weight: .bold))
        }
        .foregroundStyle(.secondary)
      }
      .menuStyle(.borderlessButton)
      .menuIndicator(.hidden)
      .fixedSize()

      TextField(placeholder, text: $text)
        .textFieldStyle(.plain)
        .font(.system(size: 12))

      if !text.isEmpty {
        Button {
          text = ""
        } label: {
          Image(systemName: "xmark.circle.fill")
            .font(.system(size: 11))
            .foregroundStyle(.secondary)
        }
        .buttonStyle(.plain)
        .help("Clear search")
      }
    }
    .padding(.horizontal, 9)
    .frame(height: height)
    .background {
      ZStack {
        shape.fill(dark ? Color.white.opacity(0.06) : Color.white.opacity(0.55))
        shape.fill(.ultraThinMaterial.opacity(0.55))
      }
    }
    .overlay {
      shape.strokeBorder(
        dark ? Color.white.opacity(0.13) : Color.black.opacity(0.10),
        lineWidth: 0.75
      )
    }
  }
}

struct GlassEmptyState: View {
  let icon: String
  let title: String
  var subtitle: String? = nil

  var body: some View {
    VStack(spacing: 6) {
      Image(systemName: icon)
        .font(.system(size: 24, weight: .light))
        .foregroundStyle(.tertiary)
      Text(title)
        .font(.system(size: 13, weight: .medium))
        .foregroundStyle(.secondary)
      if let subtitle, !subtitle.isEmpty {
        Text(subtitle)
          .font(.system(size: 11.5))
          .foregroundStyle(.tertiary)
          .multilineTextAlignment(.center)
          .frame(maxWidth: 320)
      }
    }
    .padding(18)
  }
}

func plural(_ count: Int, _ singular: String, _ pluralForm: String? = nil) -> String {
  if count == 1 { return "1 " + singular }
  return "\(count) " + (pluralForm ?? (singular + "s"))
}

struct AuroraSurfaceModifier: ViewModifier {
  @Environment(\.colorScheme) private var scheme
  let cornerRadius: CGFloat

  func body(content: Content) -> some View {
    let dark = scheme == .dark
    let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
    content
      .background {
        ZStack {
          shape.fill(.thinMaterial)
          shape.fill(
            LinearGradient(
              colors: [
                GlassPalette.violet(dark: dark).opacity(dark ? 0.14 : 0.075),
                GlassPalette.accent(dark: dark).opacity(dark ? 0.09 : 0.055),
                GlassPalette.cyan(dark: dark).opacity(dark ? 0.10 : 0.06),
              ],
              startPoint: .topLeading,
              endPoint: .bottomTrailing
            )
          )
        }
      }
      .clipShape(shape)
      .overlay {
        shape.strokeBorder(GlassPalette.prismStroke(dark: dark), lineWidth: 1.0)
      }
      .shadow(
        color: GlassPalette.violet(dark: dark).opacity(dark ? 0.22 : 0.10),
        radius: 8,
        x: 0,
        y: 3
      )
  }
}

struct LuminousStatusDot: View {
  @Environment(\.colorScheme) private var scheme
  let active: Bool
  var color: Color? = nil
  var size: CGFloat = 7

  var body: some View {
    let dark = scheme == .dark
    let dotColor = color ?? (active ? GlassPalette.success(dark: dark) : GlassPalette.inactive(dark: dark))
    ZStack {
      if active {
        Circle()
          .fill(dotColor.opacity(dark ? 0.42 : 0.34))
          .frame(width: size * 2.1, height: size * 2.1)
          .blur(radius: 1.8)
      }
      Circle()
        .fill(dotColor)
        .frame(width: size, height: size)
    }
    .frame(width: size * 2.1, height: size * 2.1)
  }
}

struct AuroraBadge: View {
  @Environment(\.colorScheme) private var scheme
  let text: String
  var icon: String = "sparkles"

  var body: some View {
    let dark = scheme == .dark
    HStack(spacing: 5) {
      Image(systemName: icon)
        .font(.system(size: 10.5, weight: .semibold))
        .foregroundStyle(GlassPalette.auroraGradient(dark: dark))
      Text(text)
        .font(.system(size: 11, weight: .semibold))
        .foregroundStyle(.primary.opacity(0.90))
        .lineLimit(1)
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 4)
    .auroraSurface(cornerRadius: GlassRadius.pill)
  }
}

extension View {
  func auroraSurface(cornerRadius: CGFloat = 14) -> some View {
    modifier(AuroraSurfaceModifier(cornerRadius: cornerRadius))
  }

  func engineErrorAlert(engine: Engine) -> some View {
    alert(
      "Open Surge",
      isPresented: Binding(
        get: { engine.error != nil },
        set: { if !$0 { engine.error = nil } }
      )
    ) {
      Button("OK") { engine.error = nil }
    } message: {
      Text(engine.error ?? "")
    }
  }
}
