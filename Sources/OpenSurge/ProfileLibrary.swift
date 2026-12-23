import SwiftUI

struct ProfileLibrary: View {
  @Environment(\.colorScheme) private var scheme
  @ObservedObject var engine: Engine
  @Environment(\.openWindow) private var openWindow
  @Environment(\.dismiss) private var dismiss
  @State private var selected: String?
  @State private var newName = ""
  @State private var newText = ""
  @State private var creating = false
  @State private var message = ""
  @State private var adding = false
  @State private var importingURL = false
  @State private var urlText = ""
  @State private var lastAutoDerivedName = ""
  @State private var refreshing = false
  @State private var notice = ""

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        Text("Profiles").font(.title2.bold())
        Spacer()
        Button("Modules…") { openWindow(id: "modules") }
          .buttonStyle(GlassButtonStyle())
      }
      List(engine.profileNames, id: \.self, selection: $selected) { name in
        HStack {
          Image(systemName: engine.profileSources[name] == nil ? "doc.text" : "globe")
            .foregroundStyle(.secondary)
          Text(name).lineLimit(1).truncationMode(.middle).help(name)
          Spacer()
          if engine.profileName == name {
            Label("Active", systemImage: "checkmark.circle.fill")
              .font(.caption.weight(.medium))
              .foregroundStyle(GlassPalette.success(dark: scheme == .dark))
          }
        }
      }
      .scrollContentBackground(.hidden)
      .frame(minHeight: 140)
      .overlay {
        if engine.profileNames.isEmpty {
          GlassEmptyState(icon: "doc.text", title: "No profiles found")
        }
      }
      .glassSurface(cornerRadius: 12, level: .card)
      if let selected, engine.profileSources[selected] != nil || (selected == engine.profileName && !engine.profile.policyPaths.isEmpty) {
        HStack {
          Label(engine.profileSources[selected]?.host ?? "Policy subscriptions", systemImage: "link").foregroundStyle(.secondary)
          Spacer()
          Button("Refresh Now") {
            Task {
              refreshing = true
              message = ""
              notice = ""
              defer { refreshing = false }
              do {
                if engine.profileSources[selected] != nil { try await engine.refreshRemoteProfile(selected) }
                else { try await engine.refreshSubscriptions() }
                notice = "Updated " + selected + "."
              } catch { message = error.localizedDescription }
            }
          }
          .buttonStyle(GlassButtonStyle())
          .disabled(engine.busy || refreshing || adding)
        }
      }
      if creating {
        if importingURL {
          GlassTextField(placeholder: "Subscription URL or install-config link", text: $urlText)
            .onChange(of: urlText) { _, newValue in
              let trimmedName = newName.trimmingCharacters(in: .whitespacesAndNewlines)
              guard trimmedName.isEmpty || newName == lastAutoDerivedName else { return }
              let derived = Self.derivedProfileName(from: newValue)
              lastAutoDerivedName = derived
              newName = derived
            }
        }
        GlassActionBar {
          GlassTextField(placeholder: "New profile name", text: $newName)
          Button("Cancel") { creating = false }
            .buttonStyle(GlassButtonStyle())
            .disabled(adding)
          Button(importingURL ? "Download & Use" : "Create & Use") { Task { await create() } }
            .buttonStyle(GlassButtonStyle(prominence: .accent))
            .disabled(
              newName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || adding
                || engine.busy || (importingURL && urlText.isEmpty))
        }
      }
      if adding || refreshing { ProgressView().controlSize(.small) }
      if !notice.isEmpty { Text(notice).foregroundStyle(.secondary) }
      if selected == engine.profileName && !engine.profileWarnings.isEmpty {
        DisclosureGroup("Import and configuration notices (\(engine.profileWarnings.count))") {
          ScrollView { Text(engine.profileWarnings.joined(separator: "\n")).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }.frame(maxHeight: 95)
        }
      }
      if !message.isEmpty {
        ScrollView { Text(message)
          .foregroundStyle(GlassPalette.danger(dark: scheme == .dark))
          .textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
        }.frame(maxHeight: 74)
      }
      GlassActionBar {
        GlassIconMenu(systemImage: "plus") {
          Button("New Profile…") { begin(name: "", text: Profile.initial) }
          Button("Duplicate Selected…") {
            if let selected {
              do {
                let document = try engine.profiles.document(for: selected)
                _ = try document.parsed()
                begin(name: selected + " Copy", text: try document.importSnapshot(origin: engine.profileSources[selected]))
                describe(document)
              } catch { message = error.localizedDescription }
            }
          }.disabled(selected == nil)
          Button("Import from File…") { chooseImport() }
          Button("Import from Clipboard…") {
            guard let value = NSPasteboard.general.string(forType: .string) else { message = "The clipboard has no text."; return }
            if let source = try? SubscriptionImport.sourceURL(value), !value.contains("\n") {
              begin(name: source.host ?? "Subscription", text: "", remote: true)
              urlText = value
            } else { begin(name: "Subscription", text: value) }
          }
          Button("Import Subscription URL…") { begin(name: "", text: "", remote: true) }
        }
        .accessibilityLabel("Add Profile")
        Button {
          guard let selected else { return }
          do {
            try engine.trashProfile(selected)
            self.selected = engine.profileName
          } catch { message = error.localizedDescription }
        } label: {
          Image(systemName: "trash")
        }
        .buttonStyle(GlassButtonStyle(prominence: .destructive, iconOnly: true))
        .help("Move the selected profile to Trash")
        .disabled(
          selected == nil || selected == engine.profileName
            || selected == ProfileStore.defaultName)
        Button("Export…") { export() }
          .buttonStyle(GlassButtonStyle())
          .disabled(selected == nil)
        Spacer()
        Button("Use Profile") {
          if let selected {
            Task {
              do {
                try await engine.switchProfile(to: selected)
                message = ""
              } catch { message = error.localizedDescription }
            }
          }
        }
        .buttonStyle(GlassButtonStyle())
        .disabled(selected == nil || selected == engine.profileName)
        Button("Done") { dismiss() }
          .buttonStyle(GlassButtonStyle(prominence: .accent))
          .keyboardShortcut(.defaultAction)
      }.disabled(engine.busy || refreshing || adding)
    }
    .padding(20)
    .frame(minWidth: 550, minHeight: 380)
    .background {
      ZStack {
        GlassWindowBackdrop(style: .main)
        WindowGlassConfigurator()
      }
      .ignoresSafeArea()
    }
    .onAppear {
      engine.refreshProfileNames()
      selected = engine.profileName
    }
  }
  private func begin(name: String, text: String, remote: Bool = false) {
    importingURL = remote
    urlText = ""
    lastAutoDerivedName = ""
    notice = ""
    newName = name
    newText = text
    message = ""
    creating = true
  }

  private static func derivedProfileName(from rawURL: String) -> String {
    let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
    return (try? SubscriptionImport.sourceURL(trimmed))?.host ?? ""
  }
  private func chooseImport() {
    let panel = NSOpenPanel()
    panel.allowsMultipleSelection = false
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
      let raw = try RemoteProfile.decode(Data(contentsOf: url))
      if ProfileSource.containsInclude(raw) || raw.contains("[Proxy Group]") {
        let document = try ProfileSource(file: url, contents: raw)
        begin(name: url.deletingPathExtension().lastPathComponent, text: try document.importSnapshot())
        describe(document)
      } else { begin(name: url.deletingPathExtension().lastPathComponent, text: raw) }
    } catch { message = error.localizedDescription }
  }
  private func describe(_ source: ProfileSource) {
    if !source.includedFiles.isEmpty {
      notice =
        "The new profile copies detached sections into an independent snapshot from "
        + source.includedFiles.map(\.lastPathComponent).joined(separator: ", ") + "."
    }
  }
  private func export() {
    guard let selected else { return }
    let panel = NSSavePanel()
    panel.nameFieldStringValue = selected + ".conf"
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
      let document = try engine.profiles.document(for: selected)
      try document.importSnapshot(origin: engine.profileSources[selected]).write(
        to: url, atomically: true, encoding: .utf8)
    } catch { message = error.localizedDescription }
  }
  private func create() async {
    adding = true
    defer { adding = false }
    do {
      let name = newName.trimmingCharacters(in: .whitespacesAndNewlines)
      let source = importingURL ? try SubscriptionImport.sourceURL(urlText) : nil
      if let source {
        try await engine.importRemoteProfile(name: name, source: source)
      } else {
        let text = try await engine.importText(newText)
        try await engine.createProfile(name: name, text: text)
      }
      creating = false
      selected = engine.profileName
      message = ""
    } catch { message = error.localizedDescription }
  }
}

struct ProfileMenu: View {
  private let engine: Engine
  private let names: [String]
  private let active: String
  private let busy: Bool
  private let didSelect: () -> Void

  init(engine: Engine, didSelect: @escaping () -> Void = {}) {
    self.didSelect = didSelect
    self.engine = engine
    names = engine.profileNames
    active = engine.profileName
    busy = engine.busy
  }

  var body: some View {
    ForEach(names, id: \.self) { name in
      Button {
        didSelect()
        Task {
          do { try await engine.switchProfile(to: name) } catch {
            engine.error = error.localizedDescription
          }
        }
      } label: {
        if active == name { Label(name, systemImage: "checkmark") } else { Text(name) }
      }.disabled(busy)
    }
  }
}
