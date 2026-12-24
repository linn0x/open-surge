import SwiftUI
import UniformTypeIdentifiers

struct ModulesView: View {
  @Environment(\.colorScheme) private var scheme
  @ObservedObject var engine: Engine
  @State private var selected: String?
  @State private var urlText = ""
  @State private var addingURL = false
  @State private var message = ""
  @State private var loading = false
  @State private var editing: ModuleInstance?
  @State private var review: ModuleUpdateReview?
  private var selectedIndex: Int? { engine.modules.entries.firstIndex { $0.id == selected } }
  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      UDPProtectionPicker(engine: engine, enhanced: engine.enhanced)
      List(engine.modules.entries, selection: $selected) { item in
        HStack {
          Toggle(
            isOn: Binding(
              get: { item.enabled },
              set: { flag in
                edit(item.id) { $0.enabled = flag }
              })
          ) { EmptyView() }.labelsHidden().toggleStyle(.switch).controlSize(.small)
          VStack(alignment: .leading) {
            Text(item.title)
            Text(item.source.map { $0.isFileURL ? $0.path : $0.absoluteString } ?? "Built-in")
              .font(.caption).foregroundStyle(.secondary).lineLimit(1)
          }
          Spacer()
        }.padding(.vertical, 3).tag(item.id)
      }
      .scrollContentBackground(.hidden)
      .overlay {
        if engine.modules.entries.isEmpty {
          GlassEmptyState(icon: "puzzlepiece.extension", title: "No modules installed")
        }
      }
      .glassSurface(cornerRadius: 12, level: .card)
      HStack {
        Text("Higher modules take priority.").font(.caption).foregroundStyle(.secondary)
        Spacer()
        Button("Check for Updates…") {
          loading = true
          Task {
            review = await engine.modules.checkUpdates()
            loading = false
          }
        }
        .buttonStyle(GlassButtonStyle())
        .disabled(!engine.modules.entries.contains(where: { $0.source != nil }))
      }
      if addingURL {
        GlassActionBar {
          GlassTextField(placeholder: "HTTPS module URL", text: $urlText)
          Button("Install") {
            do { install(try RemoteProfile.url(urlText)) } catch {
              message = error.localizedDescription
            }
          }
          .buttonStyle(GlassButtonStyle(prominence: .accent))
          Button("Cancel") { addingURL = false }
            .buttonStyle(GlassButtonStyle())
        }
      }
      if !message.isEmpty {
        Text(message)
          .foregroundStyle(GlassPalette.danger(dark: scheme == .dark))
          .textSelection(.enabled)
      }
      GlassActionBar {
        GlassIconMenu(systemImage: "plus") {
          Button("Add Local File…") {
            let panel = NSOpenPanel()
            if let type = UTType(filenameExtension: "sgmodule") {
              panel.allowedContentTypes = [type]
            }
            if panel.runModal() == .OK, let url = panel.url { install(url.standardizedFileURL) }
          }
          Button("Install from URL…") { addingURL = true }
        }
        Button {
          move(-1)
        } label: {
          Image(systemName: "chevron.up")
        }
        .buttonStyle(GlassButtonStyle(iconOnly: true))
        .disabled((selectedIndex ?? 0) <= 0)
        Button {
          move(1)
        } label: {
          Image(systemName: "chevron.down")
        }
        .buttonStyle(GlassButtonStyle(iconOnly: true))
        .disabled(selectedIndex == nil || selectedIndex == engine.modules.entries.count - 1)
        Button("Parameters…") {
          if let i = selectedIndex { editing = engine.modules.entries[i] }
        }
        .buttonStyle(GlassButtonStyle())
        .disabled(selectedIndex == nil)
        Button("Refresh") {
          if let i = selectedIndex, let origin = engine.modules.entries[i].source {
            install(origin, replace: engine.modules.entries[i].id)
          }
        }
        .buttonStyle(GlassButtonStyle())
        .disabled(selectedIndex.flatMap { engine.modules.entries[$0].source } == nil)
        Spacer()
        if loading { ProgressView().controlSize(.small) }
        Button("Remove") {
          guard let i = selectedIndex else { return }
          let original = engine.modules
          var next = original
          next.remove(at: i)
          save(next, from: original)
        }
        .buttonStyle(GlassButtonStyle(prominence: .destructive))
        .disabled(selectedIndex == nil || selected == ModuleCatalog.builtin.id)
      }
    }
    .padding(16)
    .frame(minWidth: 590, minHeight: 450)
    .background {
      ZStack {
        GlassWindowBackdrop(style: .main)
        WindowGlassConfigurator()
      }
      .ignoresSafeArea()
    }
    .disabled(engine.busy || loading)
    .sheet(item: $editing) { item in ModuleParameters(engine: engine, item: item) }
    .sheet(item: $review) { update in ModuleUpdateView(engine: engine, review: update) }
  }
  private func save(_ next: ModuleCatalog, from original: ModuleCatalog) {
    loading = true
    message = ""
    Task {
      defer { loading = false }
      do { try await engine.changeModules(next, from: original) } catch {
        message = error.localizedDescription
      }
    }
  }
  private func edit(_ id: String, _ f: (inout ModuleInstance) -> Void) {
    let original = engine.modules
    guard let i = original.entries.firstIndex(where: { $0.id == id }) else { return }
    var next = original
    f(&next.entries[i])
    save(next, from: original)
  }
  private func move(_ offset: Int) {
    guard let i = selectedIndex, engine.modules.entries.indices.contains(i + offset) else { return }
    let original = engine.modules
    var next = original
    next.entries.swapAt(i, i + offset)
    save(next, from: original)
  }
  private func install(_ source: URL, replace id: String? = nil) {
    let original = engine.modules
    loading = true
    message = ""
    Task {
      defer { loading = false }
      do {
        let text: String
        if source.isFileURL {
          text = try String(contentsOf: source, encoding: .utf8)
        } else {
          text = try await RemoteProfile.download(source)
        }
        _ = try SurgeModule(text)
        var next = original
        let selectedID: String
        if let id, let i = next.entries.firstIndex(where: { $0.id == id }) {
          next.entries[i].text = text
          next.entries[i].updatedAt = Date()
          selectedID = id
        } else {
          guard !next.entries.contains(where: { $0.source == source }) else {
            throw AppError("This source is already installed.")
          }
          let item = ModuleInstance(id: UUID().uuidString, source: source, text: text, updatedAt: Date())
          next.entries.append(item)
          selectedID = item.id
        }
        try await engine.changeModules(next, from: original)
        selected = selectedID
        addingURL = false
        urlText = ""
      } catch { message = error.localizedDescription }
    }
  }
}

private struct ModuleParameters: View {
  @Environment(\.colorScheme) private var scheme
  @ObservedObject var engine: Engine
  let item: ModuleInstance
  private let original: ModuleCatalog
  private let module: SurgeModule?
  @State private var arguments: [String: String]
  @State private var message = ""
  @Environment(\.dismiss) var dismiss
  init(engine: Engine, item: ModuleInstance) {
    self.engine = engine
    self.item = item
    self.original = engine.modules
    let parsed = try? SurgeModule(item.text)
    self.module = parsed
    _arguments = State(
      initialValue: (parsed?.defaults ?? [:]).merging(item.arguments) { _, override in override })
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Text(item.title).font(.title2.bold())
      if let desc = module?.metadata["desc"] { Text(desc).foregroundStyle(.secondary) }
      if let desc = module?.metadata["arguments-desc"] { Text(desc) }
      if let module {
        let keys = module.metadata.keys.filter {
          !["arguments", "arguments-desc", "name", "desc"].contains($0)
        }.sorted()
        if !keys.isEmpty {
          DisclosureGroup("Metadata") {
            ForEach(keys, id: \.self) { key in
              LabeledContent(key, value: module.metadata[key] ?? "")
            }
          }
        }
      }
      if arguments.isEmpty { Text("This module has no parameters.") }
      ForEach(arguments.keys.sorted(), id: \.self) { key in
        TextField(key, text: Binding(get: { arguments[key] ?? "" }, set: { arguments[key] = $0 }))
      }
      if !message.isEmpty { Text(message).foregroundStyle(GlassPalette.danger(dark: scheme == .dark)) }
      GlassActionBar {
        Spacer()
        Button("Cancel") { dismiss() }
          .buttonStyle(GlassButtonStyle(prominence: .standard))
          .keyboardShortcut(.cancelAction)
        Button("Save") {
          Task {
            do {
              var next = original
              guard let i = next.entries.firstIndex(where: { $0.id == item.id }) else {
                throw AppError("Module removed.")
              }
              next.entries[i].arguments = arguments
              try await engine.changeModules(next, from: original)
              dismiss()
            } catch { message = error.localizedDescription }
          }
        }
        .buttonStyle(GlassButtonStyle(prominence: .accent))
        .keyboardShortcut(.defaultAction)
      }
    }.padding(20).frame(minWidth: 360)
  }
}

private struct ModuleUpdateView: View {
  @Environment(\.colorScheme) private var scheme
  @ObservedObject var engine: Engine
  let review: ModuleUpdateReview
  @Environment(\.dismiss) private var dismiss
  @State private var error = ""
  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Text("Module Updates").font(.title2.bold())
      if review.changed.isEmpty && review.errors.isEmpty {
        Text("Installed modules are up to date.")
      }
      ForEach(review.changed, id: \.self) { Text($0) }
      ForEach(review.errors, id: \.self) {
        Text($0).foregroundStyle(GlassPalette.danger(dark: scheme == .dark))
      }
      if !error.isEmpty { Text(error).foregroundStyle(GlassPalette.danger(dark: scheme == .dark)) }
      GlassActionBar {
        Spacer()
        Button("Close") { dismiss() }
          .buttonStyle(GlassButtonStyle(prominence: .standard))
        if !review.changed.isEmpty {
          Button("Apply Updates") {
            Task {
              do {
                try await engine.changeModules(review.candidate, from: review.original)
                dismiss()
              } catch { self.error = error.localizedDescription }
            }
          }
          .buttonStyle(GlassButtonStyle(prominence: .accent))
          .keyboardShortcut(.defaultAction)
          .disabled(engine.busy)
        }
      }
    }.padding(20).frame(minWidth: 380)
  }
}

private struct UDPProtectionPicker: View {
  @ObservedObject var engine: Engine
  @ObservedObject var enhanced: EnhancedModeController
  @State private var failure: String?
  @State private var applying = false

  var body: some View {
    VStack(alignment: .leading, spacing: 5) {
      Picker("UDP protection", selection: Binding(
        get: { engine.udpProtection }, set: { value in
          applying = true
          failure = nil
          Task {
            defer { applying = false }
            do { try await engine.setUDPProtection(value) }
            catch { failure = error.localizedDescription }
          }
        }
      )) {
        ForEach(UDPProtection.allCases, id: \.self) { Text($0.title).tag($0) }
      }
      .disabled(applying || enhanced.busy || (!engine.running && enhanced.active))
      Text(engine.udpProtection.detail)
        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      if let failure {
        Text(failure).font(.caption).foregroundStyle(.red)
      } else if applying {
        Text("Applying UDP protection…").font(.caption)
      } else if enhanced.active && !engine.running {
        Text("Core offline. Turn off Enhanced Mode to release the traffic block.").font(.caption)
      } else if engine.running {
        Text("Changes apply immediately. Only UDP connections blocked by the new policy close.")
          .font(.caption).foregroundStyle(.secondary)
      }
    }
  }
}
