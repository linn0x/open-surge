import Darwin
import Foundation
import MachO
import SwiftUI

/// The administrator helper owns the temporary utun. The user-level core owns
/// its private socket; closing either side tears down that route session.
@MainActor final class SystemRouteAuthorization: ObservableObject {
  @Published private(set) var error = ""
  private var process: Process?
  private var sessionID: String?
  // The launcher is compiled into the host. Only the helper bytes are read
  // from the bundle after authorization. Verification and execution use the
  // same root-owned file inside a root-owned parent directory.
  static let administratorBootstrap = #"""
    set -eu
    umask 077
    cd /
    source_path=$1
    expected=$2
    shift 2
    work=$(/usr/bin/mktemp -d /private/var/run/opensurge-route.XXXXXXXX)
    trap '/bin/rm -rf "$work"' EXIT
    [ -f "$source_path" ] || exit 70
    /bin/dd if="$source_path" of="$work/helper" bs=65536 count=512 2>/dev/null
    /bin/chmod 0500 "$work/helper"
    actual=$(/usr/bin/shasum -a 256 "$work/helper")
    [ "${actual%% *}" = "$expected" ] || { echo "Route helper digest mismatch" >&2; exit 71; }
    /usr/bin/codesign --verify --strict "$work/helper"
    "$work/helper" "$@"
    """#
  static let script = """
    on run argv
      set bootstrap to item 1 of argv
      set reason to item 2 of argv
      set invocation to "/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C HOME=/var/root /bin/sh -c " & quoted form of bootstrap & " route-bootstrap"
      repeat with i from 3 to count of argv
        set invocation to invocation & " " & quoted form of (item i of argv)
      end repeat
      with timeout of 2147483 seconds
        do shell script invocation with administrator privileges with prompt reason
      end timeout
    end run
    """
  static var packageHashes: [String]? {
    guard let image = _dyld_get_image_header(0) else { return nil }
    let header = UnsafeRawPointer(image).assumingMemoryBound(to: mach_header_64.self)
    var size: UInt = 0
    guard let bytes = getsectiondata(header, "__TEXT", "__routehash", &size), size >= 146,
      size < 192
    else { return nil }
    let data = UnsafeBufferPointer(start: bytes, count: Int(size))
    let parts = String(decoding: data, as: UTF8.self).trimmingCharacters(
      in: CharacterSet(charactersIn: "\0\n")
    ).split(separator: "\n").map(String.init)
    guard parts.count == 3,
      zip(parts, [64, 40, 40]).allSatisfy({ field, length in
        field.utf8.count == length
          && field.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
      })
    else { return nil }
    return parts
  }
  func start(engine: Engine, hosts: [String], egress: String, policy: String) async throws {
    guard process == nil else { throw AppError("An administrator request is already active.") }
    error = ""
    let helper = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/route-helper")
    guard FileManager.default.isExecutableFile(atPath: helper.path) else {
      throw AppError("Open the bundled Open Surge.app to use the system route helper.")
    }
    guard let hashes = Self.packageHashes, let pid = engine.coreProcessIdentifier else {
      throw AppError("This build does not contain the required route helper and core identities.")
    }
    let prepared = try await engine.api(
      "/gateway/system-routes/start", method: "POST",
      body: [
        "hosts": hosts, "egress": egress, "policy": policy, "helperCDHash": hashes[1],
      ])
    guard let path = prepared["socket"] as? String, let id = prepared["id"] as? String,
      let key = prepared["publicKey"] as? String, let birth = prepared["coreStart"] as? String,
      let normalized = prepared["hosts"] as? [String], normalized == hosts
    else {
      throw AppError("The core did not return a route session.")
    }
    let task = Process()
    let output = Pipe()
    task.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
    let hostList = normalized.joined(separator: ",")
    let prompt =
      "Open Surge will route " + hostList + " through " + egress + " using " + policy + "."
    task.arguments = [
      "-e", Self.script, Self.administratorBootstrap, prompt, helper.path, hashes[0],
      "-socket", path, "-hosts", hostList, "-egress", egress, "-session", id, "-policy", policy,
      "-public-key", key, "-core-pid", String(pid), "-core-uid", String(getuid()), "-core-start",
      birth,
      "-core-cdhash", hashes[2],
    ]
    task.standardError = output
    task.standardOutput = FileHandle.nullDevice
    task.standardInput = FileHandle.nullDevice
    task.terminationHandler = { [weak self, weak engine] task in
      let data = output.fileHandleForReading.readDataToEndOfFile()
      let text = String(decoding: data, as: UTF8.self).trimmingCharacters(
        in: .whitespacesAndNewlines)
      Task { @MainActor in
        guard let self, self.sessionID == id else { return }
        self.process = nil
        self.sessionID = nil
        if task.terminationStatus != 0 {
          self.error = text.isEmpty ? "The route helper exited (\(task.terminationStatus))." : text
        }
        if let engine, engine.running {
          _ = try? await engine.api("/gateway/system-routes/stop/" + id, method: "POST")
        }
      }
    }
    sessionID = id
    process = task
    do { try task.run() } catch {
      process = nil
      sessionID = nil
      _ = try? await engine.api("/gateway/system-routes/stop/" + id, method: "POST")
      throw error
    }
  }
  func stop(engine: Engine, id: String) async throws {
    let child = process
    let result = try await engine.api("/gateway/system-routes/stop/" + id, method: "POST")
    if result["helperConnected"] as? Bool == false {
      if sessionID == id { cancelPrompt() }
    } else if let child {
      for _ in 0..<100 {
        if !child.isRunning { return }
        try await Task.sleep(for: .milliseconds(100))
      }
      throw AppError("The route helper is still restoring the system interface.")
    }
  }
  func cancelPrompt() {
    sessionID = nil
    if let process, process.isRunning { process.terminate() }
    process = nil
  }
}

struct SystemRoutesView: View {
  @ObservedObject var engine: Engine
  @ObservedObject var authorization: SystemRouteAuthorization
  @Environment(\.dismiss) private var dismiss
  @State private var hosts = ""
  @State private var egress = ""
  @State private var policy = "DIRECT"
  @State private var interfaces: [String] = []
  @State private var policies = ["DIRECT"]
  @State private var phase = "off"
  @State private var interface = ""
  @State private var session = ""
  @State private var message = ""
  @State private var working = false
  var body: some View {
    VStack(alignment: .leading, spacing: 15) {
      Text("Selected IPv4 Hosts").font(.title2.bold())
      Text(
        "Route TCP and UDP to specific IPv4 addresses through a temporary macOS interface. Starting a session requests administrator authorization."
      ).foregroundStyle(.secondary)
      Form {
        TextField("IPv4 hosts", text: $hosts, prompt: Text("203.0.113.12, 198.51.100.8"))
        Picker("Physical egress", selection: $egress) {
          if interfaces.isEmpty { Text("No active interface").tag("") }
          ForEach(interfaces, id: \.self) { Text($0).tag($0) }
        }
        Picker("Fixed outbound", selection: $policy) {
          ForEach(policies, id: \.self) { Text($0).tag($0) }
        }
      }.disabled(working || phase != "off" || !engine.running)
      Text(
        "Each target gets an individual host route. The session ends when the core stops or the active profile reloads."
      ).font(.caption).foregroundStyle(.secondary)
      HStack {
        Label(
          phase == "active"
            ? "Active on " + interface
            : (phase == "off"
              ? "Disabled"
              : (phase == "preparing"
                ? "Installing selected routes" : "Waiting for administrator authorization")),
          systemImage: "circle.fill"
        )
        .labelStyle(StatusStyle(active: phase == "active"))
        Spacer()
        Button(!engine.running ? "Start Core" : (phase == "off" ? "Authorize and Start…" : "Stop"))
        {
          Task { await change() }
        }
        .buttonStyle(GlassButtonStyle())
        .disabled(
          working || engine.busy
            || (engine.running && phase == "off"
              && (hosts.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || egress.isEmpty))
        )
      }
      if !message.isEmpty || !authorization.error.isEmpty {
        Text(message.isEmpty ? authorization.error : message).foregroundStyle(.red).textSelection(
          .enabled)
      }
      GlassActionBar {
        Spacer()
        Button("Done") { dismiss() }
          .buttonStyle(GlassButtonStyle(prominence: .accent))
          .keyboardShortcut(.defaultAction)
      }
    }.padding(20).frame(width: 550)
      .task(id: engine.running) {
        guard engine.running else {
          phase = "off"
          session = ""
          return
        }
        while !Task.isCancelled {
          if !working {
            do { try await refresh() } catch {
              if !Task.isCancelled { message = error.localizedDescription }
            }
          }
          do { try await Task.sleep(for: .seconds(1)) } catch { return }
        }
      }
  }
  private func refresh() async throws {
    let data = try await engine.api("/gateway/system-routes")
    try Task.checkCancellation()
    phase = data["state"] as? String ?? "off"
    session = data["id"] as? String ?? ""
    interface = data["interface"] as? String ?? ""
    interfaces = data["interfaces"] as? [String] ?? []
    policies = data["policies"] as? [String] ?? ["DIRECT"]
    if let active = data["egress"] as? String {
      egress = active
    } else if !interfaces.contains(egress) {
      egress = interfaces.first ?? ""
    }
    if let active = data["policy"] as? String {
      policy = active
    } else if !policies.contains(policy) {
      policy = "DIRECT"
    }
    if let current = data["hosts"] as? [String] { hosts = current.joined(separator: ", ") }
  }
  private func change() async {
    guard !working else { return }
    working = true
    defer { working = false }
    message = ""
    do {
      if !engine.running {
        await engine.start()
        guard engine.running else { throw AppError(engine.error ?? engine.status) }
      } else if phase == "off" {
        let entries = hosts.components(
          separatedBy: CharacterSet(charactersIn: ", ").union(.newlines)
        ).filter { !$0.isEmpty }
        try await authorization.start(
          engine: engine, hosts: entries, egress: egress, policy: policy)
      } else {
        try await authorization.stop(
          engine: engine, id: session)
      }
      try await refresh()
    } catch { message = error.localizedDescription }
  }
}
