// swift-tools-version: 5.9
import PackageDescription

let package = Package(
  name: "OpenSurge", platforms: [.macOS(.v14)],
  targets: [
    .target(name: "FlowTransport"),
    .executableTarget(name: "OpenSurgeProxyExtension", dependencies: ["FlowTransport"]),
    .executableTarget(name: "OpenSurge"),
    .executableTarget(name: "ScriptRuntime"),
    .testTarget(name: "OpenSurgeTests", dependencies: ["OpenSurge","FlowTransport"])
  ])
