// swift-tools-version: 5.9
import PackageDescription

let package = Package(
  name: "OpenSurge", platforms: [.macOS(.v14)],
  targets: [
    .target(name: "FlowTransport"),
    .executableTarget(name: "OpenSurgeProxyExtension", dependencies: ["FlowTransport"]),
    .target(name: "SystemProxySupport"),
    .executableTarget(name: "OpenSurgeProxyHelper", dependencies: ["SystemProxySupport"]),
    .executableTarget(name: "OpenSurge", dependencies: ["SystemProxySupport"]),
    .executableTarget(name: "ScriptRuntime"),
    .testTarget(name: "OpenSurgeTests", dependencies: ["OpenSurge","FlowTransport","SystemProxySupport"])
  ])
