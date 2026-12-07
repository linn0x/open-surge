import Foundation
import SystemConfiguration
import SystemProxySupport

private final class Client: NSObject, ProxyHelperProtocol {
  let uid: uid_t
  init(uid: uid_t) { self.uid = uid }

  func setEnabled(_ on: Bool, port: Int, exceptions: Data, reply: @escaping (String?) -> Void) {
    do {
      if on {
        var consoleUID: uid_t = 0
        guard SCDynamicStoreCopyConsoleUser(nil, &consoleUID, nil) != nil, consoleUID == uid else {
          throw ProxyPreferenceError("Only the current console user can enable the system proxy.")
        }
      }
      guard exceptions.count <= 512 * 1024 else { throw ProxyPreferenceError("Too many system proxy exceptions.") }
      let list = try JSONDecoder().decode([String].self, from: exceptions)
      try ProxyPreferences.setManaged(on, port: port, exceptions: list, uid: uid)
      reply(nil)
    } catch { reply(error.localizedDescription) }
  }
}

private final class Listener: NSObject, NSXPCListenerDelegate {
  func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
    connection.exportedInterface = NSXPCInterface(with: ProxyHelperProtocol.self)
    connection.exportedObject = Client(uid: connection.effectiveUserIdentifier)
    connection.resume()
    return true
  }
}

guard geteuid() == 0 else { exit(EXIT_FAILURE) }
let listener = NSXPCListener(machServiceName: ProxyHelperIdentity.service)
listener.setConnectionCodeSigningRequirement(try ProxyHelperIdentity.requirement(for: ProxyHelperIdentity.host))
private let delegate = Listener()
listener.delegate = delegate
listener.resume()
dispatchMain()
