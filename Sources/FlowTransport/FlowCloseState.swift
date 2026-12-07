import Foundation

/// NE permits independent TCP half-closes. Stop, EOF and error callbacks may
/// arrive on different queues, so each native close must have a single owner.
public final class FlowCloseState: @unchecked Sendable {
  public enum Part: Hashable, Sendable { case read, write, relay }
  private let lock = NSLock()
  private var closed: Set<Part> = []
  public init() {}
  public func close(_ part: Part, _ action: () -> Void) {
    lock.lock()
    defer { lock.unlock() }
    if closed.insert(part).inserted { action() }
  }
  public func beginOpen(_ action: () -> Void) throws {
    lock.lock()
    defer { lock.unlock() }
    guard closed.isEmpty else { throw CancellationError() }
    action()
  }
}
