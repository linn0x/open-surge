import Foundation

/// DNS over TCP uses a two-byte length. Reads may split or combine messages.
public struct DNSStreamFrames {
  private var pending = Data()
  public init() {}
  public mutating func append(_ chunk: Data) -> [Data] {
    pending.append(chunk)
    var messages: [Data] = []
    while pending.count >= 2 {
      let offset = pending.startIndex
      let count = Int(pending[offset]) * 256 + Int(pending[offset + 1])
      guard pending.count >= count + 2 else { break }
      messages.append(Data(pending[(offset + 2)..<(offset + 2 + count)]))
      pending.removeFirst(count + 2)
    }
    return messages
  }
}

/// Forward pipelined responses even if no query remains available for rewriting.
public final class DNSMessageTracker: @unchecked Sendable {
  private let lock = NSLock()
  private var byID: [UInt16: Data] = [:]
  private var storedBytes = 0
  public init() {}

  private func id(_ bytes: Data) -> UInt16? {
    guard bytes.count >= 12 else { return nil }
    return UInt16(bytes[bytes.startIndex]) << 8 | UInt16(bytes[bytes.startIndex + 1])
  }

  public func remember(_ request: Data) {
    guard let id = id(request) else { return }
    lock.lock()
    defer { lock.unlock() }
    if let old = byID.removeValue(forKey: id) { storedBytes -= old.count }
    guard byID.count < 128, storedBytes + request.count <= 256 * 1024 else { return }
    byID[id] = request
    storedBytes += request.count
  }

  public func take(for response: Data) -> Data? {
    guard let id = id(response) else { return nil }
    lock.lock()
    defer { lock.unlock() }
    guard let value = byID.removeValue(forKey: id) else { return nil }
    storedBytes -= value.count
    return value
  }
}
