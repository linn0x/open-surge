import FlowTransport
import Foundation
import XCTest

final class FlowDatagramTests: XCTestCase {
  func testDroppedDatagramsDoNotCloseAssociation() async throws {
    let peer = Process(), output = Pipe()
    peer.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
    peer.arguments = ["-I", "-u", "-c", """
      import socket, struct
      with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
          tcp.bind(('127.0.0.1', 0))
          udp.bind(('127.0.0.1', 0))
          tcp.listen(1)
          tcp.settimeout(5)
          udp.settimeout(5)
          print(tcp.getsockname()[1])
          with tcp.accept()[0] as conn:
              conn.settimeout(5)
              stream = conn.makefile('rb')
              assert stream.read(3) == bytes([5, 1, 0])
              conn.sendall(bytes([5, 0]))
              assert stream.read(10) == bytes([5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
              conn.sendall(bytes([5, 0, 0, 1, 127, 0, 0, 1]) + struct.pack('!H', udp.getsockname()[1]))
              valid, client = udp.recvfrom(512)
              for frame in [bytes([0, 0, 1]) + valid[3:], valid[:5], valid, valid]:
                  udp.sendto(frame, client)
              stream.read(1)
      """]
    peer.standardOutput = output
    try peer.run()
    defer {
      if peer.isRunning { peer.terminate() }
      peer.waitUntilExit()
    }
    let port = try XCTUnwrap(UInt16(String(decoding: output.fileHandleForReading.availableData, as: UTF8.self)
      .trimmingCharacters(in: .whitespacesAndNewlines)))
    let flow = try SOCKSFlow(proxyPort: port)
    let deadline = DispatchWorkItem { flow.close() }
    DispatchQueue.global().asyncAfter(deadline: .now() + 5, execute: deadline)
    defer { deadline.cancel(); flow.close() }
    try await flow.open(destination: nil)
    let dest = FlowEndpoint("example.test", 443), payload = Data([0, 1, 255])
    try await flow.write(payload, to: dest)
    for _ in 0..<2 {
      let (data, address) = try await flow.readDatagram()
      XCTAssertEqual(data, payload)
      XCTAssertEqual(address, dest)
    }
  }
}
