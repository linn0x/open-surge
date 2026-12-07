import Foundation
import XCTest

final class ScriptRuntimeLoggingTests: XCTestCase {
  func testNativeLoggingAcceptsBigIntAndCircularObjects() throws {
    let helper = Bundle(for: Self.self).bundleURL.deletingLastPathComponent()
      .appendingPathComponent("ScriptRuntime")
    for engine in ["jsc", "webview"] {
      let proc = Process(), input = Pipe(), output = Pipe()
      proc.executableURL = helper
      proc.standardInput = input
      proc.standardOutput = output
      let frame: [String: Any] = [
        "engine": engine, "remaining": 15, "globals": ["padding": String(repeating: "x", count: 65537)],
        "source": """
          const circle = {};
          circle.self = circle;
          console.log(7n, circle, {ok: true});
          $done({value: padding.length});
          """
      ]
      try proc.run()
      try input.fileHandleForWriting.write(contentsOf: JSONSerialization.data(withJSONObject: frame))
      try input.fileHandleForWriting.close()
      let data = output.fileHandleForReading.readDataToEndOfFile()
      proc.waitUntilExit()
      XCTAssertEqual(proc.terminationStatus, 0, engine)
      let result = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
      XCTAssertEqual(result["result"] as? [String: Int], ["value": 65537], engine)
      XCTAssertEqual(result["logs"] as? [String], [#"7n [object Object] {"ok":true}"#], engine)
    }
  }
}
