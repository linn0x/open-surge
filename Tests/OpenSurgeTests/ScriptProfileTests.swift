import XCTest

@testable import OpenSurge

final class ScriptProfileTests: XCTestCase {
  func testNativeEngineSelectionSurvivesConfigurationExport() throws {
    let profile = try Profile(
      """
      [Script]
      Standard = type=rule,script-path=rule.js,engine=jsc
      Browser = type=generic,script-path=worker.js,engine=webview
      [Rule]
      SCRIPT,Standard,REJECT
      FINAL,DIRECT
      """)
    let config = try profile.config(port: 16152, controller: 19090, secret: "test", mode: "rule")
    let decoded = try XCTUnwrap(JSONSerialization.jsonObject(with: config) as? [String: Any])
    let scripts = try XCTUnwrap(decoded["rule-scripts"] as? [String: [String: Any]])
    XCTAssertEqual(scripts["Standard"]?["engine"] as? String, "jsc")
    XCTAssertEqual(scripts["Browser"]?["engine"] as? String, "webview")
    let entry = "  Browser = script-path=x.js, argument=\"a, # title\", engine=auto  ; custom"
    let edited = try ScriptSyntax.settingEngine("webview", for: "Browser", at: 0, in: entry)
    XCTAssertEqual(
      edited, "  Browser = script-path=x.js, argument=\"a, # title\", engine=webview  ; custom")
    XCTAssertThrowsError(
      try Profile("[Script]\nwrong=script-path=x.js,engine=unknown\n[Rule]\nFINAL,DIRECT"))
  }

  func testQuotedOptionsPanelsAndLegacyCron() throws {
    let profile = try Profile(
      """
      [Script]
      helper = script-path=test.js, argument="first, second # inside" ; outside
      cron "0 0 * * *" script-path=nightly.js
      reply = type=http-response,pattern=.*,script-path=reply.js,binary-body-mode=true,requires-body=true
      [Panel]
      Info = title="Top #1",script-name=helper
      [Rule]
      FINAL,DIRECT
      """)
    XCTAssertEqual(profile.panels["Info"]?["title"], "Top #1")
    XCTAssertEqual(profile.ruleScripts["helper"]?["argument"] as? String, "first, second # inside")
    XCTAssertEqual(profile.ruleScripts["nightly.js"]?["cronexp"] as? String, "0 0 * * *")
    XCTAssertEqual(profile.ruleScripts["reply"]?["binary-body-mode"] as? Bool, true)
    XCTAssertThrowsError(
      try Profile(
        "[Script]\na = type=rule,script-path=x.js\n[Panel]\nX = script-name=a\n[Rule]\nFINAL,DIRECT"
      ))
  }
}
