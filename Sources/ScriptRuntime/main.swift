import AppKit
import Foundation
import JavaScriptCore
import WebKit

// One process owns one script. The native core controls the wall clock and can
// terminate it even while JavaScriptCore is executing a synchronous loop.
func finish(_ value: [String: Any]) -> Never {
  do {
    let data = try JSONSerialization.data(withJSONObject: value)
    guard data.count <= 48 << 20 else { throw RuntimeError("Script output exceeds the limit.") }
    try FileHandle.standardOutput.write(contentsOf: data)
    exit(0)
  } catch {
    FileHandle.standardError.write(Data(error.localizedDescription.utf8))
    exit(1)
  }
}

struct RuntimeError: LocalizedError {
  let errorDescription: String?
  init(_ text: String) { errorDescription = text }
}

func literal(_ value: Any) throws -> String {
  String(
    decoding: try JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed]),
    as: UTF8.self)
}

let request: [String: Any]
let source: String
do {
  let limit = 60 << 20
  var input = Data()
  while let chunk = try FileHandle.standardInput.read(upToCount: min(64 << 10, limit - input.count + 1)),
    !chunk.isEmpty
  {
    guard chunk.count <= limit - input.count else { throw RuntimeError("Native script request exceeds the limit.") }
    input.append(chunk)
  }
  guard let obj = try JSONSerialization.jsonObject(with: input) as? [String: Any],
    let text = obj["source"] as? String, text.utf8.count <= 2 << 20
  else {
    throw RuntimeError("Invalid native script request.")
  }
  request = obj
  source = text
} catch { finish(["error": error.localizedDescription]) }

let parentPID = getppid()
let duration = min(65, max(0.001, request["remaining"] as? Double ?? 60))
let end = DispatchTime.now() + duration
let watchdog = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
watchdog.schedule(deadline: .now() + min(duration, 0.25), repeating: .milliseconds(100))
watchdog.setEventHandler {
  if DispatchTime.now() >= end || getppid() != parentPID { _exit(124) }
}
watchdog.resume()

let mode = request["engine"] as? String ?? ""
guard mode == "jsc" || mode == "webview" else { finish(["error": "Unknown native script engine."]) }

if request["check"] as? Bool == true {
  let context = JSGlobalContextCreate(nil)!
  let units = Array(source.utf16)
  let text = units.withUnsafeBufferPointer {
    JSStringCreateWithCharacters($0.baseAddress, $0.count)!
  }
  var exception: JSValueRef?
  let valid = JSCheckScriptSyntax(context, text, nil, 1, &exception)
  if !valid, let exception, let issue = JSValueToStringCopy(context, exception, nil) {
    var buffer = [CChar](repeating: 0, count: JSStringGetMaximumUTF8CStringSize(issue))
    JSStringGetUTF8CString(issue, &buffer, buffer.count)
    finish(["error": String(cString: buffer)])
  }
  finish(valid ? ["result": [:]] : ["error": "Invalid script syntax."])
}

let globals = request["globals"] as? [String: Any] ?? [:]
let binary = request["binary"] as? Bool == true
let kind = request["type"] as? String ?? ""
let settings: String
do {
  var config: [String: Any] = ["globals": globals, "binary": binary, "kind": kind]
  if let store = request["store"] { config["store"] = store }
  settings = try literal(config)
} catch {
  finish(["error": error.localizedDescription])
}

// The only channel exposed to script code carries its own result and log
// output. Both native engines receive the same data-only input.
func bootstrap(output: String) -> String {
  """
  (() => {
    const config = \(settings), emit = \(output);
    Object.assign(globalThis, config.globals);
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    if (typeof btoa === 'undefined') globalThis.btoa = raw => {
      raw = String(raw); let out = '';
      for (let i=0; i<raw.length; i+=3) {
        const a=raw.charCodeAt(i), b=raw.charCodeAt(i+1)||0, c=raw.charCodeAt(i+2)||0;
        if (a>255 || b>255 || c>255) throw new TypeError('Expected Latin-1');
        out += alphabet[a>>>2]+alphabet[((a&3)<<4)|(b>>>4)] +
          (i+1<raw.length ? alphabet[((b&15)<<2)|(c>>>6)] : '=') +
          (i+2<raw.length ? alphabet[c&63] : '=');
      }
      return out;
    };
    if (typeof atob === 'undefined') globalThis.atob = raw => {
      raw=String(raw).replace(/\\s/g,'');
      if (!/^[a-zA-Z0-9+/]*={0,2}$/.test(raw)||raw.length%4===1) throw new TypeError('Invalid base64');
      let out='', bits=0, value=0;
      for (const ch of raw.replace(/=+$/,'')) {
        bits+=6; value=(value<<6)|alphabet.indexOf(ch);
        if(bits>=8){bits-=8;out+=String.fromCharCode((value>>>bits)&255);}
      } return out;
    };
    if (config.binary) for (const key of ['$request','$response']) {
      const field=config.globals[key];
      if(field && typeof field.body==='string') field.body=Uint8Array.from(atob(field.body), c=>c.charCodeAt(0));
    }
    const reads=new Set(), writes=Object.create(null);
    if (config.store) {
      const base=config.store.values, own=Object.hasOwn.bind(Object);
      const getKey=(key)=>{
        if (key===undefined) return config.store.defaultKey;
        key=String(key);
        if (!key || key.includes('/') || key.includes(String.fromCharCode(92)) || key.includes(String.fromCharCode(0))) return null;
        return 'key:'+key;
      };
      globalThis.$persistentStore={
        read(key){
          const k=getKey(key);
          if (k===null) return null;
          reads.add(k);
          return own(writes,k)?writes[k]:own(base,k)?base[k]:null;
        },
        write(value,key){
          const k=getKey(key);
          if (k===null || (value!==null && typeof value!=='string') || (value!==null && value.length>32*1024*1024)) return false;
          writes[k]=value;
          return true;
        }
      };
    }
    const logs=[];
    const logValue=v=>{
      if(typeof v==='string') return v;
      if(typeof v==='bigint') return String(v)+'n';
      try {
        const text=JSON.stringify(v);
        if(text!==undefined) return text;
      } catch {}
      try { return String(v); } catch { return '[unprintable]'; }
    };
    const logger=(...values)=>{
      if(logs.length < 64) logs.push(values.map(logValue).join(' ').slice(0,4096));
    };
    globalThis.console={log:logger,info:logger,warn:logger,error:logger};
    let completed=false;
    globalThis.$done = (value={}) => {
      if(completed) return;
      const result = config.kind==='rule' ? {matched:!!(value && value.matched)} : (value ?? {});
      if(typeof result!=='object'||Array.isArray(result)) throw new TypeError('Expected a result object');
      const bodies={};
      const json=JSON.stringify(result,function(k,v) {
        if(config.binary && k==='body' && (this===result || this===result.response) && v instanceof Uint8Array) {
          if (v.byteLength>32*1024*1024) throw new TypeError('Body exceeds limit');
          let chunks=[];
          for(let i=0;i<v.length;i+=8192)chunks.push(String.fromCharCode(...v.subarray(i,i+8192)));
          bodies[this===result?'body':'response']=btoa(chunks.join(''));
          return null;
        }
        return v;
      });
      completed=true;
      emit(JSON.stringify({result:JSON.parse(json),bodies,logs,store:{reads:[...reads],writes}}));
    };
  })();
  """
}

func accept(_ raw: String) -> Never {
  guard raw.utf8.count <= 48 << 20, let data = raw.data(using: .utf8),
    let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
  else {
    finish(["error": "Invalid native script response."])
  }
  finish(object)
}

func runJSC() {
  guard let context = JSContext() else { finish(["error": "Could not create JavaScriptCore."]) }
  context.exceptionHandler = { _, error in
    finish(["error": error?.toString() ?? "JavaScript exception"])
  }
  let output: @convention(block) (String) -> Void = { text in accept(text) }
  context.setObject(output, forKeyedSubscript: "_completeNative" as NSString)
  var timers: [Int: DispatchWorkItem] = [:]
  var next = 0
  let schedule: @convention(block) (JSValue, Double) -> Int = { callback, delay in
    guard timers.count < 64 else { finish(["error": "Too many pending script timers."]) }
    next += 1
    let id = next
    let item = DispatchWorkItem {
      timers.removeValue(forKey: id)
      _ = callback.call(withArguments: [])
    }
    timers[id] = item
    let ms = delay.isFinite ? min(max(delay, 0), 86_400_000) : 0
    DispatchQueue.main.asyncAfter(deadline: .now() + ms / 1000, execute: item)
    return id
  }
  let clear: @convention(block) (Int) -> Void = { id in timers.removeValue(forKey: id)?.cancel() }
  context.setObject(schedule, forKeyedSubscript: "_scheduleNative" as NSString)
  context.setObject(clear, forKeyedSubscript: "clearTimeout" as NSString)
  context.evaluateScript(
    "globalThis.setTimeout=(f,d,...args)=>_scheduleNative(()=>f(...args),Number(d)||0)")
  context.evaluateScript(bootstrap(output: "_completeNative"))
  context.evaluateScript(source)
  RunLoop.main.run()
  withExtendedLifetime(context) {}
}

// A dedicated worker supplies WebKit's JavaScript engine and local Web APIs.
// It has no page-navigation, frame or DOM capabilities. The owner page's CSP
// allows only locally constructed workers and denies all connections.
final class WebSession: NSObject, WKNavigationDelegate, WKScriptMessageHandler {
  private static let origin = URL(string: "https://script.invalid/")!
  private var navigationStarted = false
  let view: WKWebView
  init(script: String) throws {
    let configuration = WKWebViewConfiguration()
    configuration.websiteDataStore = .nonPersistent()
    configuration.preferences.javaScriptCanOpenWindowsAutomatically = false
    let content = WKUserContentController()
    configuration.userContentController = content
    view = WKWebView(frame: .zero, configuration: configuration)
    super.init()
    view.navigationDelegate = self
    content.add(self, name: "completion")
    let sourceLiteral = try literal(script)
    let driver = """
      const blob=new Blob([\(sourceLiteral)],{type:'text/javascript'});
      const worker=new Worker(URL.createObjectURL(blob));
      worker.onmessage=e=>window.webkit.messageHandlers.completion.postMessage(e.data);
      worker.onerror=e=>window.webkit.messageHandlers.completion.postMessage(JSON.stringify({error:e.message || 'WebKit script exception'}));
      """
    content.addUserScript(
      WKUserScript(source: driver, injectionTime: .atDocumentEnd, forMainFrameOnly: true))
    view.loadHTMLString(
      "<!doctype html><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; connect-src 'none'; script-src 'none'; worker-src blob:; form-action 'none'; base-uri 'none'\">",
      baseURL: Self.origin)
  }
  func webView(
    _ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
    decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
  ) {
    let initial =
      !navigationStarted
      && (action.request.url == Self.origin || action.request.url?.absoluteString == "about:blank")
    if initial { navigationStarted = true }
    decisionHandler(initial ? .allow : .cancel)
  }
  func webView(
    _ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!,
    withError error: Error
  ) { finish(["error": error.localizedDescription]) }
  func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
    finish(["error": "WebKit content process terminated."])
  }
  func userContentController(
    _ userContentController: WKUserContentController, didReceive message: WKScriptMessage
  ) {
    guard let json = message.body as? String else {
      finish(["error": "Invalid WebKit script output."])
    }
    accept(json)
  }
}

if mode == "jsc" {
  runJSC()
} else {
  let app = NSApplication.shared
  app.setActivationPolicy(.prohibited)
  do {
    let session = try WebSession(
      script: bootstrap(output: "postMessage.bind(self)") + "\n" + source)
    withExtendedLifetime(session) { app.run() }
  } catch { finish(["error": error.localizedDescription]) }
}
