// Atlas Helper probe (P4f checks). Not the real helper: it only answers the five questions in
// docs/handoff/P4F_PROBES.md. Run it as an app (`open -a`), so macOS attributes permissions to it, not to whatever
// started it. Every mode writes one JSON file to the path given after the mode.
//
//   status <out>                 Accessibility and Screen Recording, as macOS sees them for this app
//   prompt-ax <out>              ask macOS for Accessibility (opens the system prompt)
//   prompt-screen <out>          ask macOS for Screen Recording
//   read <bundle-id> <out>       read that app's accessibility tree (roles, titles, labels; values only as
//                                "returned or not" for secure fields, never the text)
//   target                       show a test window: a button, a text field and a secure field with text in it
//   shot <bundle-id> <out> <png> take a picture of that app's first window
import AppKit
import ApplicationServices
import ScreenCaptureKit

let args = Array(CommandLine.arguments.dropFirst())
// Opened by double-click (no arguments): show the status in a window, and write it to /tmp too.
let mode = args.first(where: { !$0.hasPrefix("-psn") }) ?? "window"

func write(_ obj: [String: Any], to path: String) {
    let data = try! JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys])
    FileManager.default.createFile(atPath: path, contents: data)
}

func attr(_ el: AXUIElement, _ name: String) -> AnyObject? {
    var v: AnyObject?
    return AXUIElementCopyAttributeValue(el, name as CFString, &v) == .success ? v : nil
}

func app(_ bundle: String) -> NSRunningApplication? {
    NSRunningApplication.runningApplications(withBundleIdentifier: bundle).first
}

switch mode {
case "status":
    write(["accessibility": AXIsProcessTrusted(), "screen_recording": CGPreflightScreenCaptureAccess(),
           "bundle": Bundle.main.bundleIdentifier ?? "", "pid": getpid()], to: args[1])
case "prompt-ax", "prompt-screen":
    // Stay running as a normal app for a while: macOS shows the request only while the asking app is alive.
    let a = NSApplication.shared
    a.setActivationPolicy(.regular)
    a.activate(ignoringOtherApps: true)
    if mode == "prompt-ax" {
        let opts = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary
        write(["accessibility": AXIsProcessTrustedWithOptions(opts)], to: args[1])
    } else {
        write(["screen_recording": CGRequestScreenCaptureAccess()], to: args[1])
    }
    DispatchQueue.main.asyncAfter(deadline: .now() + 90) { exit(0) }
    a.run()
case "read":
    guard let target = app(args[1]) else { write(["error": "not running: \(args[1])"], to: args[2]); exit(0) }
    let root = AXUIElementCreateApplication(target.processIdentifier)
    // Electron and Chromium apps build their tree only when asked.
    let manual = AXUIElementSetAttributeValue(root, "AXManualAccessibility" as CFString, kCFBooleanTrue)
    let enhanced = AXUIElementSetAttributeValue(root, "AXEnhancedUserInterface" as CFString, kCFBooleanTrue)
    Thread.sleep(forTimeInterval: 1.5)
    var nodes: [[String: Any]] = []
    func walk(_ el: AXUIElement, _ depth: Int) {
        if depth > 40 || nodes.count >= 4000 { return }
        let role = attr(el, kAXRoleAttribute) as? String ?? ""
        let sub = attr(el, kAXSubroleAttribute) as? String ?? ""
        var node: [String: Any] = ["depth": depth, "role": role]
        if !sub.isEmpty { node["subrole"] = sub }
        for (key, name) in [("title", kAXTitleAttribute), ("description", kAXDescriptionAttribute),
                            ("identifier", "AXIdentifier"), ("placeholder", kAXPlaceholderValueAttribute)] {
            if let s = attr(el, name) as? String, !s.isEmpty { node[key] = String(s.prefix(80)) }
        }
        if sub == "AXSecureTextField" {
            // Record only whether macOS handed back any text, never the text.
            let v = attr(el, kAXValueAttribute) as? String
            node["secure_value_returned"] = !(v ?? "").isEmpty
            node["secure_value_length_seen"] = (v ?? "").count
        }
        var names: CFArray?
        if AXUIElementCopyActionNames(el, &names) == .success, let n = names as? [String], !n.isEmpty {
            node["actions"] = n
        }
        nodes.append(node)
        for child in (attr(el, kAXChildrenAttribute) as? [AXUIElement]) ?? [] { walk(child, depth + 1) }
    }
    walk(root, 0)
    write(["trusted": AXIsProcessTrusted(), "manual_accessibility_set": manual.rawValue,
           "enhanced_ui_set": enhanced.rawValue, "count": nodes.count, "nodes": nodes], to: args[2])
case "target":
    let a = NSApplication.shared
    a.setActivationPolicy(.regular)
    let w = NSWindow(contentRect: NSRect(x: 200, y: 200, width: 360, height: 180),
                     styleMask: [.titled, .closable], backing: .buffered, defer: false)
    w.title = "Atlas Probe Target"
    let button = NSButton(title: "Probe Button", target: nil, action: nil)
    button.frame = NSRect(x: 20, y: 120, width: 140, height: 30)
    let field = NSTextField(string: "plain text")
    field.frame = NSRect(x: 20, y: 80, width: 300, height: 24)
    let secure = NSSecureTextField(string: "probe-secret-123")
    secure.frame = NSRect(x: 20, y: 40, width: 300, height: 24)
    secure.placeholderString = "Password"
    for v in [button, field, secure] { w.contentView?.addSubview(v) }
    w.makeKeyAndOrderFront(nil)
    a.activate(ignoringOtherApps: true)
    a.run()
case "shot":
    guard let target = app(args[1]) else { write(["error": "not running: \(args[1])"], to: args[2]); exit(0) }
    let done = DispatchSemaphore(value: 0)
    Task {
        var result: [String: Any] = [:]
        do {
            let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
            guard let win = content.windows.first(where: { $0.owningApplication?.processID == target.processIdentifier
                                                       && $0.frame.width > 50 }) else {
                result["error"] = "no on-screen window"; write(result, to: args[2]); done.signal(); return
            }
            let config = SCStreamConfiguration()
            config.width = Int(win.frame.width) * 2
            config.height = Int(win.frame.height) * 2
            let image = try await SCScreenshotManager.captureImage(
                contentFilter: SCContentFilter(desktopIndependentWindow: win), configuration: config)
            let rep = NSBitmapImageRep(cgImage: image)
            try rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: args[3]))
            result = ["ok": true, "width": image.width, "height": image.height, "window_title": win.title ?? ""]
        } catch {
            result["error"] = "\(error)"
        }
        write(result, to: args[2])
        done.signal()
    }
    done.wait()
case "window":
    let status: [String: Any] = ["accessibility": AXIsProcessTrusted(), "screen_recording": CGPreflightScreenCaptureAccess(),
                                 "pid": getpid(), "launched": "double-click"]
    write(status, to: "/tmp/atlas-helper-probe-status.json")
    let a = NSApplication.shared
    a.setActivationPolicy(.regular)
    let alert = NSAlert()
    alert.messageText = "Atlas Helper Probe"
    alert.informativeText = "Device control (Accessibility): \(AXIsProcessTrusted() ? "allowed" : "not allowed")\n" +
        "Screen recording: \(CGPreflightScreenCaptureAccess() ? "allowed" : "not allowed")"
    a.activate(ignoringOtherApps: true)
    alert.runModal()
default:
    print("unknown mode \(mode)")
}
