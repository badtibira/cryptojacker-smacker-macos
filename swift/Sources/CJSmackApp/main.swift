import AppKit
import SwiftUI

// App entry point. This lives in an executable target so Xcode can run it
// directly from Package.swift with no hand-assembled target. App Sandbox is
// off by default for a package executable, which this tool needs (it reads
// other users' processes and writes /etc/hosts via an admin prompt).
//
// Plain AppKit start-up (NSApplication + NSWindow + NSHostingView) instead of
// SwiftUI's `App`/`WindowGroup`, which need macOS 11. This runs on macOS 10.15
// Catalina and later. (The CLI, cjsmack, runs on 10.13 and later.)

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var window: NSWindow?
    private var model: AnyObject?      // keeps AppModel alive for the window's life

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.mainMenu = AppDelegate.makeMainMenu()

        if #available(macOS 10.15, *) {
            let m = AppModel()
            model = m
            // Min AND max are both given, so this frame always takes the window's
            // size. With only a minimum, taller content (the hook list after a
            // scan) pushed the window past the screen and hid the top controls.
            let root = ContentView(model: m)
                .frame(minWidth: 900, maxWidth: .infinity,
                       minHeight: 600, maxHeight: .infinity, alignment: .top)
            let w = NSWindow(
                contentRect: NSRect(x: 0, y: 0, width: 1000, height: 820),
                styleMask: [.titled, .closable, .miniaturizable, .resizable],
                backing: .buffered, defer: false)
            w.title = "Cryptojacker Smacker"
            // The hosting view sits inside a plain view. As the window's own
            // contentView, its preferred size (which grows with the lists and the
            // Activity log) could still resize the window.
            let host = NSHostingView(rootView: root)
            if #available(macOS 13, *) { host.sizingOptions = [] }   // content never sizes the window
            let container = NSView(frame: NSRect(x: 0, y: 0, width: 1000, height: 820))
            host.frame = container.bounds
            host.autoresizingMask = [.width, .height]
            container.addSubview(host)
            w.contentView = container
            w.contentMinSize = NSSize(width: 900, height: 600)
            w.isReleasedWhenClosed = false
            w.center()
            w.setFrameAutosaveName("CJSmackMainWindow")   // remembers size/position
            AppDelegate.fitToScreen(w)   // older versions may have saved an oversized window
            w.makeKeyAndOrderFront(nil)
            window = w
        } else {
            // Normally unreachable: the .app's Info.plist says 10.15 minimum, so
            // Finder refuses to open it on older macOS. Kept for dev runs.
            let a = NSAlert()
            a.messageText = "Cryptojacker Smacker needs macOS 10.15 or later"
            a.informativeText = "On this Mac, use the command-line tool instead:\n"
                + "  sudo ./cjsmack scan\n  sudo ./cjsmack persist"
            a.runModal()
            NSApp.terminate(nil)
        }
        NSApp.activate(ignoringOtherApps: true)
    }

    /// Shrinks and moves the window so all of it, title bar included, is on screen.
    static func fitToScreen(_ w: NSWindow) {
        guard let area = (w.screen ?? NSScreen.main)?.visibleFrame else { return }
        var f = w.frame
        f.size.width = min(f.width, area.width)
        f.size.height = min(f.height, area.height)
        f.origin.x = min(max(f.minX, area.minX), area.maxX - f.width)
        f.origin.y = min(max(f.minY, area.minY), area.maxY - f.height)
        if f != w.frame { w.setFrame(f, display: false) }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    /// Minimal menu bar (SwiftUI's App used to provide this): Quit, plus an Edit
    /// menu so ⌘C / ⌘A work in the Activity log and details sheet.
    static func makeMainMenu() -> NSMenu {
        let main = NSMenu()
        let appName = "Cryptojacker Smacker"

        let appItem = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "About \(appName)",
                        action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)),
                        keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Hide \(appName)",
                        action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Quit \(appName)",
                        action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu
        main.addItem(appItem)

        let editItem = NSMenuItem()
        let edit = NSMenu(title: "Edit")
        edit.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = edit
        main.addItem(editItem)

        let winItem = NSMenuItem()
        let win = NSMenu(title: "Window")
        win.addItem(withTitle: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        win.addItem(withTitle: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        winItem.submenu = win
        main.addItem(winItem)
        NSApp.windowsMenu = win
        return main
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.run()
