import AppKit
import Network
import QuartzCore
import ServiceManagement

/// Importing, adding, editing and removing tunnel configs.
extension AppDelegate {
    @objc func importConfig() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = ["conf", "ovpn", "zip", "tblk", "visc", "visz"].compactMap { .init(filenameExtension: $0) }
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = true
        panel.message = "Select .conf or .ovpn files, Tunnelblick .tblk, Viscosity exports, or the WireGuard app's exported zip"
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK else { return }
        importFiles(panel.urls)
    }

    /// Files dropped on the app icon / opened with the app, and wgtoggle:// links (Shortcuts, Siri, scripts).
    func application(_ sender: NSApplication, open urls: [URL]) {
        for u in urls where u.scheme?.lowercased() == "wgtoggle" { handleLink(u) }
        importFiles(urls.filter { $0.isFileURL && ["conf", "ovpn", "zip", "tblk", "visc", "visz"].contains($0.pathExtension.lowercased()) })
    }

    /// wgtoggle://up/NAME, down/NAME, toggle/NAME, profile/NAME, up-all, down-all
    func handleLink(_ url: URL) {
        let action = (url.host ?? "").lowercased()
        let arg = url.pathComponents.dropFirst().first.flatMap { $0.removingPercentEncoding } ?? ""
        let tunnels = listTunnels()
        guard let what = LinkAction.parse(action: action, argument: arg, tunnels: tunnels.map(\.name), profiles: Array(Profiles.all.keys)) else {
            Log.warn("link ignored: \(url.absoluteString)")
            Notify.error("Unknown WGToggle link", url.absoluteString)
            return
        }
        // Any web page can open a link: confirm unless the user chose to always allow.
        if !UserDefaults.standard.bool(forKey: LinkAction.allowKey) {
            let a = NSAlert()
            a.messageText = "Allow this WGToggle action?"
            a.informativeText = "\(what.description)\n\nRequested by a link (\(url.absoluteString)), e.g. from Shortcuts or a script."
            a.showsSuppressionButton = true
            a.suppressionButton?.title = "Always allow links (for Shortcuts and Siri)"
            a.addButton(withTitle: "Allow"); a.addButton(withTitle: "Cancel")
            NSApp.activate(ignoringOtherApps: true)
            guard a.runModal() == .alertFirstButtonReturn else { Log.info("link cancelled: \(url.absoluteString)"); return }
            if a.suppressionButton?.state == .on { UserDefaults.standard.set(true, forKey: LinkAction.allowKey) }
        }
        Log.info("link: \(what.description)")
        let byName = { (n: String) in tunnels.filter { $0.name == n } }
        switch what {
        case .up(let n): setState(byName(n), up: true)
        case .down(let n): setState(byName(n), up: false)
        case .toggle(let n): if let t = byName(n).first { setState([t], up: !t.isUp) }
        case .profile(let n):
            let item = NSMenuItem(); item.representedObject = n; activateProfile(item)
        case .upAll: allUp()
        case .downAll: allDown()
        }
    }

    func importFiles(_ urls: [URL]) {
        for url in urls {
            let unpacked = Migrate.expand(url.path)
            defer { if let unpacked { try? FileManager.default.removeItem(atPath: unpacked) } }
            let found = Migrate.configs(at: unpacked ?? url.path)
            if found.isEmpty { alert("Nothing to import", "\(url.path)\n\nNo WireGuard or OpenVPN config was found in it."); continue }
            for f in found { importOne(URL(fileURLWithPath: f.config), name: f.name) }
        }
    }

    /// Configs Tunnelblick and Viscosity have for this user, imported after one confirmation.
    @objc func importFromApps() {
        let found = Migrate.scan()
        guard !found.isEmpty else {
            alert("Nothing found", "No Tunnelblick or Viscosity configs were found for this user.\n\nThe WireGuard app keeps its tunnels to itself: in it, choose Export Tunnels to Zip File, then import that zip here.")
            return
        }
        let list = found.map { "\($0.name) (\($0.source))" }.joined(separator: "\n")
        guard confirm("Import \(found.count) tunnel\(found.count == 1 ? "" : "s")?\n\n\(list)", button: "Import") else { return }
        for f in found { importOne(URL(fileURLWithPath: f.config), name: f.name) }
    }

    private func importOne(_ url: URL, name: String) {
        guard let size = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize, size < 64_000,
              let text = try? String(contentsOf: url, encoding: .utf8) else {
            Log.error("import: cannot read \(url.path) (missing, too big or not UTF-8)")
            alert("Can't import file", "\(url.path)\n\nMissing, larger than 64 KB, or not a text file.")
            return
        }
        Log.info("import: \(url.path)")
        addTunnel(suggestedName: name, contents: text, baseDir: url.deletingLastPathComponent().path)
    }

    /// Paste a config (e.g. copied from WireGuard Portal), or start from an empty one.
    @objc func pasteConfig() {
        let clip = NSPasteboard.general.string(forType: .string) ?? ""
        let start = clip.contains("[Interface]") || OpenVPN.isConfig(clip) ? clip : "[Interface]\nAddress = \n\n[Peer]\nPublicKey = \nEndpoint = \nAllowedIPs = \n"
        guard let (name, text) = configDialog(title: "Add Tunnel", name: "", text: start) else { return }
        Log.info("paste: adding tunnel '\(name)'")
        addTunnel(suggestedName: name, contents: text)
    }

    /// `baseDir`: folder the config came from (import), used to inline files an OpenVPN config refers to.
    func addTunnel(suggestedName: String, contents original: String, editing: Bool = false, baseDir: String? = nil) {
        var contents = original
        let isOVPN = OpenVPN.isConfig(contents)
        if isOVPN {
            if let baseDir {
                let r = OpenVPN.inlineFiles(contents, baseDir: baseDir)
                guard r.missing.isEmpty else {
                    alert("Files missing for \(suggestedName)", "This OpenVPN config refers to files that weren't found next to it:\n\n" + r.missing.joined(separator: "\n"))
                    return
                }
                contents = r.conf
            }
            let policy = OpenVPN.policy(contents)
            guard policy.refused.isEmpty else {
                alert("Can't add \(suggestedName)", OpenVPN.refusal(suggestedName, policy).localizedDescription)
                return
            }
        } else {
            guard contents.contains("[Interface]"), contents.contains("[Peer]"),
                  !confValues(contents, key: "privatekey").isEmpty || contents.contains(KeyVault.wgMarker) else {
                Log.warn("add: '\(suggestedName)' rejected: not a WireGuard or OpenVPN client config")
                alert("Not a VPN config", "\"\(suggestedName)\" is neither a WireGuard config ([Interface] with a PrivateKey and a [Peer]) nor an OpenVPN client config (remote …).")
                return
            }
        }
        var name = suggestedName.trimmingCharacters(in: .whitespaces)
        // One name, one tunnel: a WireGuard and an OpenVPN config can't share a name.
        while !isValidName(name) || listTunnels().contains(where: { $0.name == name && $0.isOpenVPN != isOVPN }) {
            guard let n = askName(for: name) else { return }
            name = n
        }
        let existing = listTunnels().filter { $0.name != name }
        if !editing, let t = listTunnels().first(where: { $0.name == name }), !confirm("Replace existing \(name)?\n\(t.path)") { return }

        // Global DNS breaks other tunnels and normal internet DNS: offer split DNS instead.
        let hadHooks = !rootRunLines(contents).isEmpty
        var generatedHooks = false
        if !isOVPN, let plan = SplitDNS.plan(contents) {
            switch askSplitDNS(name: name, plan: plan) {
            case .convert:
                contents = SplitDNS.convert(contents, plan: plan)
                generatedHooks = !plan.domains.isEmpty && !plan.servers.isEmpty
                Log.info("add: \(name) converted to split DNS for \(plan.domains.joined(separator: ", "))")
            case .keep: break
            case .cancel: return
            }
        }

        let clashes = conflicts(name: name, conf: contents,
                                others: existing.compactMap { t in configText(t).map { (t.name, $0) } })
        if !clashes.isEmpty {
            Log.warn("add: \(name) warnings: \(clashes.joined(separator: " | "))")
            if !confirm("\(name) may disturb other tunnels or your internet:\n\n"
                        + clashes.prefix(8).joined(separator: "\n") + "\n\nAdd anyway?", button: "Add Anyway") { return }
        }

        // Hooks run as root: approve at import time so connecting later doesn't surprise the user.
        let data = Data(contents.utf8)
        let hooks = rootRunLines(contents)
        if !hooks.isEmpty {
            // Hooks we just generated from the DNS line were already shown in the split-DNS dialog.
            if !(generatedHooks && !hadHooks) {
                guard approveHooks(name: name, hooks: hooks) else { Log.warn("add: \(name) hooks rejected"); return }
            }
            HookApproval.approve(data)
        }

        let dir = isOVPN ? (Helper.isInstalled ? OpenVPN.rootConfigDir
                                               : FileManager.default.fileExists(atPath: "/opt/homebrew") ? OpenVPN.configDirs[0] : OpenVPN.configDirs[1])
                         : preferredConfigDir
        let dest = "\(dir)/\(name).\(isOVPN ? "ovpn" : "conf")"
        // Keys in the Keychain (user-writable folders only): store the key, save the config without it.
        var saveData = data
        if KeyVault.enabled && !dir.hasPrefix("/etc/"), let (stripped, key) = KeyVault.strip(contents) {
            guard KeyVault.save(name, key: key) else { alert("Couldn't store the key in the Keychain", name); return }
            let approved = HookApproval.isApproved(data)
            saveData = Data(stripped.utf8)
            if approved { HookApproval.approve(saveData) }
        }
        if isOVPN && OpenVPN.binary() == nil {
            Log.info("add: openvpn not installed, installing")
            installTools(formula: "openvpn")
        }
        if isOVPN && OpenVPN.hasOwnUpDown(contents) {
            Log.info("add: \(name) has its own up/down scripts; WGToggle's pushed-DNS handling is off for it")
        }
        let fm = FileManager.default
        try? fm.createDirectory(atPath: dir, withIntermediateDirectories: true)
        if fm.isWritableFile(atPath: dir) {
            // Write to a 0600 temp file in the same dir, then atomically rename over the target:
            // never follows a symlink at `dest` and the key is never world-readable.
            let tmp = "\(dir)/.\(name).\(UUID().uuidString).tmp"
            guard fm.createFile(atPath: tmp, contents: saveData, attributes: [.posixPermissions: 0o600]),
                  rename(tmp, dest) == 0 else {
                try? fm.removeItem(atPath: tmp)
                Log.error("add: failed writing \(dest)")
                alert("Couldn't save config", dest)
                return
            }
            Log.info("add: saved \(dest)")
        } else {
            // Root-owned dir: stage in the user's private temp dir, then let root copy the *contents*
            // (`install` reads through, writes a fresh root-owned 0600 file; no chmod on a swappable path).
            let tmp = NSTemporaryDirectory() + UUID().uuidString
            fm.createFile(atPath: tmp, contents: saveData, attributes: [.posixPermissions: 0o600])
            run("/usr/bin/install -m 600 \(shellQuote(tmp)) \(shellQuote(dest)); rc=$?; rm -f \(shellQuote(tmp)); exit $rc",
                what: "save \(name)")
        }
    }

    @objc func removeTunnel(_ sender: NSMenuItem) {
        guard let path = sender.representedObject as? String,
              let t = listTunnels().first(where: { $0.path == path }) else { return }
        guard confirm("Delete tunnel \(t.name)?\n\(path)", button: "Delete") else { return }
        Log.info("remove: \(t.name) (\(path))")
        if KillSwitch.tunnels.contains(t.name) {   // a removed tunnel stops being protected (on purpose, unlike a missing config)
            KillSwitch.tunnels.remove(t.name)
            DispatchQueue.main.asyncAfter(deadline: .now() + 2) { MainActor.assumeIsolated { self.reapplyKillSwitch() } }
        }
        if t.isOpenVPN {
            // Stopping can take seconds and talks to the login in progress: never on the main thread.
            DispatchQueue.global(qos: .userInitiated).async {
                if t.isUp, !OpenVPN.stop(t.name) {
                    if case .failed(let why) = OpenVPN.stop(t, asRoot: { try runAsAdmin($0) }) { Log.error("remove \(t.name): \(why)") }
                }
                Credentials.forgetIfUnused(t)
                DispatchQueue.main.async { MainActor.assumeIsolated {
                    if (try? FileManager.default.removeItem(atPath: path)) == nil { self.run("rm -f \(shellQuote(path))", what: "remove \(t.name)") }
                } }
            }
            return
        }
        var cmd = ""
        if t.isUp { cmd = wgCore("down", name: t.name) + "; " }
        if t.isUp || (try? FileManager.default.removeItem(atPath: path)) == nil {
            run(cmd + "rm -f \(shellQuote(path))", what: "remove \(t.name)")
        }
    }

    func askName(for original: String) -> String? {
        let a = NSAlert()
        a.messageText = "Choose a tunnel name"
        a.informativeText = "\"\(original)\" can't be used as an interface name (max 15 characters: letters, digits, _ = + . -)."
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 220, height: 24))
        field.stringValue = String(original.filter { isValidName(String($0)) }.suffix(15))
        a.accessoryView = field
        a.addButton(withTitle: "OK")
        a.addButton(withTitle: "Skip")
        NSApp.activate(ignoringOtherApps: true)
        while a.runModal() == .alertFirstButtonReturn {
            if isValidName(field.stringValue) { return field.stringValue }
            a.informativeText = "Invalid name. Max 15 characters: letters, digits, _ = + . -"
        }
        return nil
    }

    @objc func openFolder() {
        let dir = listTunnels().first.map { ($0.path as NSString).deletingLastPathComponent } ?? preferredConfigDir
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        NSWorkspace.shared.open(URL(fileURLWithPath: dir))
    }

    @objc func importQR() {
        var image = NSImage(pasteboard: NSPasteboard.general)
        if image == nil {
            let panel = NSOpenPanel()
            panel.allowedContentTypes = [.image]
            panel.message = "Choose a screenshot or image of the WireGuard QR code"
            NSApp.activate(ignoringOtherApps: true)
            guard panel.runModal() == .OK, let url = panel.url else { return }
            image = NSImage(contentsOf: url)
        }
        guard let image, let text = QRImport.decode(image) else {
            alert("No QR code found", "Copy a screenshot of the QR code to the clipboard, or choose an image file.")
            return
        }
        Log.info("import: QR code decoded (\(text.count) chars)")
        addTunnel(suggestedName: "", contents: text)
    }

    @objc func editTunnel(_ sender: NSMenuItem) {
        guard let path = sender.representedObject as? String,
              let t = listTunnels().first(where: { $0.path == path }) else { return }
        var text = try? String(contentsOfFile: path, encoding: .utf8)
        if text == nil {   // root-only config: read it with one admin prompt
            text = try? runAsAdmin("cat \(shellQuote(path))")
        }
        guard let text else { return }
        guard let (name, newText) = configDialog(title: "Edit \(t.name)", name: t.name, text: text, nameEditable: false),
              newText != text else { return }
        Log.info("edit: \(t.name)")
        addTunnel(suggestedName: name, contents: newText, editing: true)
    }

    enum SplitChoice { case convert, keep, cancel }

    func askSplitDNS(name: String, plan: SplitDNS.Plan) -> SplitChoice {
        let a = NSAlert()
        a.alertStyle = .warning
        a.messageText = "\(name) sets DNS for all lookups"
        if !plan.domains.isEmpty && !plan.servers.isEmpty {
            a.informativeText = """
                While \(name) is up, every DNS lookup would go to \(plan.servers.joined(separator: ", ")). This breaks other tunnels and can slow down normal internet.

                Use split DNS instead? Only these domains will use the VPN's DNS:
                \(plan.domains.map { "• *.\($0)" }.joined(separator: "\n"))

                (The DNS line is replaced with PostUp/PostDown hooks that manage /etc/resolver/<domain>.)
                """
            a.addButton(withTitle: "Use Split DNS")
        } else {
            a.informativeText = "While \(name) is up, every DNS lookup goes to the VPN. The config doesn't name a domain, so split DNS can't be set up automatically.\n\nRemove the DNS line and keep using your normal DNS?"
            a.addButton(withTitle: "Remove DNS Line")
        }
        a.addButton(withTitle: "Keep As Is")
        a.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        switch a.runModal() {
        case .alertFirstButtonReturn: return .convert
        case .alertSecondButtonReturn: return .keep
        default: return .cancel
        }
    }

    /// Shared editor for paste and edit: checks the config as you type (Save only when it parses), shows the
    /// public key, and can put in a new key pair.
    func configDialog(title: String, name: String, text: String, nameEditable: Bool = true) -> (String, String)? {
        let a = NSAlert()
        a.messageText = title
        a.informativeText = nameEditable ? "Name (max 15 chars) and the config contents:" : "Overlaps, DNS and hooks are checked when you save."
        let box = NSView(frame: NSRect(x: 0, y: 0, width: 520, height: 360))
        let nameField = NSTextField(frame: NSRect(x: 0, y: 334, width: 520, height: 24))
        nameField.placeholderString = "e.g. wg-staging"
        nameField.stringValue = name
        nameField.isEditable = nameEditable
        let scroll = NSTextView.scrollableTextView()
        scroll.frame = NSRect(x: 0, y: 58, width: 520, height: 268)
        scroll.borderType = .bezelBorder
        let tv = scroll.documentView as! NSTextView
        tv.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        tv.isAutomaticQuoteSubstitutionEnabled = false
        tv.isAutomaticDashSubstitutionEnabled = false
        tv.isAutomaticTextReplacementEnabled = false
        tv.isAutomaticSpellingCorrectionEnabled = false
        tv.string = text
        let status = NSTextField(wrappingLabelWithString: "")
        status.frame = NSRect(x: 0, y: 26, width: 520, height: 30)
        status.font = .systemFont(ofSize: 11)
        status.isSelectable = true   // the public key can be copied
        let newKey = NSButton(title: "New Key Pair", target: nil, action: nil)
        newKey.frame = NSRect(x: 0, y: 0, width: 130, height: 24)
        newKey.bezelStyle = .rounded
        for v in [nameField, scroll, status, newKey] as [NSView] { box.addSubview(v) }
        a.accessoryView = box
        a.addButton(withTitle: "Save")
        a.addButton(withTitle: "Cancel")
        let watcher = EditorWatcher { [weak tv] in
            guard let tv else { return }
            let r = ConfigCheck.summary(tv.string)
            status.stringValue = r.message
            status.textColor = r.ok ? .secondaryLabelColor : .systemRed
            a.buttons.first?.isEnabled = r.ok
            newKey.isHidden = OpenVPN.isConfig(tv.string)
        }
        tv.delegate = watcher
        newKey.target = watcher
        newKey.action = #selector(EditorWatcher.newKeyPair(_:))
        watcher.replaceKey = { [weak tv, weak watcher] in
            guard let tv, let watcher, let t = ConfigCheck.withNewKey(tv.string) else { return }
            tv.string = t
            watcher.changed()
        }
        watcher.changed()
        NSApp.activate(ignoringOtherApps: true)
        a.window.initialFirstResponder = nameEditable ? nameField : tv
        let ok = a.runModal() == .alertFirstButtonReturn
        withExtendedLifetime(watcher) {}
        return ok ? (nameField.stringValue, tv.string) : nil
    }
}

/// Text view delegate for the config editor (kept alive by the dialog).
@MainActor
final class EditorWatcher: NSObject, NSTextViewDelegate {
    let onChange: () -> Void
    var replaceKey: (() -> Void)?
    init(_ onChange: @escaping () -> Void) { self.onChange = onChange }
    func changed() { onChange() }
    func textDidChange(_ notification: Notification) { onChange() }
    @objc func newKeyPair(_ sender: Any?) { replaceKey?() }
}
