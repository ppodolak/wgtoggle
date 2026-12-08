import AppKit
import Network
import QuartzCore
import ServiceManagement

/// Connecting/disconnecting, hook approval, busy animation, health, auto-connect and profiles.
extension AppDelegate {
    @objc func toggle(_ sender: NSMenuItem) {
        guard let path = sender.representedObject as? String,
              let t = listTunnels().first(where: { $0.path == path }) else { return }
        setState([t], up: !t.isUp)
    }

    @objc func allUp() { setState(listTunnels().filter { !$0.isUp }, up: true) }

    @objc func allDown() { setState(listTunnels().filter { $0.isUp }, up: false) }

    func setState(_ tunnels: [Tunnel], up: Bool) {
        // Every config is re-read and hook-checked right before it runs as root.
        let allowed = tunnels.filter { ensureHooksApproved($0) }
        guard !allowed.isEmpty else { return }
        let verb = up ? "up" : "down"
        if up { allowed.forEach { userDisconnected.remove($0.name) } } else { allowed.forEach { userDisconnected.insert($0.name) } }
        allowed.forEach { sharedConfigSuspects.remove($0.name); stuckEpisodes[$0.name] = nil }   // user took over
        Log.info("\(verb): \(allowed.map(\.name).joined(separator: ", "))")
        let names = allowed.map(\.name).joined(separator: ", ")
        let ask = ovpnAsker()
        // Shared with the CLI: helper or admin, Keychain keys, OpenVPN, multi-hop ordering.
        runTask(what: "\(verb) \(names)", status: "\(up ? "Connecting" : "Disconnecting") \(names)…") {
            if up { return try TunnelOps.upAll(allowed, asRoot: { try runAsAdmin($0) }, ask: ask) }
            let r = TunnelOps.downAll(allowed, asRoot: { try runAsAdmin($0) })
            if let e = r.errors.first { throw e }
            return r.out
        }
    }

    /// Returns false if the config can't be read or the user rejects its hooks.
    func ensureHooksApproved(_ t: Tunnel) -> Bool {
        guard let data = FileManager.default.contents(atPath: t.path) else {
            // Root-owned (e.g. /etc/wireguard) — can't inspect, but also not user-writable, so trust it.
            if t.path.hasPrefix("/etc/") { return true }
            Log.error("cannot read \(t.path)")
            Notify.error("Can't read \(t.name)", t.path)
            return false
        }
        let hooks = rootRunLines(String(decoding: data, as: UTF8.self))
        if hooks.isEmpty || HookApproval.isApproved(data) { return true }
        Log.warn("\(t.name) has unapproved hooks (\(hooks.count) lines) — asking user")
        guard approveHooks(name: t.name, hooks: hooks) else {
            Log.warn("user rejected hooks for \(t.name)")
            return false
        }
        HookApproval.approve(data)
        Log.info("user approved hooks for \(t.name) sha256=\(sha256(data).prefix(12))")
        return true
    }

    func approveHooks(name: String, hooks: [String]) -> Bool {
        let a = NSAlert()
        a.alertStyle = .warning
        a.messageText = "\(name) runs commands as root"
        a.informativeText = "This config is new or changed since you last approved it. WGToggle will run these lines with administrator privileges:\n\n"
            + hooks.prefix(12).joined(separator: "\n") + (hooks.count > 12 ? "\n…" : "")
            + "\n\nOnly allow this if you trust where the config came from."
        a.addButton(withTitle: "Cancel")
        a.addButton(withTitle: "Allow")
        NSApp.activate(ignoringOtherApps: true)
        return a.runModal() == .alertSecondButtonReturn
    }

    func run(_ command: String, what: String, status: String? = nil) {
        runTask(what: what, status: status) { try runAsAdmin(command) }
    }

    /// `needsPrompt`: the work may show the admin password dialog. NSAppleScript can only present it
    /// from the main thread (from a background thread it fails with "Authorization failed"), so that
    /// work runs on main; the icon keeps pulsing via Core Animation. Helper (sudo -n) work runs in the background.
    func runTask(what: String, status: String? = nil, needsPrompt: Bool = true, _ work: @escaping () throws -> String) {
        guard busy == nil else { Log.warn("\(what) ignored: busy with \(busy!)"); return }
        guard let lock = OpLock.acquire(wait: 0) else {
            Log.warn("\(what) skipped: a wgtoggle command is running")
            Notify.error("WGToggle is busy", "A wgtoggle command in the terminal is changing tunnels. Try again when it's done.")
            return
        }
        busy = status ?? "Working…"
        startBlink()
        CATransaction.flush()   // commit the pulse animation before main shows the password dialog
        // Always off the main thread: runAsAdmin shows its dialog on main and waits for the root job here,
        // so the menu and icon stay responsive while an install or a connect runs.
        nonisolated(unsafe) let work = work   // runs once, on adminQueue only
        adminQueue.async {
            let failure: String?, cancelled: Bool
            do {
                let out = try work()
                Log.info("\(what) ok", detail: out.trimmingCharacters(in: .whitespacesAndNewlines))
                (failure, cancelled) = (nil, false)
            } catch let e as NSError where e.code == -128 {
                (failure, cancelled) = (nil, true)
            } catch {
                (failure, cancelled) = (error.localizedDescription, false)
            }
            Helper.invalidateCache()
            DispatchQueue.main.async { MainActor.assumeIsolated {
                OpLock.release(lock)
                self.busy = nil
                self.stopBlink()
                if cancelled { Log.info("\(what): admin prompt cancelled") }
                if let failure {
                    Log.error("\(what) failed", detail: failure)
                    Notify.error("\(what) failed", failure)
                }
                self.refreshIcon()
            } }
        }
    }

    /// Pulses the menu bar icon (and steps the shield fill) while a tunnel is connecting/disconnecting.
    func startBlink() {
        statusItem.button?.toolTip = busy
        blinkPhase = 0
        let frames = ["shield", "shield.lefthalf.filled", "checkmark.shield", "shield.lefthalf.filled"]
        blinkTimer?.invalidate()
        blinkTimer = Timer.scheduledTimer(withTimeInterval: 0.35, repeats: true) { [weak self] _ in MainActor.assumeIsolated {
            guard let self, let button = self.statusItem.button else { return }
            self.blinkPhase += 1
            let img = NSImage(systemSymbolName: frames[self.blinkPhase % frames.count], accessibilityDescription: "Connecting")?
                .withSymbolConfiguration(.init(pointSize: 14, weight: .medium))
            img?.isTemplate = true
            button.image = img
        } }
        RunLoop.main.add(blinkTimer!, forMode: .common)   // keep animating while the menu is open
        if let button = statusItem.button {
            button.wantsLayer = true
            let pulse = CABasicAnimation(keyPath: "opacity")
            pulse.fromValue = 1.0
            pulse.toValue = 0.3
            pulse.duration = 0.55
            pulse.autoreverses = true
            pulse.repeatCount = .infinity
            button.layer?.add(pulse, forKey: "pulse")
        }
    }

    func stopBlink() {
        blinkTimer?.invalidate()
        blinkTimer = nil
        statusItem.button?.layer?.removeAnimation(forKey: "pulse")
        statusItem.button?.alphaValue = 1
    }

    func sampleStats() {
        if demoMode { stats = Demo.stats.filter { Demo.up.contains($0.key) }; refreshIcon(); return }
        guard !sampling else { return }
        sampling = true
        let tunnels = listTunnels()
        let health = self.health   // only ever used on statsQueue
        // The app delegate lives as long as the app, so strong captures are fine (and Sendable: it's main-actor).
        statsQueue.async {
            let r = health.sample(tunnels: tunnels)
            let failedChecks = health.newlyFailedChecks
            TrafficHistory.shared.record(up: r.stats.mapValues { (rx: $0.rx, tx: $0.tx) },
                                         down: tunnels.filter { !$0.isUp }.map(\.name))
            DispatchQueue.main.async { MainActor.assumeIsolated {
                self.sampling = false
                self.stats = r.stats
                for name in r.newlyStuck { self.handleStuck(name) }
                for name in failedChecks {
                    let detail = r.stats[name]?.check?.detail ?? ""
                    Log.warn("\(name): connectivity check failed (\(ConnectivityCheck.targets[name] ?? "")): \(detail)")
                    Notify.error("\(name): connectivity check failed", "\(ConnectivityCheck.targets[name] ?? "") isn't reachable through the tunnel: \(detail)")
                }
                for (name, peer) in r.newlyStalePeers {
                    Log.warn("\(name): peer \(peer) gets traffic but no handshake")
                    Notify.error("\(name): a peer isn't responding", "Peer \(peer) gets traffic but hasn't completed a handshake. Other peers of this tunnel still work.")
                }
                self.refreshIcon()
            } }
        }
    }

    func handleStuck(_ name: String) {
        stuckEpisodes[name] = (stuckEpisodes[name] ?? []).filter { Date().timeIntervalSince($0) < 15 * 60 } + [Date()]
        // Stuck → works again → stuck again: the classic sign of one config (one key) used on two devices.
        // Restarting would only pull the connection back here and break the other device, so stop.
        if suspectSharedConfig(episodes: stuckEpisodes[name] ?? []) {
            if sharedConfigSuspects.insert(name).inserted {
                Log.warn("\(name): stuck again shortly after working, likely the same config on another device; auto-restart paused")
                Notify.error("\(name) may be in use on another device",
                             "It keeps losing replies after working. Most likely the same config (same key) is connected on another device; an unstable network or a restarting server can look the same. Use a separate config per device. Auto-restart is paused for this tunnel (menu → Resume Auto-restart).")
            }
            return
        }
        Log.warn("\(name) looks stuck: traffic goes out but nothing comes back")
        Notify.error("\(name) looks stuck", AutoConnect.restartStuck
            ? "Traffic goes out but nothing comes back. Restarting it…"
            : "Traffic goes out but nothing comes back. Is the same config active on another device?")
        guard AutoConnect.restartStuck, let t = listTunnels().first(where: { $0.name == name }), ensureHooksApproved(t) else { return }
        guard let delay = restartDelay(previous: restarts[name] ?? []) else {
            Log.warn("\(name): restarted 3 times in 15 minutes, giving up for now")
            Notify.error("\(name) keeps failing", "Restarted 3 times in 15 minutes. Not trying again for a while; check the server or the log.")
            return
        }
        restarts[name, default: []].append(Date())
        restarts[name] = restarts[name]?.filter { Date().timeIntervalSince($0) < 15 * 60 }   // keep it bounded
        Log.info("\(name): restarting in \(Int(delay))s")
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self] in
            // The user may have disconnected it (or turned auto-restart off) while we waited.
            guard let self, AutoConnect.restartStuck, !self.userDisconnected.contains(name),
                  let current = listTunnels().first(where: { $0.name == name }), current.isUp else {
                Log.info("\(name): scheduled restart cancelled"); return
            }
            self.restart(current)
        }
    }

    @objc func resumeAutoRestart(_ sender: NSMenuItem) {
        guard let name = sender.representedObject as? String else { return }
        sharedConfigSuspects.remove(name); stuckEpisodes[name] = nil
        Log.info("\(name): auto-restart resumed by the user")
    }

    func restart(_ t: Tunnel) {
        let ask = ovpnAsker()
        runTask(what: "restart \(t.name)", status: "Restarting \(t.name)…") {
            _ = TunnelOps.downAll([t], asRoot: { try runAsAdmin($0) })
            return try TunnelOps.upAll([t], asRoot: { try runAsAdmin($0) }, ask: ask)
        }
    }

    /// Auto-connect at launch; after wake and network changes too when passwordless (no surprise prompts).
    func setupAutoConnect() {
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in MainActor.assumeIsolated { self?.autoConnect(reason: "launch") } }
        NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { _ in
            DispatchQueue.main.asyncAfter(deadline: .now() + 5) { MainActor.assumeIsolated { self.autoConnect(reason: "wake") } }
            DispatchQueue.main.asyncAfter(deadline: .now() + 8) { MainActor.assumeIsolated { self.checkKillSwitch(reason: "wake") } }
        }
        Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { [weak self] _ in MainActor.assumeIsolated { self?.checkKillSwitch(reason: "check") } }
        let monitor = NWPathMonitor()
        let wasSatisfied = LockedBox<Bool>()
        monitor.pathUpdateHandler = { path in
            let ok = path.status == .satisfied
            // any connected Ethernet counts (not just the primary path: a full tunnel makes utun primary)
            WiFiProfiles.wired.set(ok && path.availableInterfaces.contains { $0.type == .wiredEthernet })
            if ok && wasSatisfied.get() == false {
                DispatchQueue.main.asyncAfter(deadline: .now() + 3) { MainActor.assumeIsolated { self.autoConnect(reason: "network change") } }
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 6) { MainActor.assumeIsolated { self.checkKillSwitch(reason: "network change") } }
            DispatchQueue.main.asyncAfter(deadline: .now() + 4) { MainActor.assumeIsolated { WiFiWatcher.shared.apply(reason: "network change") } }
            wasSatisfied.set(ok)
        }
        monitor.start(queue: DispatchQueue(label: "wgtoggle.path"))
        pathMonitor = monitor
    }

    /// The kill switch only protects while pf really holds its rules: check, and reload them if pf was disabled,
    /// flushed or the rules no longer match the tunnels' interfaces (passwordless mode only: no prompts).
    func checkKillSwitch(reason: String) {
        guard !KillSwitch.tunnels.isEmpty, busy == nil else { return }
        DispatchQueue.global(qos: .utility).async {
            guard let fixed = KillSwitch.verify() else { return }
            Log.warn("kill switch (\(reason)): \(fixed); rules reloaded")
            DispatchQueue.main.async { Notify.post(title: "Kill switch restored", body: fixed) }
        }
    }

    /// Profiles by Wi-Fi: switch on our own in passwordless mode, otherwise just say which profile fits.
    func setupWiFiProfiles() {
        WiFiWatcher.shared.onSwitch = { [weak self] profile, network in
            guard let self else { return }
            let tunnels = listTunnels(), members = Set(Profiles.all[profile] ?? [])
            guard Set(tunnels.filter(\.isUp).map(\.name)) != members else { return }
            let net = network.map { $0 == WiFiProfiles.ethernet ? "Ethernet" : "Wi-Fi “\($0)”" }
            let what = profile == WiFiProfiles.disconnect ? "all tunnels off" : "profile \(profile)"
            if Helper.isInstalled && self.busy == nil {
                Log.info("\(net ?? "no network"): switching to \(what)")
                self.switchToProfile(profile)
                Notify.post(title: what.prefix(1).uppercased() + what.dropFirst(), body: "Switched for \(net ?? "this network").")
            } else {
                Notify.post(title: "\(net ?? "This network") wants \(what)",
                            body: "Switch in Profiles (switching on its own needs passwordless mode).")
            }
        }
        WiFiWatcher.shared.start()
    }

    @objc func showTraffic() { TrafficWindow.show() }

    @objc func setWiFiRule(_ sender: NSMenuItem) {
        guard let pair = sender.representedObject as? [String], pair.count == 2 else { return }
        var r = WiFiProfiles.rules
        if r[pair[0]] == pair[1] { r[pair[0]] = nil } else { r[pair[0]] = pair[1] }
        WiFiProfiles.rules = r
        Log.info("network profiles: \(WiFiProfiles.label(network: pair[0])) → \(r[pair[0]].map { WiFiProfiles.label(profile: $0) } ?? "no rule")")
        WiFiWatcher.shared.start()
        WiFiWatcher.shared.apply(reason: "rule changed", force: true)
    }

    func autoConnect(reason: String) {
        if reason != "launch" && !Helper.isInstalled { return }
        let want = listTunnels().filter { AutoConnect.tunnels.contains($0.name) && !$0.isUp }
        guard !want.isEmpty, busy == nil else { return }
        Log.info("auto-connect (\(reason)): \(want.map(\.name).joined(separator: ", "))")
        setState(want, up: true)
    }

    @objc func toggleAutoConnect(_ sender: NSMenuItem) {
        guard let n = sender.representedObject as? String else { return }
        if AutoConnect.tunnels.contains(n) { AutoConnect.tunnels.remove(n) } else { AutoConnect.tunnels.insert(n) }
        Log.info("auto-connect \(n): \(AutoConnect.tunnels.contains(n))")
    }

    func toggleAllShortcut() {
        let t = listTunnels()
        if t.contains(where: { $0.isUp }) { allDown() } else { allUp() }
    }

    @objc func activateProfile(_ sender: NSMenuItem) {
        guard let name = sender.representedObject as? String else { return }
        switchToProfile(name)
    }

    func switchToProfile(_ name: String) {
        guard let members = name == WiFiProfiles.disconnect ? [] : Profiles.all[name] else { return }
        let tunnels = listTunnels()
        let down = tunnels.filter { $0.isUp && !members.contains($0.name) }
        let up = tunnels.filter { !$0.isUp && members.contains($0.name) }
        Log.info("profile \(name): up \(up.map(\.name)), down \(down.map(\.name))")
        if !down.isEmpty { setState(down, up: false) }
        if !up.isEmpty {
            // setState is one-at-a-time; queue the "up" half after the "down" half finishes.
            func go() { if busy == nil { setState(up, up: true) } else { DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { go() } } }
            go()
        }
    }

    @objc func saveProfile() {
        let upNames = listTunnels().filter { $0.isUp }.map(\.name)
        guard !upNames.isEmpty else { alert("No tunnels are up", "Connect the tunnels you want in the profile first."); return }
        let a = NSAlert()
        a.messageText = "Save profile"
        a.informativeText = "Tunnels: \(upNames.joined(separator: ", "))"
        let f = NSTextField(frame: NSRect(x: 0, y: 0, width: 220, height: 24))
        f.placeholderString = "e.g. Work"
        a.accessoryView = f
        a.addButton(withTitle: "Save"); a.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        a.window.initialFirstResponder = f
        guard a.runModal() == .alertFirstButtonReturn else { return }
        let name = f.stringValue.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else { return }
        Profiles.all[name] = upNames
        Log.info("profile saved: \(name) = \(upNames)")
    }

    @objc func deleteProfile(_ sender: NSMenuItem) {
        guard let n = sender.representedObject as? String else { return }
        Profiles.all[n] = nil
        Log.info("profile deleted: \(n)")
    }
}

extension AppDelegate {
    @objc func editConnectivityCheck(_ sender: NSMenuItem) {
        guard let name = sender.representedObject as? String else { return }
        let a = NSAlert()
        a.messageText = "Connectivity check for \(name)"
        a.informativeText = "Something inside this VPN that should answer, checked every 30 seconds while the tunnel is up:\n• host:port, e.g. 10.0.0.1:22 (TCP connect)\n• a URL, e.g. https://grafana.corp/healthz (any HTTP response)\n\nLeave empty to turn the check off."
        let f = NSTextField(frame: NSRect(x: 0, y: 0, width: 300, height: 24))
        f.stringValue = ConnectivityCheck.targets[name] ?? ""
        f.placeholderString = "10.0.0.1:22"
        a.accessoryView = f
        a.addButton(withTitle: "Save"); a.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        a.window.initialFirstResponder = f
        guard a.runModal() == .alertFirstButtonReturn else { return }
        let v = f.stringValue.trimmingCharacters(in: .whitespaces)
        if v.isEmpty { ConnectivityCheck.targets[name] = nil; Log.info("\(name): connectivity check off"); return }
        guard let ok = ConnectivityCheck.validate(v) else { alert("Not a valid target", "Use host:port or an http(s) URL."); return }
        ConnectivityCheck.targets[name] = ok
        Log.info("\(name): connectivity check set to \(ok)")
    }
}

extension AppDelegate {
    @objc func toggleKillSwitch(_ sender: NSMenuItem) {
        guard let name = sender.representedObject as? String else { return }
        let before = KillSwitch.tunnels
        if KillSwitch.tunnels.contains(name) { KillSwitch.tunnels.remove(name) } else { KillSwitch.tunnels.insert(name) }
        // a policy that can't be built (two full tunnels) is refused right away, not after a password prompt
        if case .failure(let e) = Result(catching: { try KillSwitch.currentTokens() }), e is KillSwitch.PolicyError,
           e.localizedDescription.hasPrefix("only one full tunnel") {
            KillSwitch.tunnels = before
            alert("Can't protect \(name)", e.localizedDescription)
            return
        }
        reapplyKillSwitch()
    }

    @objc func toggleKillSwitchBoot() {
        let on = !KillSwitch.bootEnabled
        if on && !confirm("Enforce the kill switch from startup?\n\nAfter a restart, protected networks (and, for a full tunnel, the internet) stay blocked until the tunnel connects, even before you log in.", button: "Enforce") { return }
        runTask(what: "kill switch at startup", status: "Updating kill switch…") { try Helper.run(["killswitch-boot", on ? "on" : "off"]) }
    }

    @objc func toggleKillSwitchStrict() {
        KillSwitch.strict.toggle()
        Log.info("kill switch strict mode: \(KillSwitch.strict)")
        if !KillSwitch.tunnels.isEmpty { reapplyKillSwitch() }
    }

    @objc func reapplyKillSwitch() {
        runTask(what: "kill switch", status: "Updating kill switch…") { try KillSwitch.apply(asRoot: { try runAsAdmin($0) }) }
    }
}

extension AppDelegate {
    /// representedObject "tunnel|via" (empty via = direct). Refuses loops.
    @objc func setHop(_ sender: NSMenuItem) {
        guard let pair = (sender.representedObject as? String)?.split(separator: "|", omittingEmptySubsequences: false).map(String.init),
              pair.count == 2 else { return }
        var h = Hops.via
        h[pair[0]] = pair[1].isEmpty ? nil : pair[1]
        var seen: Set<String> = [pair[0]], cur = h[pair[0]]
        while let c = cur {
            guard seen.insert(c).inserted else { alert("That would make a loop", "\(pair[0]) can't connect through a tunnel that connects through it."); return }
            cur = h[c]
        }
        Hops.via = h
        Log.info("multi-hop: \(pair[0]) \(pair[1].isEmpty ? "connects directly" : "connects through \(pair[1])")")
        if listTunnels().first(where: { $0.name == pair[0] })?.isUp == true {
            Notify.post(title: "Multi-hop for \(pair[0]) changed", body: "Reconnect \(pair[0]) to use it.")
        }
    }
}
