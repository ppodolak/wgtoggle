import AppKit
import Network
import QuartzCore
import ServiceManagement

/// Menu bar menu, Dock menu and app menu.
extension AppDelegate {
    func buildMenu(_ target: NSMenu? = nil) {
        let menu = target ?? self.menu
        menu.removeAllItems()

        if findBinary("wireguard-go") == nil && !Helper.toolsInstalled {
            if installing {
                menu.addItem(disabled("Installing wireguard-go…"))
            } else if findBinary("brew") == nil {
                menu.addItem(disabled("wireguard-go not found: Homebrew required"))
                menu.addItem(item("Get Homebrew…", #selector(openBrew)))
            } else {
                if let installError { menu.addItem(disabled("Install failed: \(installError.prefix(60))")) }
                menu.addItem(item("Install wireguard-go", #selector(installToolsAction)))
            }
            menu.addItem(.separator())
        }

        if let busy {
            menu.addItem(disabled(busy))
            for s in OVPNSession.loginsInProgress() {
                let c = item("Cancel \(s.name) Login", #selector(cancelOVPNLogin(_:)))
                c.representedObject = s.path
                menu.addItem(c)
            }
            menu.addItem(.separator())
        }

        let tunnels = listTunnels()
        if tunnels.isEmpty {
            menu.addItem(disabled("No configs in \(preferredConfigDir)"))
        } else {
            menu.addItem(disabled("Tunnels"))
            for t in tunnels {
                let mi = item(t.name, #selector(toggle(_:)))
                mi.state = t.isUp ? .on : .off
                mi.representedObject = t.path
                mi.toolTip = t.path
                mi.isEnabled = (t.isOpenVPN || findBinary("wireguard-go") != nil || Helper.toolsInstalled) && busy == nil
                mi.attributedTitle = tunnelTitle(t)
                menu.addItem(mi)
                // Hold ⌥ to copy the tunnel's IP instead.
                if let addr = stats[t.name]?.address {
                    let alt = item("Copy \(t.name) IP  \(addr)", #selector(copyIP(_:)))
                    alt.representedObject = addr
                    alt.isAlternate = true
                    alt.keyEquivalentModifierMask = .option
                    menu.addItem(alt)
                }
            }
            for name in sharedConfigSuspects.sorted() {
                let mi = item("Resume Auto-restart for \(name)", #selector(resumeAutoRestart(_:)))
                mi.representedObject = name
                menu.addItem(mi)
            }
            if let e = try? String(contentsOfFile: GlobalDNS.errorFile, encoding: .utf8), !e.isEmpty {
                menu.addItem(disabled("⚠︎ DNS not as it should be: \(e) (run `wgtoggle dns repair`)"))
            }
            menu.addItem(.separator())
            menu.addItem(item("Connect All", #selector(allUp)))
            menu.addItem(item("Disconnect All", #selector(allDown)))
            menu.addItem(profilesMenu(tunnels))
        }

        menu.addItem(.separator())
        menu.addItem(item("Import Config Files…", #selector(importConfig)))
        menu.addItem(item("Import from Tunnelblick or Viscosity…", #selector(importFromApps)))
        menu.addItem(item("Add Tunnel (Paste Config)…", #selector(pasteConfig)))
        menu.addItem(item("Import QR Code…", #selector(importQR)))
        if !tunnels.isEmpty {
            menu.addItem(submenu("Edit Tunnel", tunnels.map { t in
                let mi = item(t.name, #selector(editTunnel(_:))); mi.representedObject = t.path; return mi
            }))
            let rm = NSMenuItem(title: "Remove Tunnel", action: nil, keyEquivalent: "")
            let sub = NSMenu()
            for t in tunnels {
                let mi = item(t.name, #selector(removeTunnel(_:)))
                mi.representedObject = t.path
                sub.addItem(mi)
            }
            rm.submenu = sub
            menu.addItem(rm)
        }
        menu.addItem(item("Open Config Directory", #selector(openFolder)))
        menu.addItem(item("Network Inspector…", #selector(showInspector), key: "i"))
        menu.addItem(item("Traffic History…", #selector(showTraffic)))
        menu.addItem(item("Log Explorer…", #selector(showLog), key: "l"))
        menu.addItem(.separator())
        if !tunnels.isEmpty {
            menu.addItem(submenu("Auto-connect", tunnels.map { t in
                let mi = item(t.name, #selector(toggleAutoConnect(_:)))
                mi.representedObject = t.name
                mi.state = AutoConnect.tunnels.contains(t.name) ? .on : .off
                return mi
            }))
        }
        if !tunnels.isEmpty {
            var ks: [NSMenuItem] = [disabled(KillSwitch.isActive ? "On: protected traffic leaves only through its own tunnel"
                                                                  : "Traffic for a tunnel only through that tunnel")]
            ks += tunnels.map { t in
                let mi = item("\(t.name) (\(KillSwitch.kind(t)))", #selector(toggleKillSwitch(_:)))
                mi.representedObject = t.name
                mi.state = KillSwitch.tunnels.contains(t.name) ? .on : .off
                return mi
            }
            if !KillSwitch.tunnels.isEmpty && !KillSwitch.isActive { ks.append(item("Turn On Again (off since restart)", #selector(reapplyKillSwitch))) }
            ks.append(.separator())
            if Helper.isInstalled {
                let boot = item("Enforce from Startup", #selector(toggleKillSwitchBoot))
                boot.state = KillSwitch.bootEnabled ? .on : .off
                ks.append(boot)
            }
            let strictItem = item("Strict: Block the Local Network Too", #selector(toggleKillSwitchStrict))
            strictItem.state = KillSwitch.strict ? .on : .off
            ks.append(strictItem)
            if !KillSwitch.exceptions.isEmpty || !KillSwitch.resolvers.isEmpty {
                ks.append(disabled("Exceptions: \((KillSwitch.exceptions + KillSwitch.resolvers.map { "DNS " + $0 }).joined(separator: ", "))"))
            }
            let st = KillSwitch.lastState.get() ?? .unknown
            if KillSwitch.isActive && st != .enforced && st != .unknown { ks.insert(disabled("⚠︎ \(st.summary)"), at: 1) }
            if let pe = KillSwitch.lastPolicyError.get() { ks.insert(disabled("⚠︎ rules not updated: \(pe)"), at: 1) }
            menu.addItem(submenu(!KillSwitch.isActive ? "Kill Switch"
                                 : (st == .enforced || st == .unknown ? "Kill Switch (on)" : "Kill Switch (⚠︎ not enforced)"), ks))
            if tunnels.count > 1 {
                let hops = Hops.via
                menu.addItem(submenu("Multi-hop", tunnels.map { t in
                    let options = [item("Direct", #selector(setHop(_:)))] + tunnels.filter { $0.name != t.name }.map { v in
                        item("Through \(v.name)", #selector(setHop(_:)))
                    }
                    for (i, o) in options.enumerated() {
                        let via = i == 0 ? "" : tunnels.filter { $0.name != t.name }[i - 1].name
                        o.representedObject = "\(t.name)|\(via)"
                        o.state = (hops[t.name] ?? "") == via ? .on : .off
                    }
                    let mi = submenu(hops[t.name].map { "\(t.name) → through \($0)" } ?? t.name, options)
                    return mi
                }))
            }
            menu.addItem(submenu("Connectivity Check", tunnels.map { t in
                let target = ConnectivityCheck.targets[t.name]
                let mi = item(target.map { "\(t.name): \($0)…" } ?? "\(t.name)…", #selector(editConnectivityCheck(_:)))
                mi.representedObject = t.name
                mi.state = target == nil ? .off : .on
                return mi
            }))
        }
        menu.addItem(settingsMenu())
        if let u = availableUpdate {
            menu.addItem(item("Update Available: v\(u.version)…", #selector(openUpdate)))
        } else {
            menu.addItem(item("Check for Updates…", #selector(checkForUpdatesManual)))
        }
        menu.addItem(.separator())
        menu.addItem(item("About WGToggle", #selector(showAbout)))
        menu.addItem(item("Buy Me a Coffee…", #selector(openDonate)))
        menu.addItem(item("Quit", #selector(quit), key: "q"))
    }

    // Dock icon click → Log Explorer; right-click → same menu as the menu bar icon.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if !hasVisibleWindows { MainActor.assumeIsolated { LogExplorer.show() } }
        return true
    }

    func applicationDockMenu(_ sender: NSApplication) -> NSMenu? {
        let m = NSMenu()
        buildMenu(m)
        // The Dock adds its own Quit / Options; drop ours to avoid duplicates.
        if let q = m.items.last, q.action == #selector(quit) {
            m.removeItem(q)
            if m.items.last?.isSeparatorItem == true { m.removeItem(at: m.items.count - 1) }
        }
        return m
    }

    /// App + Edit + Window menus: shown in the menu bar when the app is in the Dock, and they make
    /// ⌘C/⌘V/⌘A/⌘W work in the Log Explorer either way.
    func installMainMenu() {
        let main = NSMenu()
        let appItem = NSMenuItem(); main.addItem(appItem)
        let appMenu = NSMenu()
        appMenu.addItem(item("About WGToggle", #selector(showAbout)))
        appMenu.addItem(.separator())
        appMenu.addItem(item("Log Explorer…", #selector(showLog), key: "l"))
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Hide WGToggle", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(withTitle: "Quit WGToggle", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu

        let editItem = NSMenuItem(); main.addItem(editItem)
        let edit = NSMenu(title: "Edit")
        edit.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        edit.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "Z")
        edit.addItem(.separator())
        edit.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = edit

        let winItem = NSMenuItem(); main.addItem(winItem)
        let win = NSMenu(title: "Window")
        win.addItem(withTitle: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        win.addItem(withTitle: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        winItem.submenu = win
        NSApp.windowsMenu = win

        NSApp.mainMenu = main
    }

    func tunnelTitle(_ t: Tunnel) -> NSAttributedString {
        let s = NSMutableAttributedString(string: t.name, attributes: [.font: NSFont.menuFont(ofSize: 0)])
        if t.isOpenVPN {
            s.append(NSAttributedString(string: "  OpenVPN", attributes: [.font: NSFont.menuFont(ofSize: NSFont.smallSystemFontSize),
                                                                         .foregroundColor: NSColor.tertiaryLabelColor]))
        }
        if t.state == .unknown {
            s.append(NSAttributedString(string: "\nstatus unknown: config not readable", attributes: [
                .font: NSFont.menuFont(ofSize: NSFont.smallSystemFontSize), .foregroundColor: NSColor.secondaryLabelColor]))
            return s
        }
        guard t.isUp, let st = stats[t.name] else { return s }
        var parts: [String] = []
        if sharedConfigSuspects.contains(t.name) { parts.append("⚠︎ may be in use on another device, auto-restart paused") }
        else if st.stuck { parts.append("⚠︎ stuck: no replies") }
        if !st.stalePeers.isEmpty { parts.append("⚠︎ peer \(st.stalePeers.joined(separator: ", ")) not responding") }
        if let o = st.ovpnState, o != "CONNECTED" { parts.append(o.lowercased().replacingOccurrences(of: "_", with: " ") + "…") }
        if let c = st.check { parts.append(c.ok ? "✓ check ok" : "⚠︎ check failed") }
        if let h = st.handshake { parts.append("handshake \(formatAgo(h))") }
        if st.iface != nil { parts.append("↓\(formatBytes(st.rx)) ↑\(formatBytes(st.tx))") }
        if let a = st.address { parts.append(a) }
        guard !parts.isEmpty else { return s }
        s.append(NSAttributedString(string: "\n" + parts.joined(separator: " · "), attributes: [
            .font: NSFont.menuFont(ofSize: NSFont.smallSystemFontSize),
            .foregroundColor: st.stuck || !st.stalePeers.isEmpty || sharedConfigSuspects.contains(t.name) || st.check?.ok == false
                ? NSColor.systemOrange : NSColor.secondaryLabelColor,
        ]))
        return s
    }

    @objc func copyIP(_ sender: NSMenuItem) {
        guard let a = sender.representedObject as? String else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(a, forType: .string)
    }

    func settingsMenu() -> NSMenuItem {
        func toggle(_ title: String, _ on: Bool, _ sel: Selector) -> NSMenuItem {
            let mi = item(title, sel); mi.state = on ? .on : .off; return mi
        }
        return submenu("Settings", [
            Helper.needsUpdate ? item("Update Passwordless Helper…", #selector(updateHelper))
                : toggle("Passwordless Mode", Helper.isInstalled, #selector(togglePasswordless)),
            toggle("Use Root-Owned VPN Tools", Helper.toolsInstalled, #selector(toggleTrustedTools)),
            toggle("Keep Private Keys in Keychain", KeyVault.enabled && !Helper.isInstalled, #selector(toggleKeysInKeychain)),
            toggle("Restart Stuck Tunnels Automatically", AutoConnect.restartStuck, #selector(toggleAutoRestart)),
            .separator(),
            toggle("Global Shortcut \(HotKey.label) (Toggle All)", HotKey.enabled, #selector(toggleHotKey)),
            toggle("Notifications", Notify.enabled, #selector(toggleNotifications)),
            toggle("Show in Dock", Dock.visible, #selector(toggleDock)),
            toggle("Launch at Login", SMAppService.mainApp.status == .enabled, #selector(toggleLogin)),
            toggle("Check for Updates Automatically", Updates.auto, #selector(toggleUpdates)),
        ])
    }

    func profilesMenu(_ tunnels: [Tunnel]) -> NSMenuItem {
        let profiles = Profiles.all
        let upNames = Set(tunnels.filter { $0.isUp }.map(\.name))
        var items: [NSMenuItem] = profiles.keys.sorted().map { name in
            let members = profiles[name] ?? []
            let mi = item("\(name)  (\(members.joined(separator: ", ")))", #selector(activateProfile(_:)))
            mi.representedObject = name
            mi.state = Set(members) == upNames && !upNames.isEmpty ? .on : .off
            return mi
        }
        if !items.isEmpty { items.append(.separator()) }
        items.append(item("Save Current as Profile…", #selector(saveProfile)))
        if !profiles.isEmpty {
            // Profiles by Wi-Fi: this network's rule, the "other networks" rule, and the list of rules
            let rules = WiFiProfiles.rules
            func ruleMenu(_ title: String, _ net: String) -> NSMenuItem {
                submenu(title, (profiles.keys.sorted() + [WiFiProfiles.disconnect]).map { p in
                    let mi = item(p == WiFiProfiles.disconnect ? "Disconnect All" : p, #selector(setWiFiRule(_:))); mi.representedObject = [net, p]
                    mi.state = rules[net] == p ? .on : .off
                    return mi
                })
            }
            var wifi: [NSMenuItem] = []
            if let ssid = WiFiProfiles.currentSSID() { wifi.append(ruleMenu("On “\(ssid)”", ssid)) }
            else if rules.isEmpty || !WiFiProfiles.hasLocationAccess {
                wifi.append(disabled(rules.isEmpty ? "Join a Wi-Fi network to add a rule" : "Needs Location access (System Settings → Privacy)"))
            }
            wifi.append(ruleMenu("On Ethernet", WiFiProfiles.ethernet))
            wifi.append(ruleMenu("On Other Networks", WiFiProfiles.other))
            let named = rules.keys.filter { $0 != WiFiProfiles.other && $0 != WiFiProfiles.ethernet }.sorted()
            if !named.isEmpty {
                wifi.append(.separator())
                wifi += named.map { n in
                    let mi = item("“\(n)” → \(WiFiProfiles.label(profile: rules[n] ?? "")) (click to remove)", #selector(setWiFiRule(_:)))
                    mi.representedObject = [n, rules[n] ?? ""]
                    return mi
                }
            }
            items.append(submenu("Switch by Network", wifi))
        }
        if !profiles.isEmpty {
            items.append(submenu("Delete Profile", profiles.keys.sorted().map { n in
                let mi = item(n, #selector(deleteProfile(_:))); mi.representedObject = n; return mi
            }))
        }
        return submenu("Profiles", items)
    }
}
