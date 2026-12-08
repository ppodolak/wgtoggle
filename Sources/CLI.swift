import Foundation

// `wgtoggle` command line tool. Installed by the Homebrew cask as a wrapper that runs
// `WGToggle.app/Contents/MacOS/WGToggle cli <args>`, so settings and hook approvals are shared with the app.

enum CLI {
    static let usage = """
        usage: wgtoggle <command>

          list                  tunnels and whether they're up
          status [--json] [--strict]  state, interface, IP, traffic, last handshake
                                (--strict: exit 4 if any state is unknown)
          up NAME...            connect tunnels
          down NAME...          disconnect tunnels
          profile NAME          connect exactly the tunnels in a saved profile
          routes [--json]       networks each tunnel sends through the VPN
          conflicts             overlapping routes, default routes, shared DNS domains
          dns                   active split-DNS resolvers (/etc/resolver)
          dns repair [--reset]  clean up resolvers and global DNS left by crashed tunnels or a reboot
                                (--reset: drop a damaged global-DNS backup after checking your DNS settings)
          import FILE [NAME]    add a WireGuard .conf or OpenVPN .ovpn (referenced files are inlined); also a
                                Tunnelblick .tblk, a Viscosity export, a zip or a folder of configs
          import --from-apps    import what Tunnelblick and Viscosity have
          hop NAME [VIA|--clear]  multi-hop: connect NAME through VIA
          keys [on|off]         keep private keys in the Keychain instead of the config files
          killswitch [on|off NAME…]  block a tunnel's networks while it's down (status, apply, disable)
          check NAME [TARGET]   show or set a connectivity check (host:port or http(s) URL); --clear removes it
          health                run every configured check now (exit 1 if one fails, 4 if a state is unknown)
          version               app, wireguard-go and helper versions
          genkey | pubkey       WireGuard keys (pubkey reads a private key on stdin)
          traffic [NAME] [--days N] [--json]   traffic per day (recorded by the app)
          wifi [status] | set NETWORK PROFILE | other PROFILE | clear NETWORK|--other
                                switch profiles by Wi-Fi network
          diagnose              status plus app settings (no keys are printed)

        Exit codes: 0 ok, 1 failed or problems found (profile: previous tunnels restored),
                    2 usage error, 3 profile switch and rollback both failed,
                    4 incomplete (some configs couldn't be checked).
        JSON output has a "version" field; it changes only when fields are removed or renamed.

        Connecting asks for your password unless passwordless mode is on.
        Configs with hooks must be approved in the app first.
        """

    static func run(_ args: [String]) -> Int32 {
        let cmd = args.first ?? "help"
        let rest = Array(args.dropFirst())
        switch cmd {
        case "list":
            // --names / --profiles: plain lists for shell completion (no status lookups, fast)
            if rest.contains("--names") { listTunnels().forEach { print($0.name) }; return 0 }
            if rest.contains("--profiles") { Profiles.all.keys.sorted().forEach { print($0) }; return 0 }
            for t in listTunnels() { print("\(label(t.state))  \(t.name)") }
            return 0
        case "status":
            // --strict: monitoring use, exit 4 when any tunnel's state couldn't be determined.
            // One snapshot feeds both the output and the exit code.
            let tunnels = listTunnels().map { ($0, $0.state) }
            _ = status(json: rest.contains("--json"), snapshot: tunnels)
            return rest.contains("--strict") && tunnels.contains { $0.1 == .unknown } ? 4 : 0
        case "up", "down":
            guard !rest.isEmpty else { fputs("wgtoggle \(cmd): name a tunnel\n", stderr); return 2 }
            return setState(rest, up: cmd == "up")
        case "profile":
            guard let name = rest.first, let members = Profiles.all[name] else {
                fputs("wgtoggle profile: unknown profile. Saved: \(Profiles.all.keys.sorted().joined(separator: ", "))\n", stderr)
                return 2
            }
            let missing = members.filter { m in !listTunnels().contains { $0.name == m } }
            guard missing.isEmpty else { fputs("wgtoggle profile: \(name) uses unknown tunnels: \(missing.joined(separator: ", "))\n", stderr); return 2 }
            return withLock { profileTransition(name, members: members) }
        case "routes":
            let rows = listTunnels().map { t in (t, configText(t).map(tunnelRoutes) ?? []) }
            if rest.contains("--json") {
                return printJSON(["tunnels": rows.map { ["name": $0.0.name, "up": $0.0.isUp, "allowedIPs": $0.1] }])
            }
            print("configured AllowedIPs (what each tunnel routes when up; see `netstat -rn` for the live table)")
            for (t, r) in rows { print("\(t.isUp ? "up  " : "down")  \(t.name.padding(toLength: 16, withPad: " ", startingAt: 0)) \(r.isEmpty ? "(config not readable)" : r.joined(separator: ", "))") }
            return 0
        case "conflicts":
            let tunnels = listTunnels()
            let all = tunnels.compactMap { t in configText(t).map { (name: t.name, conf: $0) } }
            let skipped = tunnels.map(\.name).filter { n in !all.contains { $0.name == n } }
            var found: [String] = []
            for (i, t) in all.enumerated() {
                // Each pair once: compare with later tunnels only; per-tunnel checks run for every tunnel.
                found += conflicts(name: t.name, conf: t.conf, others: Array(all[(i + 1)...]))
            }
            found.forEach { print($0) }
            if !skipped.isEmpty {
                fputs("not checked (config not readable, turn on passwordless mode to inspect root-owned configs): \(skipped.joined(separator: ", "))\n", stderr)
            }
            if found.isEmpty && skipped.isEmpty { print("no conflicts between \(all.count) tunnels") }
            return !found.isEmpty ? 1 : skipped.isEmpty ? 0 : 4
        case "dns" where rest.first == "repair":
            return withLock {
                let reset = rest.contains("--reset")   // after checking DNS settings: drop a damaged global-DNS backup
                Log.info("cli: dns repair\(reset ? " --reset" : "")")
                if Helper.isInstalled && Helper.installedVersion >= (reset ? 15 : 4) {
                    do { print(try Helper.run([reset ? "dns-reset" : "dns-repair"]), terminator: ""); return 0 }
                    catch { fputs("\(error.localizedDescription)\n", stderr); return 1 }
                }
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
                p.arguments = ["/usr/bin/lockf", "-k", "-t", "120", rootLock, "/bin/bash", "-c", reset ? #""$0" wgcore dns-repair --reset"# : #"/bin/bash -c "$1"; "$0" wgcore dns-repair"#,
                               Bundle.main.executablePath ?? CommandLine.arguments[0], SplitDNS.repairScript()]
                do { try p.run() } catch { return 1 }
                p.waitUntilExit()
                return p.terminationStatus == 0 ? 0 : 1
            }
        case "dns":
            let dir = "/etc/resolver"
            let files = ((try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? []).sorted()
            if files.isEmpty { print("no split-DNS resolvers in \(dir)") }
            for f in files {
                let ns = ((try? String(contentsOfFile: "\(dir)/\(f)", encoding: .utf8)) ?? "")
                    .split(separator: "\n").filter { $0.hasPrefix("nameserver") }.map { $0.dropFirst(11) }
                print("\(f.padding(toLength: 24, withPad: " ", startingAt: 0)) \(ns.joined(separator: ", "))")
            }
            return 0
        case "import":
            return importConfig(rest)
        case "traffic":
            // traffic [NAME] [--days N] [--json]
            var days = 7, json = false, name: String?
            var it = rest.makeIterator()
            while let a = it.next() {
                switch a {
                case "--json": json = true
                case "--days": guard let v = it.next().flatMap(Int.init), (1...90).contains(v) else { fputs("wgtoggle traffic: --days 1-90\n", stderr); return 2 }; days = v
                default: name = a
                }
            }
            let store = TrafficHistory.load()
            let names = name.map { [$0] } ?? store.days.keys.sorted()
            if json {
                let out = names.map { n -> [String: Any] in
                    ["name": n, "days": store.series(n, days: days).map { ["date": $0.day, "rxBytes": $0.rx, "txBytes": $0.tx] }]
                }
                print(String(decoding: (try? JSONSerialization.data(withJSONObject: ["tunnels": out], options: [.prettyPrinted, .sortedKeys])) ?? Data(), as: UTF8.self))
                return 0
            }
            if names.isEmpty { print("no traffic recorded yet (the app records it while tunnels are up)"); return 0 }
            for n in names {
                let t = store.total(n, days: days)
                print("\(n): last \(days) days ↓ \(formatBytes(t.rx)) ↑ \(formatBytes(t.tx))")
                for d in store.series(n, days: days) where d.rx + d.tx > 0 { print("  \(d.day)  ↓ \(formatBytes(d.rx))  ↑ \(formatBytes(d.tx))") }
            }
            return 0
        case "wifi":
            // wifi [status] | set NETWORK PROFILE | other PROFILE | ethernet PROFILE | clear NETWORK|--other|--ethernet
            // (PROFILE "-" = disconnect all)
            var r = WiFiProfiles.rules
            switch rest.first ?? "status" {
            case "status":
                if r.isEmpty { print("no Wi-Fi rules") }
                for (k, v) in r.sorted(by: { $0.key < $1.key }) { print("\(WiFiProfiles.label(network: k)) → \(WiFiProfiles.label(profile: v))") }
                return 0
            case "set" where rest.count == 3, "other" where rest.count == 2, "ethernet" where rest.count == 2:
                let net = rest[0] == "set" ? rest[1] : rest[0] == "other" ? WiFiProfiles.other : WiFiProfiles.ethernet
                let p = rest[0] == "set" ? rest[2] : rest[1]
                guard p == WiFiProfiles.disconnect || Profiles.all[p] != nil else { fputs("wgtoggle wifi: no profile named \(p)\n", stderr); return 2 }
                r[net] = p; WiFiProfiles.rules = r
                print("\(WiFiProfiles.label(network: net)) → \(WiFiProfiles.label(profile: p)) (the app switches when you join it)")
                return 0
            case "clear" where rest.count == 2:
                r[rest[1] == "--other" ? WiFiProfiles.other : rest[1] == "--ethernet" ? WiFiProfiles.ethernet : rest[1]] = nil; WiFiProfiles.rules = r
                return 0
            default:
                fputs("usage: wgtoggle wifi [status] | set NETWORK PROFILE | other PROFILE | clear NETWORK|--other\n", stderr); return 2
            }
        case "genkey":
            print(WGKeys.generate()); return 0
        case "pubkey":
            let k = (readLine() ?? "").trimmingCharacters(in: .whitespaces)
            guard let pub = WGKeys.publicKey(k) else { fputs("wgtoggle pubkey: not a WireGuard private key\n", stderr); return 1 }
            print(pub); return 0
        case "hop":
            // hop NAME [VIA | --clear]: connect NAME through VIA (multi-hop)
            let known = Set(listTunnels().map(\.name))
            guard let name = rest.first, known.contains(name) else { fputs("wgtoggle hop: name a tunnel\n", stderr); return 2 }
            if rest.count == 1 { print(Hops.via[name].map { "\(name) connects through \($0)" } ?? "\(name) connects directly"); return 0 }
            var h = Hops.via
            if rest[1] == "--clear" { h[name] = nil }
            else {
                guard known.contains(rest[1]), rest[1] != name else { fputs("wgtoggle hop: no tunnel named \(rest[1])\n", stderr); return 2 }
                var seen: Set<String> = [name], cur: String? = rest[1]
                while let c = cur { if !seen.insert(c).inserted { fputs("wgtoggle hop: that would make a loop\n", stderr); return 2 }; cur = h[c] }
                h[name] = rest[1]
            }
            Hops.via = h
            print(h[name].map { "\(name) connects through \($0)" } ?? "\(name) connects directly")
            return 0
        case "keys":
            // keys [status] | on | off: private keys in the Keychain (user-writable configs only)
            let mine = listTunnels().filter { !$0.path.hasPrefix("/etc/") }
            switch rest.first ?? "status" {
            case "status":
                print("keys in Keychain: \(KeyVault.enabled ? "on" : "off")\(Helper.isInstalled ? " (passwordless mode: configs are root-owned, the Keychain isn't used)" : "")")
                for t in listTunnels() where !t.isOpenVPN || !t.path.hasPrefix("/etc/") { print("  \(t.name): \(KeyVault.storage(t))") }
                return 0
            case "on", "off":
                guard !Helper.isInstalled else {
                    fputs("wgtoggle keys: not available in passwordless mode: configs are root-owned and only root can read them, which already protects the keys\n", stderr)
                    return 1
                }
                let on = rest.first == "on"
                let r = KeyVault.migrate(mine, intoKeychain: on)
                guard r.problems.isEmpty else {
                    r.problems.forEach { fputs("\($0)\n", stderr) }
                    fputs("wgtoggle keys: nothing changed\n", stderr)
                    return 1
                }
                KeyVault.enabled = on
                print("keys in Keychain: \(on ? "on" : "off")\(r.moved.isEmpty ? "" : " (moved: " + r.moved.joined(separator: ", ") + ")")")
                return 0
            default: fputs("usage: wgtoggle keys [status | on | off]\n", stderr); return 2
            }
        case "killswitch":
            // killswitch [status] | on NAME… | off NAME… | apply | disable | mode standard|strict
            //            | allow NET… | disallow NET… | resolver add|remove IP…
            let sub = rest.first ?? "status"
            if sub == "boot" {
                // boot on|off: enforce the kill switch from startup (passwordless mode)
                guard let v = rest.dropFirst().first, ["on", "off", "status"].contains(v) else { fputs("usage: wgtoggle killswitch boot on|off|status\n", stderr); return 2 }
                if v == "status" { print("enforced from startup: \(KillSwitch.bootEnabled ? "yes" : "no")"); return 0 }
                guard Helper.isInstalled && Helper.installedVersion >= 17 else { fputs("wgtoggle killswitch boot: needs passwordless mode (helper v17)\n", stderr); return 1 }
                do { print(try Helper.run(["killswitch-boot", v]), terminator: ""); return 0 } catch { fputs("\(error.localizedDescription)\n", stderr); return 1 }
            }
            if ["mode", "allow", "disallow", "resolver"].contains(sub) {
                let args = Array(rest.dropFirst())
                switch sub {
                case "mode":
                    guard let m = args.first, ["standard", "strict"].contains(m) else { fputs("usage: wgtoggle killswitch mode standard|strict\n", stderr); return 2 }
                    KillSwitch.strict = m == "strict"
                case "allow", "disallow":
                    guard !args.isEmpty, args.allSatisfy({ parseCIDR($0) != nil }) else { fputs("wgtoggle killswitch: give networks like 192.168.50.0/24\n", stderr); return 2 }
                    KillSwitch.exceptions = sub == "allow" ? Array(Set(KillSwitch.exceptions + args)).sorted() : KillSwitch.exceptions.filter { !args.contains($0) }
                default:
                    guard args.count >= 2, ["add", "remove"].contains(args[0]), args.dropFirst().allSatisfy(Hops.isIP) else {
                        fputs("usage: wgtoggle killswitch resolver add|remove IP…\n", stderr); return 2
                    }
                    let ips = Array(args.dropFirst())
                    KillSwitch.resolvers = args[0] == "add" ? Array(Set(KillSwitch.resolvers + ips)).sorted() : KillSwitch.resolvers.filter { !ips.contains($0) }
                }
                print("mode: \(KillSwitch.strict ? "strict" : "standard"); exceptions: \(KillSwitch.exceptions.joined(separator: ", ").isEmpty ? "none" : KillSwitch.exceptions.joined(separator: ", ")); DNS resolvers while down: \(KillSwitch.resolvers.joined(separator: ", ").isEmpty ? "none" : KillSwitch.resolvers.joined(separator: ", "))")
                guard !KillSwitch.tunnels.isEmpty else { return 0 }
                return withLock {
                    do { print(try KillSwitch.apply(asRoot: sudoRoot), terminator: ""); return 0 }
                    catch { fputs("\(error.localizedDescription)\n", stderr); return 1 }
                }
            }
            let names = Array(rest.dropFirst())
            let known = Set(listTunnels().map(\.name))
            if let bad = names.first(where: { !known.contains($0) }) { fputs("wgtoggle killswitch: no tunnel named \(bad)\n", stderr); return 2 }
            switch sub {
            case "status":
                print("protected tunnels: \(KillSwitch.tunnels.sorted().joined(separator: ", ").isEmpty ? "none" : KillSwitch.tunnels.sorted().joined(separator: ", "))")
                for n in KillSwitch.tunnels.sorted() { if let t = listTunnels().first(where: { $0.name == n }) { print("  \(n): \(KillSwitch.kind(t))") } }
                print(KillSwitch.isActive ? "active, rules: \(KillSwitch.activeRules.joined(separator: " "))" : "not active")
                print("mode: \(KillSwitch.strict ? "strict" : "standard")\(KillSwitch.exceptions.isEmpty ? "" : "; exceptions: " + KillSwitch.exceptions.joined(separator: ", "))\(KillSwitch.resolvers.isEmpty ? "" : "; DNS while down: " + KillSwitch.resolvers.joined(separator: ", "))")
                return 0
            case "on":
                KillSwitch.tunnels.formUnion(names)
                if case .failure(let e) = Result(catching: { try KillSwitch.currentTokens() }),
                   e.localizedDescription.hasPrefix("only one full tunnel") {
                    KillSwitch.tunnels.subtract(names)
                    fputs("wgtoggle killswitch: \(e.localizedDescription)\n", stderr); return 1
                }
            case "off": KillSwitch.tunnels.subtract(names)
            case "verify":
                // what pf really enforces: enforced | off | pf-disabled | anchor-not-evaluated | rules-missing | rules-modified
                do {
                    let out = Helper.isInstalled && Helper.installedVersion >= 17
                        ? try Helper.run(["killswitch-status"]) : try sudoRoot(KillSwitch.command(["--status"]))
                    let st = KillSwitch.parseEnforcement(out)
                    print("kill switch: \(st.summary)")
                    return st == .enforced || (st == .off && KillSwitch.tunnels.isEmpty) ? 0 : 1
                } catch { fputs("kill switch: can't check: \(error.localizedDescription)\n", stderr); return 1 }
            case "disable": KillSwitch.tunnels = []
            case "apply": break
            default: fputs("usage: wgtoggle killswitch [status | on NAME… | off NAME… | apply | disable | mode standard|strict | allow NET… | disallow NET… | resolver add|remove IP…]\n", stderr); return 2
            }
            return withLock {
                do { print(try KillSwitch.apply(asRoot: sudoRoot), terminator: ""); return 0 }
                catch { fputs("wgtoggle killswitch: \(error.localizedDescription)\n", stderr); return 1 }
            }
        case "check":
            guard let name = rest.first, listTunnels().contains(where: { $0.name == name }) else {
                fputs("wgtoggle check: name a tunnel\n", stderr); return 2
            }
            if rest.count == 1 { print(ConnectivityCheck.targets[name] ?? "no check for \(name)"); return 0 }
            if rest[1] == "--clear" { ConnectivityCheck.targets[name] = nil; print("check for \(name) removed"); return 0 }
            guard let target = ConnectivityCheck.validate(rest[1]) else { fputs("wgtoggle check: use host:port or an http(s) URL\n", stderr); return 2 }
            ConnectivityCheck.targets[name] = target
            print("\(name): checking \(target)")
            return 0
        case "health":
            let snap = listTunnels().map { ($0, $0.state) }
            var rc: Int32 = snap.contains { $0.1 == .unknown } ? 4 : 0
            let targets = ConnectivityCheck.targets
            if targets.isEmpty { print("no connectivity checks configured (wgtoggle check NAME host:port)") }
            for (t, state) in snap.sorted(by: { $0.0.name < $1.0.name }) {
                guard let target = targets[t.name] else { continue }
                guard state == .up else { print("\(label(state))  \(t.name.padding(toLength: 16, withPad: " ", startingAt: 0)) \(target)  (not up)"); continue }
                let r = ConnectivityCheck.run(target)
                print("\(r.ok ? "ok  " : "FAIL")  \(t.name.padding(toLength: 16, withPad: " ", startingAt: 0)) \(target)  \(r.detail)")
                if !r.ok && rc == 0 { rc = 1 }
            }
            return rc
        case "version":
            print("WGToggle \(Updates.current)")
            if let wgo = Helper.toolsInstalled ? "\(Helper.dir)/wireguard-go" : findBinary("wireguard-go") {
                let p = Process(); let pipe = Pipe()
                p.executableURL = URL(fileURLWithPath: wgo); p.arguments = ["--version"]; p.standardOutput = pipe
                try? p.run(); p.waitUntilExit()
                print(String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
            } else { print("wireguard-go not installed (brew install wireguard-go)") }
            if Helper.toolsInstalled, let p = try? String(contentsOfFile: "\(Helper.dir)/PROVENANCE", encoding: .utf8) {
                print("root tool copies (\(Helper.dir)):"); p.split(separator: "\n").forEach { print("  \($0)") }
            }
            print("passwordless helper: \(Helper.isInstalled ? "v\(Helper.installedVersion)\(Helper.needsUpdate ? " (update available in the app)" : "")" : "not installed")")
            return 0
        case "diagnose":
            print("WGToggle \(Updates.current)  passwordless: \(Helper.isInstalled ? "on" : "off")  config dir: \(preferredConfigDir)")
            print("auto-connect: \(AutoConnect.tunnels.sorted().joined(separator: ", "))  profiles: \(Profiles.all.keys.sorted().joined(separator: ", "))")
            return status(json: false)
        default:
            print(usage)
            return cmd == "help" || cmd == "--help" || cmd == "-h" ? 0 : 2
        }
    }

    static func status(json: Bool, snapshot: [(Tunnel, Tunnel.State)]? = nil) -> Int32 {
        let snap = snapshot ?? listTunnels().map { ($0, $0.state) }
        let tunnels = snap.map(\.0)
        let stateOf = Dictionary(snap.map { ($0.0.name, $0.1) }, uniquingKeysWith: { a, _ in a })
        let stats = HealthMonitor().sample(tunnels: tunnels).stats
        let dnsErr = (try? String(contentsOfFile: GlobalDNS.errorFile, encoding: .utf8)).flatMap { $0.isEmpty ? nil : $0 }
        if json {
            let items: [[String: Any]] = tunnels.map { t in
                let s = stats[t.name]
                let state = stateOf[t.name] ?? .unknown
                var d: [String: Any] = ["name": t.name, "up": state == .up, "state": "\(state)", "path": t.path,
                                        "autoConnect": AutoConnect.tunnels.contains(t.name)]
                if let s {
                    d["interface"] = s.iface ?? NSNull()
                    d["address"] = s.address ?? NSNull()
                    d["rxBytes"] = s.rx
                    d["txBytes"] = s.tx
                    d["lastHandshake"] = s.handshake.map { ISO8601DateFormatter().string(from: $0) } ?? NSNull()
                    d["peers"] = (Helper.cachedStatus()?[t.name]?.peers ?? []).map { p in
                        ["publicKey": p.key, "rxBytes": p.rx, "txBytes": p.tx,
                         "lastHandshake": p.handshake.map { ISO8601DateFormatter().string(from: $0) } as Any? ?? NSNull()] as [String: Any]
                    }
                }
                return d
            }
            return printJSON(["tunnels": items, "dnsError": dnsErr ?? NSNull()])
        }
        for t in tunnels {
            var line = "\(label(stateOf[t.name] ?? .unknown))  \(t.name.padding(toLength: 16, withPad: " ", startingAt: 0))"
            if let s = stats[t.name] {
                line += " \(s.iface ?? "-")  \(s.address ?? "-")  ↓\(formatBytes(s.rx)) ↑\(formatBytes(s.tx))"
                if let h = s.handshake { line += "  handshake \(formatAgo(h))" }
            }
            print(line)
        }
        if let e = dnsErr { print("⚠︎ DNS not as it should be: \(e) (run `wgtoggle dns repair`)") }
        return 0
    }

    static func label(_ s: Tunnel.State) -> String { s == .up ? "up  " : s == .down ? "down" : "?   " }

    /// Up tunnels, or nil plus the names whose state can't be determined.
    static func snapshot() -> (up: Set<String>, unknown: [String]) {
        let t = listTunnels()
        return (Set(t.filter { $0.state == .up }.map(\.name)), t.filter { $0.state == .unknown }.map(\.name))
    }

    /// Profile switch as one transaction (caller holds the lock):
    /// preflight (every state known), change, verify, and on failure roll back and verify the rollback.
    /// Exit: 0 active, 1 failed but previous state restored, 3 rollback failed too, 4 state couldn't be verified.
    static func profileTransition(_ name: String, members: [String]) -> Int32 {
        let pre = snapshot()
        guard pre.unknown.isEmpty else {
            fputs("wgtoggle profile: nothing changed, state of \(pre.unknown.joined(separator: ", ")) is unknown\n", stderr)
            return 4
        }
        let target = Set(members), before = pre.up
        // Stop at the first failed stage: connecting while an old tunnel is still up could clash.
        if apply(before.subtracting(target).sorted(), up: false) == 0 {
            _ = apply(target.subtracting(before).sorted(), up: true)
        }
        let post = snapshot()
        if post.unknown.isEmpty && post.up == target { print("profile \(name) active"); return 0 }
        fputs("wgtoggle profile: switch to \(name) failed (up: \(post.up.sorted().joined(separator: ", "))\(post.unknown.isEmpty ? "" : ", unknown: \(post.unknown.joined(separator: ", "))")), restoring previous tunnels\n", stderr)
        // Only undo what we can see; unknown tunnels are reported, not guessed at.
        _ = apply(post.up.subtracting(before).sorted(), up: false)
        _ = apply(before.subtracting(post.up).subtracting(post.unknown).sorted(), up: true)
        let back = snapshot()
        if !back.unknown.isEmpty {
            fputs("wgtoggle profile: can't verify the rollback, state unknown: \(back.unknown.joined(separator: ", "))\n", stderr)
            return 4
        }
        if back.up == before { fputs("previous tunnels restored\n", stderr); return 1 }
        fputs("wgtoggle profile: rollback incomplete, now up: \(back.up.sorted().joined(separator: ", "))\n", stderr)
        return 3
    }

    /// `import FILE [NAME] [--replace]`: same rules as the app's import, without dialogs. Configs with
    /// hooks or scripts are refused here (they need the app's review dialog).
    static func importConfig(_ args: [String]) -> Int32 {
        let replace = args.contains("--replace")
        let plain = args.filter { $0 != "--replace" }
        // other apps' configs (--from-apps), or a zip, .tblk or folder: each config found, under its own name
        var found: [Migrate.Found]? = nil
        var unpacked: String? = nil
        defer { if let unpacked { try? FileManager.default.removeItem(atPath: unpacked) } }
        if plain.first == "--from-apps" {
            found = Migrate.scan()
            if found!.isEmpty { print("no Tunnelblick or Viscosity configs found (the WireGuard app: Export Tunnels to Zip File, then import the zip)") }
        } else if let f = plain.first, Migrate.expand(f) != nil || ["tblk", "visc"].contains(URL(fileURLWithPath: f).pathExtension.lowercased())
                    || (try? FileManager.default.attributesOfItem(atPath: f)[.type] as? FileAttributeType) == .typeDirectory {
            unpacked = Migrate.expand(f)
            found = Migrate.configs(at: unpacked ?? f)
            if found!.isEmpty { fputs("wgtoggle import: no WireGuard or OpenVPN config in \(f)\n", stderr); return 1 }
        }
        if let found {
            var rc: Int32 = 0
            for c in found { rc = max(rc, importConfig([c.config, found.count == 1 && plain.count > 1 ? plain[1] : c.name] + (replace ? ["--replace"] : []))) }
            return rc
        }
        guard let file = plain.first, let data = FileManager.default.contents(atPath: file), data.count < 256_000 else {
            fputs("wgtoggle import: FILE missing or too big\n", stderr); return 2
        }
        var text = String(decoding: data, as: UTF8.self)
        let url = URL(fileURLWithPath: file)
        let name = plain.count > 1 ? plain[1] : url.deletingPathExtension().lastPathComponent
        guard isValidName(name) else { fputs("wgtoggle import: invalid name \(name) (max 15: letters, digits, _ = + . -)\n", stderr); return 2 }
        let isOVPN = OpenVPN.isConfig(text)
        if isOVPN {
            let r = OpenVPN.inlineFiles(text, baseDir: url.deletingLastPathComponent().path)
            guard r.missing.isEmpty else { fputs("wgtoggle import: files not found: \(r.missing.joined(separator: ", "))\n", stderr); return 1 }
            text = r.conf
            let policy = OpenVPN.policy(text)
            guard policy.refused.isEmpty else { fputs("wgtoggle import: \(OpenVPN.refusal(name, policy).localizedDescription)\n", stderr); return 1 }
        } else if !(text.contains("[Interface]") && text.contains("[Peer]") && !confValues(text, key: "privatekey").isEmpty) {
            fputs("wgtoggle import: not a WireGuard or OpenVPN client config\n", stderr); return 1
        }
        guard rootRunLines(text).isEmpty else {
            fputs("wgtoggle import: \(name) has hooks/scripts that run as root; import it in the app to review them\n", stderr); return 1
        }
        if let t = listTunnels().first(where: { $0.name == name }), !replace || t.isOpenVPN != isOVPN {
            fputs("wgtoggle import: \(name) already exists\(t.isOpenVPN != isOVPN ? " as another kind of tunnel" : " (use --replace)")\n", stderr); return 1
        }
        let brew = FileManager.default.fileExists(atPath: "/opt/homebrew")
        let dir = isOVPN ? (Helper.isInstalled ? OpenVPN.rootConfigDir : OpenVPN.configDirs[brew ? 0 : 1])
                         : (Helper.isInstalled ? Helper.configDir : configDirs[brew ? 0 : 1])
        let dest = "\(dir)/\(name).\(isOVPN ? "ovpn" : "conf")"
        let fm = FileManager.default
        try? fm.createDirectory(atPath: dir, withIntermediateDirectories: true)
        if fm.isWritableFile(atPath: dir) {
            let tmp = "\(dir)/.\(name).\(UUID().uuidString).tmp"
            guard fm.createFile(atPath: tmp, contents: Data(text.utf8), attributes: [.posixPermissions: 0o600]), rename(tmp, dest) == 0 else {
                try? fm.removeItem(atPath: tmp); fputs("wgtoggle import: couldn't write \(dest)\n", stderr); return 1
            }
        } else {
            let tmp = NSTemporaryDirectory() + UUID().uuidString
            fm.createFile(atPath: tmp, contents: Data(text.utf8), attributes: [.posixPermissions: 0o600])
            defer { try? fm.removeItem(atPath: tmp) }
            do { _ = try sudoRoot("/usr/bin/install -m 600 \(shellQuote(tmp)) \(shellQuote(dest))") }
            catch { fputs("wgtoggle import: \(error.localizedDescription)\n", stderr); return 1 }
        }
        Log.info("cli: imported \(name) → \(dest)")
        print("imported \(name) → \(dest)")
        return 0
    }

    /// Every JSON document carries a schema version.
    static func printJSON(_ body: [String: Any]) -> Int32 {
        var doc = body
        doc["version"] = 1
        let data = try! JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        print(String(decoding: data, as: UTF8.self))
        return 0
    }

    static func setState(_ names: [String], up: Bool) -> Int32 { withLock { apply(names, up: up) } }

    /// Runs `body` holding the app/CLI operation lock (waits up to 60 s for the app).
    static func withLock(_ body: () -> Int32) -> Int32 {
        var lock = OpLock.acquire(wait: 0)
        if lock == nil {
            fputs("waiting for another WGToggle operation to finish…\n", stderr)
            lock = OpLock.acquire(wait: 60)
        }
        guard let lock else { fputs("wgtoggle: still busy after 60s, giving up\n", stderr); return 1 }
        defer { OpLock.release(lock) }
        return body()
    }

    /// Connects/disconnects without taking the lock (callers hold it).
    static func apply(_ names: [String], up: Bool) -> Int32 {
        let all = listTunnels()
        var rc: Int32 = 0
        var todo: [Tunnel] = []
        for name in names {
            guard let t = all.first(where: { $0.name == name }) else {
                fputs("wgtoggle: no tunnel named \(name)\n", stderr); rc = 2; continue
            }
            switch (t.state, up) {
            case (.up, true), (.down, false): print("\(name) is already \(up ? "up" : "down")"); continue
            default: break   // includes .unknown: run the command rather than assume
            }
            // Same rule as the app: hooks and scripts run as root, so they must have been approved.
            if let data = FileManager.default.contents(atPath: t.path),
               !rootRunLines(String(decoding: data, as: UTF8.self)).isEmpty, !HookApproval.isApproved(data) {
                fputs("wgtoggle: \(name) has \(t.isOpenVPN ? "up/down scripts" : "PostUp/PreUp hooks") that aren't approved. Connect it once from the app to review them.\n", stderr)
                rc = 1; continue
            }
            todo.append(t)
        }
        guard !todo.isEmpty else { return rc }
        Log.info("cli: \(up ? "up" : "down") \(todo.map(\.name).joined(separator: ", "))")
        if up {
            do { print(try TunnelOps.upAll(todo, asRoot: sudoRoot, ask: cliAsker), terminator: "") }
            catch { fputs("wgtoggle: \(error.localizedDescription)\n", stderr); rc = 1 }
        } else {
            let r = TunnelOps.downAll(todo, asRoot: sudoRoot)
            print(r.out, terminator: "")
            for e in r.errors { fputs("wgtoggle: \(e.localizedDescription)\n", stderr); rc = 1 }
        }
        Helper.invalidateCache()
        return rc
    }

    /// Root shell via sudo in the terminal, under the system-wide lock.
    static func sudoRoot(_ cmd: String) throws -> String {
        let p = Process(), pipe = Pipe()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        p.arguments = ["/usr/bin/lockf", "-k", "-t", "120", rootLock, "/bin/bash", "-c", "export PATH=/usr/bin:/bin:/usr/sbin:/sbin:\(toolsDir() ?? "/nonexistent"); " + cmd]
        p.standardOutput = pipe
        try p.run()
        let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        guard p.terminationStatus == 0 else {
            throw NSError(domain: "WGToggle", code: Int(p.terminationStatus), userInfo: [NSLocalizedDescriptionKey: out.isEmpty ? "root command failed" : out])
        }
        return out
    }

    /// OpenVPN logins for the CLI: environment variables (for scripts), else the Keychain (checked by
    /// OpenVPN.connect), else the terminal. WGTOGGLE_OVPN_USERNAME / _PASSWORD / _OTP / _KEY_PASSPHRASE / _CHALLENGE.
    static let cliAsker: OVPNAsker = { prompt in
        let env = ProcessInfo.processInfo.environment
        func tty(_ label: String, secret: Bool) -> String? {
            var buf = [CChar](repeating: 0, count: 1024)
            // read the answer from the buffer itself: the returned pointer is only valid inside the call
            let ok = buf.withUnsafeMutableBufferPointer { readpassphrase(label, $0.baseAddress, $0.count, secret ? 0 : RPP_ECHO_ON) != nil }
            return ok ? String(cString: buf) : nil
        }
        switch prompt {
        case let .login(tunnel, challenge, echo, retry):
            if !retry, let u = env["WGTOGGLE_OVPN_USERNAME"], let p = env["WGTOGGLE_OVPN_PASSWORD"] {
                return OVPNAnswer(username: u, password: p, response: env["WGTOGGLE_OVPN_OTP"] ?? "")
            }
            if retry && env["WGTOGGLE_OVPN_PASSWORD"] != nil { return nil }   // non-interactive: don't loop on a wrong password
            guard let u = tty("\(tunnel) username: ", secret: false), let p = tty("\(tunnel) password: ", secret: true) else { return nil }
            var a = OVPNAnswer(username: u, password: p)
            if let challenge { guard let r = tty("\(challenge.isEmpty ? "One-time code" : challenge): ", secret: !echo) else { return nil }; a.response = r }
            return a
        case let .keyPassphrase(tunnel, retry):
            if !retry, let k = env["WGTOGGLE_OVPN_KEY_PASSPHRASE"] { return OVPNAnswer(password: k) }
            if retry && env["WGTOGGLE_OVPN_KEY_PASSPHRASE"] != nil { return nil }
            return tty("\(tunnel) private key passphrase: ", secret: true).map { OVPNAnswer(password: $0) }
        case let .dynamicChallenge(_, text, echo):
            if let c = env["WGTOGGLE_OVPN_CHALLENGE"] { return OVPNAnswer(response: c) }
            return tty("\(text): ", secret: !echo).map { OVPNAnswer(response: $0) }
        }
    }

}
