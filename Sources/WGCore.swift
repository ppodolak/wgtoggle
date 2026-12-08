import CryptoKit
import Foundation
import SystemConfiguration

// MARK: - WireGuard without wg-quick
//
// WGToggle's own replacement for wg-quick and `wg`. The only external piece is wireguard-go (the WireGuard
// implementation itself). Runs as root as `WGToggle wgcore up|down|status|monitor` (from the app bundle with a
// password prompt, or from the passwordless helper's root-owned copy). Mirrors wg-quick's macOS behaviour:
// utun via wireguard-go, config over wireguard-go's UAPI socket, addresses, MTU, routes (full tunnels as
// 0/1 + 128/1 with direct routes to the servers, kept up to date by a small monitor), optional global DNS,
// and PreUp/PostUp/PreDown/PostDown hooks with %i/%I.

struct WGConfig {
    struct Peer {
        var publicKey = "", presharedKey: String?, endpoint: String?, allowedIPs: [String] = [], keepalive: Int?
    }
    var privateKey = "", listenPort: Int?, addresses: [String] = [], mtu: Int?, dns: [String] = [], dnsSearch: [String] = []
    var table: String?, preUp: [String] = [], postUp: [String] = [], preDown: [String] = [], postDown: [String] = []
    var peers: [Peer] = []

    /// wg-quick's syntax (keys and sections case-insensitive, `#` comments except in hooks, which are kept
    /// verbatim), but stricter than ignoring things: unknown keys or sections, bad numbers, addresses, ports and
    /// keys are errors with their line number, like `wg setconf` would report them.
    static func parse(_ text: String) throws -> WGConfig {
        var c = WGConfig(), section = "", interfaces = 0
        func fail(_ n: Int, _ why: String) -> NSError { wgErr("line \(n): \(why)") }
        func number(_ v: String, _ range: ClosedRange<Int>, _ n: Int, _ what: String) throws -> Int {
            guard let i = Int(v), range.contains(i) else { throw fail(n, "\(what) must be a number from \(range.lowerBound) to \(range.upperBound)") }
            return i
        }
        func key32(_ v: String, _ n: Int, _ what: String) throws -> String {
            guard Data(base64Encoded: v)?.count == 32 else { throw fail(n, "\(what) isn't a valid key") }
            return v
        }
        for (i, raw) in text.components(separatedBy: "\n").enumerated() {
            let n = i + 1
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            let stripped = (line.components(separatedBy: "#").first ?? "").trimmingCharacters(in: .whitespaces)
            if stripped.isEmpty { continue }
            if stripped.hasPrefix("[") {
                section = stripped.lowercased()
                switch section {
                case "[interface]": interfaces += 1; if interfaces > 1 { throw fail(n, "more than one [Interface]") }
                case "[peer]": c.peers.append(Peer())
                default: throw fail(n, "unknown section \(stripped)")
                }
                continue
            }
            guard let eq = stripped.firstIndex(of: "=") else { throw fail(n, "expected Key = Value") }
            let key = stripped[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
            let value = stripped[stripped.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            let verbatim = line.firstIndex(of: "=").map { line[line.index(after: $0)...].trimmingCharacters(in: .whitespaces) } ?? value
            let list = value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            if section == "[interface]" {
                switch key {
                case "privatekey": c.privateKey = try key32(value, n, "PrivateKey")
                case "listenport": c.listenPort = try number(value, 0...65535, n, "ListenPort")
                case "address":
                    for a in list where parseCIDR(a) == nil { throw fail(n, "Address \(a) isn't an IP address or network") }
                    c.addresses += list
                case "mtu": c.mtu = try number(value, 576...65535, n, "MTU")
                case "dns":
                    for v in list {
                        if parseCIDR(v) != nil && !v.contains("/") { c.dns.append(v) }
                        else if v.range(of: "^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$", options: .regularExpression) != nil { c.dnsSearch.append(v) }
                        else { throw fail(n, "DNS \(v) isn't an IP address or a domain") }
                    }
                case "table":
                    guard ["auto", "main", "off"].contains(value.lowercased()) else { throw fail(n, "Table must be auto, main or off on macOS") }
                    c.table = value.lowercased()
                case "preup": c.preUp.append(verbatim)
                case "postup": c.postUp.append(verbatim)
                case "predown": c.preDown.append(verbatim)
                case "postdown": c.postDown.append(verbatim)
                case "saveconfig": break   // wg-quick option; WGToggle never writes configs back
                case "fwmark":
                    guard ["off", "0"].contains(value.lowercased()) else { throw fail(n, "FwMark isn't supported on macOS") }
                default: throw fail(n, "unknown key \(stripped[..<eq].trimmingCharacters(in: .whitespaces)) in [Interface]")
                }
            } else if section == "[peer]" {
                let i = c.peers.count - 1
                switch key {
                case "publickey": c.peers[i].publicKey = try key32(value, n, "PublicKey")
                case "presharedkey": c.peers[i].presharedKey = try key32(value, n, "PresharedKey")
                case "endpoint":
                    guard let ep = WGCore.splitEndpoint(value), !ep.host.isEmpty, (1...65535).contains(ep.port),
                          !ep.host.contains(where: { $0.isWhitespace }) else { throw fail(n, "Endpoint must be host:port (port 1-65535)") }
                    c.peers[i].endpoint = value
                case "allowedips":
                    for a in list where parseCIDR(a) == nil { throw fail(n, "AllowedIPs \(a) isn't an IP address or network") }
                    c.peers[i].allowedIPs += list
                case "persistentkeepalive":
                    c.peers[i].keepalive = value.lowercased() == "off" ? 0 : try number(value, 0...65535, n, "PersistentKeepalive")
                default: throw fail(n, "unknown key \(stripped[..<eq].trimmingCharacters(in: .whitespaces)) in [Peer]")
                }
            } else {
                throw fail(n, "\(stripped[..<eq].trimmingCharacters(in: .whitespaces)) outside [Interface] or [Peer]")
            }
        }
        guard interfaces == 1 else { throw wgErr("no [Interface] section") }
        guard !c.privateKey.isEmpty else { throw wgErr("PrivateKey missing") }
        for (i, p) in c.peers.enumerated() where p.publicKey.isEmpty { throw wgErr("peer \(i + 1) has no PublicKey") }
        if Set(c.peers.map(\.publicKey)).count != c.peers.count { throw wgErr("the same PublicKey appears in two peers") }
        return c
    }

    /// Every AllowedIPs entry, longest prefix first (like wg-quick).
    var allowedIPs: [String] {
        Array(Set(peers.flatMap(\.allowedIPs))).sorted {
            (parseCIDR($0)?.bits ?? 0, $0) > (parseCIDR($1)?.bits ?? 0, $1)
        }
    }
}

func wgErr(_ s: String) -> NSError { NSError(domain: "WGToggle", code: 1, userInfo: [NSLocalizedDescriptionKey: s]) }

enum WGKeys {
    static func hex(_ base64: String) -> String? {
        guard let d = Data(base64Encoded: base64), d.count == 32 else { return nil }
        return d.map { String(format: "%02x", $0) }.joined()
    }
    static func generate() -> String { Curve25519.KeyAgreement.PrivateKey().rawRepresentation.base64EncodedString() }
    static func publicKey(_ privateBase64: String) -> String? {
        guard let d = Data(base64Encoded: privateBase64), let k = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: d) else { return nil }
        return k.publicKey.rawRepresentation.base64EncodedString()
    }
}

// MARK: Plan (pure; tested)

extension WGConfig {
    /// UAPI "set" message for wireguard-go. `resolve` turns an endpoint host into an address.
    func uapi(resolve: (String) -> String?) throws -> String {
        guard let pk = WGKeys.hex(privateKey) else { throw wgErr("invalid PrivateKey") }
        var out = ["set=1", "private_key=\(pk)", "replace_peers=true"]
        if let lp = listenPort { out.append("listen_port=\(lp)") }
        for p in peers {
            guard let pub = WGKeys.hex(p.publicKey) else { throw wgErr("invalid PublicKey") }
            out.append("public_key=\(pub)")
            if let psk = p.presharedKey {
                guard let h = WGKeys.hex(psk) else { throw wgErr("invalid PresharedKey") }
                out.append("preshared_key=\(h)")
            }
            if let e = p.endpoint {
                guard let ep = WGCore.splitEndpoint(e), let ip = resolve(ep.host) else { throw wgErr("can't resolve endpoint \(e)") }
                out.append("endpoint=\(ip.contains(":") ? "[\(ip)]" : ip):\(ep.port)")
            }
            if let k = p.keepalive { out.append("persistent_keepalive_interval=\(k)") }
            out.append("replace_allowed_ips=true")
            for a in p.allowedIPs { guard parseCIDR(a) != nil else { throw wgErr("invalid AllowedIPs \(a)") }; out.append("allowed_ip=\(a)") }
        }
        return out.joined(separator: "\n") + "\n\n"
    }

    /// Routes to add: full-tunnel /0 entries become two halves (so the original default route stays for
    /// reaching the servers); `fullTunnel` tells whether direct server routes are needed.
    var routes: (routes: [String], full4: Bool, full6: Bool) {
        guard table != "off" else { return ([], false, false) }
        var r: [String] = [], f4 = false, f6 = false
        for a in allowedIPs {
            guard let c = parseCIDR(a) else { continue }
            if c.bits == 0 && table != "main" {
                if c.bytes.count == 4 { f4 = true; r += ["0.0.0.0/1", "128.0.0.0/1"] } else { f6 = true; r += ["::/1", "8000::/1"] }
            } else { r.append(a) }
        }
        return (r, f4, f6)
    }
}

// MARK: Root side

/// Name and start time of a running process (any user's; no root needed), nil if there's none.
func processInfo(_ pid: pid_t) -> (comm: String, started: Date)? {
    guard pid > 1 else { return nil }
    var info = kinfo_proc(), size = MemoryLayout<kinfo_proc>.stride
    var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
    guard sysctl(&mib, 4, &info, &size, nil, 0) == 0, size > 0, Int32(info.kp_proc.p_stat) != SZOMB else { return nil }
    let comm = withUnsafeBytes(of: info.kp_proc.p_comm) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    let tv = info.kp_proc.p_un.__p_starttime
    return (comm, Date(timeIntervalSince1970: TimeInterval(tv.tv_sec) + TimeInterval(tv.tv_usec) / 1_000_000))
}

enum WGCore {
    static let runDir = "/var/run/wgtoggle-wg"        // <name>.name (interface; 0644), <name>.state (what to undo; 0600)
    static let sockDir = "/var/run/wireguard"          // wireguard-go's UAPI sockets: <utun>.sock

    struct State: Codable {
        var iface: String
        var routes: [String] = []           // added by us (verified)
        var endpointRoutes: [String] = []   // server host routes we added (ones that already existed aren't ours)
        var gateway4: String?, gateway6: String?
        var network: String?                // default routes (gateway + interface, both families) when routes were set
        var full4 = false, full6 = false
        var preDown: [String] = [], postDown: [String] = []
        var globalDNS = false               // owns an entry in GlobalDNS
        var wgPID: Int32?, monitorPID: Int32?
        var wgStarted: Date?, wgPath: String?   // wireguard-go's start time and executable, to recognise it later
        var started = Date()
    }

    static func splitEndpoint(_ e: String) -> (host: String, port: Int)? {
        if e.hasPrefix("["), let close = e.firstIndex(of: "]"), let port = Int(e[e.index(after: close)...].dropFirst()) {
            return (String(e[e.index(after: e.startIndex)..<close]), port)
        }
        guard let colon = e.lastIndex(of: ":"), let port = Int(e[e.index(after: colon)...]) else { return nil }
        return (String(e[..<colon]), port)
    }

    static func resolve(_ host: String) -> String? {
        if Hops.isIP(host) { return host }
        var hints = addrinfo(ai_flags: 0, ai_family: AF_UNSPEC, ai_socktype: SOCK_DGRAM, ai_protocol: 0, ai_addrlen: 0, ai_canonname: nil, ai_addr: nil, ai_next: nil)
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let ai = res else { return nil }
        defer { freeaddrinfo(res) }
        var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        guard getnameinfo(ai.pointee.ai_addr, ai.pointee.ai_addrlen, &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 else { return nil }
        return String(cString: buf)
    }

    /// Interface of a tunnel brought up by WGToggle (readable without root), if its socket is alive.
    static func iface(_ name: String) -> String? {
        guard let i = try? String(contentsOfFile: "\(runDir)/\(name).name", encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
              i.range(of: "^utun[0-9]+$", options: .regularExpression) != nil,
              FileManager.default.fileExists(atPath: "\(sockDir)/\(i).sock") else { return nil }
        return i
    }

    /// Runs a program; (exit status, combined output).
    static func exec(_ args: [String]) -> (status: Int32, out: String) {
        let p = Process(), pipe = Pipe()
        p.executableURL = URL(fileURLWithPath: args[0])
        p.arguments = Array(args.dropFirst())
        p.standardOutput = pipe; p.standardError = pipe
        do { try p.run() } catch { return (127, "\(error.localizedDescription)") }
        let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        return (p.terminationStatus, out)
    }

    @discardableResult
    static func run(_ args: [String], allowFail: Bool = false) throws -> String {
        let r = exec(args)
        if r.status != 0 && !allowFail { throw wgErr("\(args.joined(separator: " ")): \(r.out.trimmingCharacters(in: .whitespacesAndNewlines))") }
        return r.out
    }

    static func ifaceExists(_ i: String) -> Bool { exec(["/sbin/ifconfig", i]).status == 0 }

    /// Hooks run like wg-quick's: %i = real interface, %I = tunnel name, each line in its own bash. With
    /// `strict` (PreUp/PostUp) a failing hook aborts the connect, which is then rolled back, as wg-quick does;
    /// append `|| true` to a hook that may fail. PreDown/PostDown failures are reported but teardown continues.
    static func hooks(_ lines: [String], iface: String, name: String, strict: Bool) throws {
        for h in lines {
            let cmd = h.replacingOccurrences(of: "%i", with: iface).replacingOccurrences(of: "%I", with: name)
            print("[#] \(cmd)")
            let r = exec(["/bin/bash", "-c", cmd])
            if !r.out.isEmpty { print(r.out, terminator: r.out.hasSuffix("\n") ? "" : "\n") }
            if r.status != 0 {
                if strict { throw wgErr("hook failed (exit \(r.status)): \(cmd)") }
                print("[!] hook failed (exit \(r.status)), continuing")
            }
        }
    }

    /// Rows of `netstat -nr -f fam`, split into fields.
    static func routeTable(_ fam: String) -> [[String]] {
        let out: String = (try? run(["/usr/sbin/netstat", "-nr", "-f", fam], allowFail: true)) ?? ""
        return out.split(separator: "\n").map { line -> [String] in line.split(separator: " ").map(String.init) }
    }

    /// What the way out looks like: each family's default gateway and the interface it's on. Wi-Fi to Ethernet
    /// with the same router address still changes this.
    static func networkSignature() -> String {
        ["inet", "inet6"].map { fam in
            routeTable(fam).first { $0.count > 3 && $0[0] == "default" && !$0[1].hasPrefix("link#") }.map { "\($0[1])%\($0[3])" } ?? "-"
        }.joined(separator: " ")
    }

    static func defaultGateways() -> (String?, String?) {
        func gw(_ fam: String) -> String? {
            for f in routeTable(fam) where f.count > 1 && f[0] == "default" && !f[1].hasPrefix("link#") { return f[1] }
            return nil
        }
        return (gw("inet"), gw("inet6"))
    }

    /// `route -n get` fields for a network or host.
    static func routeGet(_ target: String, net: Bool) -> [String: String] {
        let v6 = target.contains(":")
        let out = exec(["/sbin/route", "-n", "get"] + (v6 ? ["-inet6"] : []) + (net ? ["-net"] : []) + [target]).out
        var f: [String: String] = [:]
        for l in out.split(separator: "\n") {
            let kv = l.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            if kv.count == 2 { f[kv[0]] = kv[1] }
        }
        return f
    }

    /// The routing table has exactly this network, through `iface`.
    static func routeVerified(_ net: String, iface: String) -> Bool {
        guard let want = parseCIDR(net) else { return false }
        let f = routeGet(net, net: true)
        guard f["interface"] == iface, let dest = f["destination"] else { return false }
        let d = dest == "default" ? (want.bytes.count == 4 ? "0.0.0.0" : "::") : dest
        guard let got = parseCIDR(d), got.bytes.count == want.bytes.count else { return false }
        var bits = want.bytes.count * 8
        if let m = f["mask"] {
            if m == "default" { bits = 0 }
            else if let mb = parseCIDR(m) { bits = mb.bytes.reduce(0) { $0 + $1.nonzeroBitCount } }
        }
        return bits == want.bits && maskedEqual(got.bytes, want.bytes, bits)
    }

    static func maskedEqual(_ a: [UInt8], _ b: [UInt8], _ bits: Int) -> Bool {
        for i in 0..<min(a.count, b.count) {
            let keep = max(0, min(8, bits - i * 8))
            let mask: UInt8 = keep == 0 ? 0 : UInt8(truncatingIfNeeded: 0xFF << (8 - keep))
            if a[i] & mask != b[i] & mask { return false }
        }
        return true
    }

    /// UAPI request/response over wireguard-go's socket. Only a complete reply counts: every line up to the
    /// blank terminator, ending in `errno=0`. A timeout, a cut-off reply or any other errno is an error.
    static func uapi(_ iface: String, _ message: String, socket: String? = nil, timeout: TimeInterval = 5) throws -> String {
        guard let c = ManagementClient(path: socket ?? "\(sockDir)/\(iface).sock", timeout: timeout) else { throw wgErr("can't reach wireguard-go for \(iface)") }
        defer { c.close() }
        guard c.send(String(message.dropLast())) else { throw wgErr("write to wireguard-go failed") }   // message ends with "\n\n"
        var lines: [String] = [], complete = false
        while let l = c.readLine() {
            if l.isEmpty { complete = true; break }
            lines.append(l)
        }
        guard complete, let last = lines.last, last.hasPrefix("errno=") else { throw wgErr("wireguard-go: incomplete reply") }
        guard last == "errno=0" else { throw wgErr("wireguard-go: \(last)") }
        return lines.dropLast().joined(separator: "\n")
    }

    /// Exclusive hold of the system-wide root lock (`lockf` uses the same flock). Used by the background monitor;
    /// everything else gets it from `lockf` around the whole operation. nil = not acquired in time.
    static func withRootLock<T>(timeout: TimeInterval = 30, _ body: () throws -> T) rethrows -> T? {
        let fd = open(rootLock, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        let deadline = Date().addingTimeInterval(timeout)
        while flock(fd, LOCK_EX | LOCK_NB) != 0 {
            if Date() > deadline { return nil }
            Thread.sleep(forTimeInterval: 0.1)
        }
        defer { flock(fd, LOCK_UN) }
        return try body()
    }

    /// Starts wireguard-go in the foreground in its own session (so it survives the terminal or prompt that
    /// started it), with nothing inherited but /dev/null. Returns its PID, which teardown uses if needed.
    static func spawnWireguardGo(_ path: String, nameFile: String) throws -> pid_t {
        var attr: posix_spawnattr_t?, fa: posix_spawn_file_actions_t?
        posix_spawnattr_init(&attr); posix_spawn_file_actions_init(&fa)
        defer { posix_spawnattr_destroy(&attr); posix_spawn_file_actions_destroy(&fa) }
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT))
        posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0)
        posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0)
        posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0)
        let argv = [path, "-f", "utun"], env = ["WG_TUN_NAME_FILE=\(nameFile)", "LOG_LEVEL=error", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"]
        var cArgs = argv.map { strdup($0) } + [nil], cEnv = env.map { strdup($0) } + [nil]
        defer { cArgs.forEach { free($0) }; cEnv.forEach { free($0) } }
        var pid: pid_t = 0
        let rc = posix_spawn(&pid, path, &fa, &attr, &cArgs, &cEnv)
        guard rc == 0 else { throw wgErr("can't start wireguard-go: \(String(cString: strerror(rc)))") }
        return pid
    }

    static func up(config path: String, name: String, wireguardGo: String) throws {
        guard isValidName(name) else { throw wgErr("invalid tunnel name") }
        if iface(name) != nil { throw wgErr("\(name) is already up") }
        if loadState(name) != nil { throw wgErr("\(name) has an unfinished teardown: run `wgtoggle down \(name)` first") }
        let cfg = try WGConfig.parse(try String(contentsOfFile: path, encoding: .utf8))
        try FileManager.default.createDirectory(atPath: runDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
        let nameFile = "\(runDir)/\(name).name"
        try? FileManager.default.removeItem(atPath: nameFile)

        // 1. interface: wireguard-go writes the utun name to WG_TUN_NAME_FILE once it's ready
        let wgPID = try spawnWireguardGo(wireguardGo, nameFile: nameFile)
        let wgStarted = processInfo(wgPID)?.started
        var ifname: String?
        for _ in 0..<50 { if let i = iface(name) { ifname = i; break }; Thread.sleep(forTimeInterval: 0.1) }
        guard let i = ifname else { kill(wgPID, SIGTERM); throw wgErr("wireguard-go didn't create an interface") }
        try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: nameFile)
        // wg-quick's runtime file too: split-DNS hooks already written into configs check it.
        FileManager.default.createFile(atPath: "\(sockDir)/\(name).name", contents: Data((i + "\n").utf8))
        print("[+] Interface for \(name) is \(i)")
        var state = State(iface: i, preDown: cfg.preDown, postDown: cfg.postDown, wgPID: wgPID,
                          wgStarted: wgStarted, wgPath: (wireguardGo as NSString).resolvingSymlinksInPath)
        try saveState(state, name: name)   // from here on, a failure or crash leaves enough to undo it
        do {
            try hooks(cfg.preUp, iface: i, name: name, strict: true)
            // 2. config (complete UAPI reply required)
            _ = try uapi(i, try cfg.uapi(resolve: resolve))
            // 3. addresses, MTU, up
            for a in cfg.addresses {
                if a.contains(":") { try run(["/sbin/ifconfig", i, "inet6", a, "alias"]) }
                else { try run(["/sbin/ifconfig", i, "inet", a, String(a.split(separator: "/")[0]), "alias"]) }
            }
            try run(["/sbin/ifconfig", i, "mtu", String(cfg.mtu ?? autoMTU())])
            try run(["/sbin/ifconfig", i, "up"])
            // 4. routes: every one is required and checked in the routing table afterwards
            let r = cfg.routes
            state.full4 = r.full4; state.full6 = r.full6
            if r.full4 || r.full6 { try setEndpointRoutes(&state, cfg: cfg) }
            for net in r.routes {
                let fam = net.contains(":") ? "-inet6" : "-inet"
                let add = exec(["/sbin/route", "-q", "-n", "add", fam, net, "-interface", i])
                guard routeVerified(net, iface: i) else {
                    throw wgErr("route \(net) via \(i) couldn't be installed\(add.status != 0 ? ": " + add.out.trimmingCharacters(in: .whitespacesAndNewlines) : "") (another tunnel or interface may already route it)")
                }
                state.routes.append(net)
                try saveState(state, name: name)
            }
            // servers of a full tunnel must not be routed into the tunnel itself
            for e in cfg.peers.compactMap(\.endpoint) where r.full4 || r.full6 {
                if let host = splitEndpoint(e)?.host, let ip = resolve(host), (ip.contains(":") ? r.full6 : r.full4),
                   routeGet(ip, net: false)["interface"] == i {
                    throw wgErr("the server \(ip) would be routed through the tunnel itself (no usable default gateway?)")
                }
            }
            // 5. global DNS (only when the config asks for it; WGToggle prefers split DNS). Shared between
            //    tunnels and restorable after a crash or reboot: see GlobalDNS.
            if !cfg.dns.isEmpty {
                try GlobalDNS.take(name: name, iface: i, servers: cfg.dns, search: cfg.dnsSearch)
                state.globalDNS = true
                try saveState(state, name: name)
            }
            state.network = networkSignature()
            // 6. keep server routes (and global DNS) right when the network changes
            if r.full4 || r.full6 || !cfg.dns.isEmpty {
                let m = Process()
                m.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
                m.arguments = ["wgcore", "monitor", name]
                m.standardInput = FileHandle.nullDevice; m.standardOutput = FileHandle.nullDevice; m.standardError = FileHandle.nullDevice
                try? m.run()
                state.monitorPID = m.processIdentifier
                try saveState(state, name: name)
            }
            try hooks(cfg.postUp, iface: i, name: name, strict: true)
        } catch {
            print("[!] \(error.localizedDescription); undoing")
            state.preDown = []   // PreDown/PostDown belong to a tunnel that came up; this one didn't
            state.postDown = []
            do { try teardown(state, name: name) } catch let undo {
                throw wgErr("\(error.localizedDescription); undoing it also failed: \(undo.localizedDescription) (the state is kept: run `wgtoggle down \(name)`)")
            }
            throw error
        }
    }

    /// wg-quick's rule: the default interface's MTU minus 80 (1500 if unknown).
    static func autoMTU() -> Int {
        var defIf: String?
        for f in routeTable("inet") where f.count > 3 && f[0] == "default" { defIf = f[3]; break }
        var mtu = 1500
        if let i = defIf, let ifc = try? run(["/sbin/ifconfig", i], allowFail: true),
           let r = ifc.range(of: "mtu [0-9]+", options: .regularExpression), let v = Int(ifc[r].dropFirst(4)) { mtu = v }
        return mtu - 80
    }

    /// Direct routes to the servers via the current default gateway, so a full tunnel doesn't route itself.
    /// Several tunnels can use the same server: the route is shared (owners recorded in `endpoints.json`) and
    /// removed with its last owner. A gateway change replaces it in place (`route change`), so a failed update
    /// leaves the previous route working. A host route WGToggle didn't add (multi-hop, the user) is left alone.
    static func setEndpointRoutes(_ state: inout State, cfg: WGConfig) throws {
        let (g4, g6) = defaultGateways()
        var owners = EndpointRoutes.load()
        var mine: [String] = []
        for e in cfg.peers.compactMap(\.endpoint) {
            guard let host = splitEndpoint(e)?.host, let ip = resolve(host) else { continue }
            let v6 = ip.contains(":")
            guard v6 ? state.full6 : state.full4 else { continue }
            let fam = v6 ? "-inet6" : "-inet"
            let target = (v6 ? g6 : g4).map { ["-gateway", $0] } ?? [v6 ? "::1" : "127.0.0.1", "-blackhole"]
            let ours = owners[ip] != nil || state.endpointRoutes.contains(ip)
            if ours {
                let ch = exec(["/sbin/route", "-q", "-n", "change", fam, "-host", ip] + target)
                if ch.status != 0, exec(["/sbin/route", "-q", "-n", "add", fam, "-host", ip] + target).status != 0 {
                    throw wgErr("route to server \(ip): \(ch.out.trimmingCharacters(in: .whitespacesAndNewlines))")
                }
            } else {
                let add = exec(["/sbin/route", "-q", "-n", "add", fam, "-host", ip] + target)
                if add.status != 0 {
                    if add.out.contains("File exists") { continue }   // someone else's route: not ours to manage
                    throw wgErr("route to server \(ip): \(add.out.trimmingCharacters(in: .whitespacesAndNewlines))")
                }
            }
            owners[ip, default: []].insert(state.iface)
            mine.append(ip)
        }
        // servers this tunnel no longer uses
        for ip in state.endpointRoutes where !mine.contains(ip) { EndpointRoutes.release(ip, owner: state.iface, in: &owners) }
        state.endpointRoutes = mine
        state.gateway4 = g4; state.gateway6 = g6
        state.network = networkSignature()
        EndpointRoutes.save(owners)
    }

    static func statePath(_ name: String) -> String { "\(runDir)/\(name).state" }

    static func saveState(_ s: State, name: String) throws {
        let d = try JSONEncoder().encode(s)
        let tmp = statePath(name) + ".tmp"
        guard FileManager.default.createFile(atPath: tmp, contents: d, attributes: [.posixPermissions: 0o600]),
              rename(tmp, statePath(name)) == 0 else { throw wgErr("can't write \(statePath(name))") }
    }

    static func loadState(_ name: String) -> State? {
        FileManager.default.contents(atPath: statePath(name)).flatMap { try? JSONDecoder().decode(State.self, from: $0) }
    }

    static func down(name: String) throws {
        guard isValidName(name) else { throw wgErr("invalid tunnel name") }
        if let s = loadState(name) { try teardown(s, name: name); return }
        // No state: started by wg-quick (WGToggle 1.15 and older) or a crashed connect. Clean up by interface.
        // wg-quick itself isn't run: as root, only root-owned tools are.
        let legacyFile = "\(sockDir)/\(name).name"
        let legacy = (try? String(contentsOfFile: legacyFile, encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines)
        let ours = (try? String(contentsOfFile: "\(runDir)/\(name).name", encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let i = ours ?? legacy, i.range(of: "^utun[0-9]+$", options: .regularExpression) != nil else { throw wgErr("\(name) isn't up") }
        if ours == nil { print("[!] \(name) was started by wg-quick: if its config set DNS =, check System Settings → Network → DNS afterwards") }
        try teardown(State(iface: i), name: name)
    }

    /// The PID is still the wireguard-go this tunnel started: same name, same executable, same start time
    /// (to the millisecond), so a reused PID or another tunnel's wireguard-go is never signalled.
    static func isOurWireguardGo(_ pid: Int32, _ s: State) -> Bool {
        guard let p = processInfo(pid), p.comm == "wireguard-go", let started = s.wgStarted,
              abs(p.started.timeIntervalSince(started)) < 0.01 else { return false }
        var buf = [CChar](repeating: 0, count: 4096)
        guard proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 else { return false }
        return s.wgPath == nil || (String(cString: buf) as NSString).resolvingSymlinksInPath == s.wgPath
    }

    /// Undoes everything in `s`. The state file stays until the interface is really gone, so a failed
    /// teardown can be retried; the last step is SIGTERM/SIGKILL to wireguard-go (PID verified).
    static func teardown(_ s: State, name: String) throws {
        var s = s
        try? hooks(s.preDown, iface: s.iface, name: name, strict: false)
        s.preDown = []
        if let pid = s.monitorPID, let p = processInfo(pid), p.started <= s.started.addingTimeInterval(60),
           ["WGToggle", "wgtoggle-root"].contains(p.comm) { kill(pid, SIGTERM) }
        if s.globalDNS {
            do { try GlobalDNS.release(name: name) } catch { print("[!] \(error.localizedDescription)") }
            s.globalDNS = false   // ownership is gone either way; a failed restore is retried by the next release or dns repair
        }
        // every route through the interface (ours and any a hook added), then the server routes we added
        for fam in ["inet", "inet6"] {
            for f in routeTable(fam) where f.count > 3 && f.contains(s.iface) && f[0] != "Destination" {
                _ = exec(["/sbin/route", "-q", "-n", "delete", "-\(fam)", f[0]])
            }
        }
        var owners = EndpointRoutes.load()
        for ep in s.endpointRoutes { EndpointRoutes.release(ep, owner: s.iface, in: &owners) }
        EndpointRoutes.save(owners)
        s.endpointRoutes = []
        // removing the UAPI socket makes wireguard-go close the interface and exit
        try? FileManager.default.removeItem(atPath: "\(sockDir)/\(s.iface).sock")
        func gone(_ seconds: Double) -> Bool {
            var t = 0.0
            while ifaceExists(s.iface) && t < seconds { Thread.sleep(forTimeInterval: 0.1); t += 0.1 }
            return !ifaceExists(s.iface)
        }
        if !gone(3), let pid = s.wgPID, isOurWireguardGo(pid, s) {
            kill(pid, SIGTERM)
            if !gone(2) { kill(pid, SIGKILL); _ = gone(2) }
        }
        guard !ifaceExists(s.iface) else {
            try? saveState(s, name: name)
            throw wgErr("\(name): \(s.iface) is still there after stopping wireguard-go; run down again")
        }
        for f in ["\(runDir)/\(name).name", statePath(name), "\(sockDir)/\(name).name"] { try? FileManager.default.removeItem(atPath: f) }
        try? hooks(s.postDown, iface: s.iface, name: name, strict: false)
    }

    /// Background (root): while the tunnel exists, re-point server routes when the default gateway changes and
    /// re-apply global DNS to the network services (a new Wi-Fi or a docked Ethernet). Holds the root lock while
    /// changing anything, like every other route or DNS change.
    static func monitor(name: String) {
        let p = Process(), pipe = Pipe()
        p.executableURL = URL(fileURLWithPath: "/sbin/route")
        p.arguments = ["-n", "monitor"]
        p.standardOutput = pipe
        try? p.run()
        let h = pipe.fileHandleForReading
        var buffer = Data(), last = Date.distantPast
        while true {
            let chunk = h.availableData
            if chunk.isEmpty { break }
            buffer.append(chunk)
            guard buffer.contains(0x0A), Date().timeIntervalSince(last) > 1 else { continue }
            buffer.removeAll(); last = Date()
            guard let snapshot = loadState(name), ifaceExists(snapshot.iface) else { break }
            guard networkSignature() != snapshot.network else { continue }
            _ = withRootLock {
                guard var s = loadState(name), let path = configPathFor(name),
                      let cfg = try? WGConfig.parse((try? String(contentsOfFile: path, encoding: .utf8)) ?? "") else { return }
                if s.full4 || s.full6 { try? setEndpointRoutes(&s, cfg: cfg) } else { s.network = networkSignature() }
                try? saveState(s, name: name)
                if s.globalDNS { GlobalDNS.reapply() }
            }
        }
        p.terminate()
    }

    static func configPathFor(_ name: String) -> String? {
        configDirs.map { "\($0)/\(name).conf" }.first { FileManager.default.fileExists(atPath: $0) }
    }

    /// Helper status lines (name iface hs rx tx / peer … / end N) from UAPI, for every WGToggle tunnel. A tunnel
    /// whose reply is incomplete or malformed is left out (it then counts as unknown, never as idle).
    static func status() -> String {
        var lines: [String] = [], tunnels = 0
        let names = ((try? FileManager.default.contentsOfDirectory(atPath: runDir)) ?? []).filter { $0.hasSuffix(".name") }.sorted()
        for f in names {
            let name = String(f.dropLast(5))
            guard let i = iface(name), let text = try? uapi(i, "get=1\n\n"), let peers = parsePeers(text) else { continue }
            lines.append("\(name) \(i) \(peers.map(\.hs).max() ?? 0) \(peers.map(\.rx).reduce(0, +)) \(peers.map(\.tx).reduce(0, +))")
            tunnels += 1
            for p in peers { lines.append("peer \(name) \(p.key) \(p.hs) \(p.rx) \(p.tx)") }
        }
        lines.append("end \(tunnels)")
        return lines.joined(separator: "\n")
    }

    /// Peers from a UAPI `get` reply; nil if any field is malformed.
    static func parsePeers(_ text: String) -> [(key: String, hs: Int, rx: UInt64, tx: UInt64)]? {
        var peers: [(key: String, hs: Int, rx: UInt64, tx: UInt64)] = []
        for l in text.split(separator: "\n") {
            let kv = l.split(separator: "=", maxSplits: 1).map(String.init)
            guard kv.count == 2 else { return nil }
            switch kv[0] {
            case "public_key":
                guard kv[1].count == 64, let raw = hexBytes(kv[1]) else { return nil }
                peers.append((Data(raw).base64EncodedString(), 0, 0, 0))
            case "last_handshake_time_sec": guard !peers.isEmpty, let v = Int(kv[1]) else { return nil }; peers[peers.count - 1].hs = v
            case "rx_bytes": guard !peers.isEmpty, let v = UInt64(kv[1]) else { return nil }; peers[peers.count - 1].rx = v
            case "tx_bytes": guard !peers.isEmpty, let v = UInt64(kv[1]) else { return nil }; peers[peers.count - 1].tx = v
            default: break
            }
        }
        return peers
    }

    static func hexBytes(_ s: String) -> [UInt8]? {
        var out: [UInt8] = [], i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2, limitedBy: s.endIndex) ?? s.endIndex
            guard let b = UInt8(s[i..<j], radix: 16), s.distance(from: i, to: j) == 2 else { return nil }
            out.append(b); i = j
        }
        return out
    }

    /// `WGToggle wgcore …` (root only).
    static func main(_ args: [String]) -> Int32 {
        guard geteuid() == 0 else { fputs("wgcore must run as root\n", stderr); return 1 }
        setvbuf(stdout, nil, _IOLBF, 0)
        do {
            switch args.first {
            case "up":
                guard args.count >= 3 else { throw wgErr("usage: wgcore up CONFIG NAME [WIREGUARD-GO]") }
                try up(config: args[1], name: args[2], wireguardGo: args.count > 3 ? args[3] : (findBinary("wireguard-go") ?? "/opt/homebrew/bin/wireguard-go"))
            case "down":
                guard args.count >= 2 else { throw wgErr("usage: wgcore down NAME") }
                try down(name: args[1])
            case "status": print(status())
            case "monitor": if args.count >= 2 { monitor(name: args[1]) }
            case "dns-repair": print(GlobalDNS.repair(reset: args.dropFirst().contains("--reset")))
            default: throw wgErr("usage: wgcore up|down|status|monitor|dns-repair")
            }
            return 0
        } catch {
            fputs("\(error.localizedDescription)\n", stderr)
            return 1
        }
    }
}

/// Owners (tunnel interfaces) of the server host routes WGToggle added; root-only, in the runtime folder (routes
/// don't survive a reboot either).
enum EndpointRoutes {
    static var path: String { WGCore.runDir + "/endpoints.json" }
    static func load() -> [String: Set<String>] {
        FileManager.default.contents(atPath: path).flatMap { try? JSONDecoder().decode([String: Set<String>].self, from: $0) } ?? [:]
    }
    static func save(_ o: [String: Set<String>]) {
        guard let d = try? JSONEncoder().encode(o) else { return }
        FileManager.default.createFile(atPath: path, contents: d, attributes: [.posixPermissions: 0o600])
    }
    /// Drops one owner; the last one out deletes the route.
    static func release(_ ip: String, owner: String, in o: inout [String: Set<String>]) {
        o[ip]?.remove(owner)
        o[ip] = o[ip].flatMap { $0.filter(WGCore.ifaceExists).isEmpty ? nil : $0.filter(WGCore.ifaceExists) }
        if o[ip] == nil { _ = WGCore.exec(["/sbin/route", "-q", "-n", "delete", ip.contains(":") ? "-inet6" : "-inet", "-host", ip]) }
    }
}

// MARK: Global DNS (a config's `DNS =`), shared between tunnels

/// macOS keeps per-service DNS servers and search domains across reboots, so what they were before WGToggle
/// changed them is kept in /var/db (not /var/run). Tunnels that set global DNS are owners in a stack: the
/// newest live owner's settings apply; when the last one goes (or isn't running anymore after a crash or a
/// reboot), the original servers and search domains are put back. Same idea as the split-DNS markers.
/// - A service is only changed once its original settings were read and saved.
/// - Restoring is checked by reading the settings back; the backup file is only removed when every service
///   matches. Otherwise it stays, and the next disconnect or `dns repair` tries again.
/// - A backup file that can't be read (damaged) stops all changes until `dns repair --reset`.
enum GlobalDNS {
    nonisolated(unsafe) static var dir = "/var/db/wgtoggle-globaldns"            // tests use a temp folder
    nonisolated(unsafe) static var networksetup = "/usr/sbin/networksetup"       // tests use a fake
    static var path: String { dir + "/state.json" }

    struct Saved: Codable, Equatable { var servers: [String]; var search: [String]; var name: String? = nil
        static func == (a: Saved, b: Saved) -> Bool { a.servers == b.servers && a.search == b.search }
    }
    struct Owner: Codable { var name: String; var iface: String; var servers: [String]; var search: [String] }
    /// `original` is keyed by the network service's ID (stable when a service is renamed); 1.18/1.19 used names.
    struct Store: Codable { var original: [String: Saved] = [:]; var owners: [Owner] = [] }

    enum Loaded { case missing, ok(Store), damaged }

    static func load() -> Loaded {
        guard FileManager.default.fileExists(atPath: path) else { return .missing }
        guard let d = FileManager.default.contents(atPath: path) else { return .damaged }   // there but unreadable
        return (try? JSONDecoder().decode(Store.self, from: d)).map(Loaded.ok) ?? .damaged
    }

    static let damagedMessage = "the global DNS backup (\(dir)/state.json) is damaged, so WGToggle won't change DNS settings; check System Settings → Network → DNS, then run `wgtoggle dns repair --reset`"

    static func save(_ s: Store) throws {
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let tmp = path + ".tmp"
        guard FileManager.default.createFile(atPath: tmp, contents: try JSONEncoder().encode(s), attributes: [.posixPermissions: 0o600]),
              rename(tmp, path) == 0 else { throw wgErr("can't write \(path)") }
    }

    typealias Service = (id: String, name: String, enabled: Bool)

    /// Every network service, enabled or not, as (stable ID, current name, enabled), from SystemConfiguration
    /// (tests replace it). Only enabled ones get a tunnel's DNS; restoring covers disabled ones too (a service
    /// switched off while connected still holds the tunnel's DNS). Only a service that isn't listed at all was
    /// deleted. nil when they can't be listed: then nothing is changed and no backup is touched.
    nonisolated(unsafe) static var listServices: () -> [Service]? = {
        guard let prefs = SCPreferencesCreate(nil, "WGToggle" as CFString, nil),
              let all = SCNetworkServiceCopyAll(prefs) as? [SCNetworkService], !all.isEmpty else { return nil }
        return all.compactMap { s in
            guard let id = SCNetworkServiceGetServiceID(s) as String?, let n = SCNetworkServiceGetName(s) as String? else { return nil }
            return (id, n, SCNetworkServiceGetEnabled(s))
        }
    }

    static func services() throws -> [Service] {
        guard let s = listServices() else { throw wgErr("macOS didn't list the network services; DNS settings and their backup were left as they are") }
        return s
    }

    /// Current name of a saved service: by ID, or (stores from 1.18/1.19) by name.
    static func name(for key: String, in svcs: [Service]) -> String? {
        svcs.first { $0.id == key }?.name ?? svcs.first { $0.name == key }?.name
    }

    /// One line per value; macOS's "There aren't any …" means none ("Empty", which is also how it's written back).
    static func values(_ flag: String, _ svc: String) -> [String]? {
        let r = WGCore.exec([networksetup, flag, svc])
        guard r.status == 0, !r.out.contains("Error") else { return nil }
        if r.out.contains("There aren't any") { return ["Empty"] }
        let v = r.out.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        return v.isEmpty ? ["Empty"] : v
    }

    static func current(_ svc: String) -> Saved? {
        guard let s = values("-getdnsservers", svc), let d = values("-getsearchdomains", svc) else { return nil }
        return Saved(servers: s, search: d)
    }

    /// Sets and reads back: true only if the service now has exactly these settings.
    @discardableResult
    static func set(_ svc: String, _ v: Saved) -> Bool {
        let servers = v.servers.isEmpty ? ["Empty"] : v.servers, search = v.search.isEmpty ? ["Empty"] : v.search
        guard WGCore.exec([networksetup, "-setdnsservers", svc] + servers).status == 0,
              WGCore.exec([networksetup, "-setsearchdomains", svc] + search).status == 0 else { return false }
        return current(svc) == Saved(servers: servers, search: search)
    }

    /// An owner whose tunnel is still running (tests replace it).
    nonisolated(unsafe) static var isLive: (Owner) -> Bool = { WGCore.iface($0.name) == $0.iface }
    static func live(_ o: Owner) -> Bool { isLive(o) }

    /// Applies the newest live owner to every backed-up service, or restores the originals when none is left.
    /// Throws if a restore didn't take (the backup is kept for the next attempt).
    /// The outcome is also left in `errorFile` (0644) for the app: present = DNS isn't as it should be.
    static func settle(_ st: inout Store) throws {
        do { try settleOnce(&st); try? FileManager.default.removeItem(atPath: errorFile) } catch {
            try? FileManager.default.createDirectory(atPath: (errorFile as NSString).deletingLastPathComponent, withIntermediateDirectories: true,
                                                     attributes: [.posixPermissions: 0o755])
            FileManager.default.createFile(atPath: errorFile, contents: Data(error.localizedDescription.utf8), attributes: [.posixPermissions: 0o644])
            throw error
        }
    }

    nonisolated(unsafe) static var errorFile = WGCore.runDir + "/globaldns.error"   // tests use a temp folder

    private static func settleOnce(_ st: inout Store) throws {
        st.owners.removeAll { !live($0) }
        let svcs = try services()
        guard let top = st.owners.last else {
            var failed: [String] = []
            for (key, saved) in st.original {
                guard let n = name(for: key, in: svcs) else { st.original[key] = nil; continue }   // service deleted
                if set(n, saved) { st.original[key] = nil } else { failed.append(n) }
            }
            guard failed.isEmpty else {
                try save(st)   // only what's left to restore
                throw wgErr("couldn't restore DNS for \(failed.sorted().joined(separator: ", ")); the backup is kept, `wgtoggle dns repair` retries")
            }
            try? FileManager.default.removeItem(atPath: path)
            return
        }
        try backUpNewServices(&st, svcs)
        try save(st)
        // every enabled service gets the tunnel's DNS, or the connect fails (no service may keep other DNS servers)
        let failed = svcs.filter { $0.enabled && !set($0.name, Saved(servers: top.servers, search: top.search)) }.map(\.name).sorted()
        if !failed.isEmpty { throw wgErr("couldn't set the tunnel's DNS for \(failed.joined(separator: ", "))") }
    }

    /// Services seen for the first time get their settings saved. One whose settings can't be read stops the
    /// change: every service must have a backup before any is changed.
    static func backUpNewServices(_ st: inout Store, _ svcs: [Service]) throws {
        var unreadable: [String] = []
        for svc in svcs where svc.enabled && st.original[svc.id] == nil && st.original[svc.name] == nil {
            if var c = current(svc.name) { c.name = svc.name; st.original[svc.id] = c } else { unreadable.append(svc.name) }
        }
        if !unreadable.isEmpty { throw wgErr("can't read the DNS settings of \(unreadable.joined(separator: ", ")), so no DNS was changed") }
    }

    static func take(name: String, iface: String, servers: [String], search: [String]) throws {
        var st: Store
        switch load() {
        case .damaged: throw wgErr(damagedMessage)
        case .missing: st = Store()
        case .ok(let s): st = s
        }
        try backUpNewServices(&st, try services())
        guard !st.original.isEmpty else { throw wgErr("no network service to set DNS on") }
        try save(st)   // originals are on disk before anything changes
        st.owners.removeAll { $0.name == name }
        st.owners.append(Owner(name: name, iface: iface, servers: servers, search: search))
        try settle(&st)
    }

    static func release(name: String) throws {
        guard case .ok(var st) = load() else { return }
        st.owners.removeAll { $0.name == name }
        try settle(&st)
    }

    /// After a network change. A failure is logged and left in `errorFile` (the app shows it) until a later
    /// settle succeeds.
    static func reapply() {
        guard case .ok(var st) = load() else { return }
        do { try settle(&st) } catch { FileHandle.standardError.write(Data("global DNS: \(error.localizedDescription)\n".utf8)) }
    }

    /// After a crash or reboot: drop owners that aren't running and restore when none is left.
    static func repair(reset: Bool = false) -> String {
        switch load() {
        case .missing: return "global DNS: nothing to repair"
        case .damaged:
            guard reset else { return "global DNS: " + damagedMessage }
            try? FileManager.default.removeItem(atPath: path); try? FileManager.default.removeItem(atPath: errorFile)
            return "global DNS: damaged backup removed (DNS settings left as they are)"
        case .ok(var st):
            let before = st.owners.count
            do { try settle(&st) } catch { return "global DNS: \(error.localizedDescription)" }
            if case .ok(let after) = load() { return "global DNS: \(after.owners.count) tunnel(s) still own it (\(before - after.owners.count) stale removed)" }
            return "global DNS: restored the original settings"
        }
    }
}
