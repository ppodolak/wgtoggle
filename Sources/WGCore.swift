import CryptoKit
import Foundation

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

    /// wg-quick's parser semantics: keys case-insensitive, `#` starts a comment (except in hooks, kept verbatim).
    static func parse(_ text: String) throws -> WGConfig {
        var c = WGConfig(), section = ""
        for raw in text.components(separatedBy: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            let stripped = (line.components(separatedBy: "#").first ?? "").trimmingCharacters(in: .whitespaces)
            if stripped.hasPrefix("[") { section = stripped.lowercased(); if section == "[peer]" { c.peers.append(Peer()) }; continue }
            guard let eq = stripped.firstIndex(of: "=") else { continue }
            let key = stripped[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
            let value = stripped[stripped.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            let verbatim = line.firstIndex(of: "=").map { line[line.index(after: $0)...].trimmingCharacters(in: .whitespaces) } ?? value
            let list = value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            if section == "[interface]" {
                switch key {
                case "privatekey": c.privateKey = value
                case "listenport": c.listenPort = Int(value)
                case "address": c.addresses += list
                case "mtu": c.mtu = Int(value)
                case "dns": for v in list { if v.range(of: #"^[0-9.]+$|:"#, options: .regularExpression) != nil { c.dns.append(v) } else { c.dnsSearch.append(v) } }
                case "table": c.table = value.lowercased()
                case "preup": c.preUp.append(verbatim)
                case "postup": c.postUp.append(verbatim)
                case "predown": c.preDown.append(verbatim)
                case "postdown": c.postDown.append(verbatim)
                default: break
                }
            } else if section == "[peer]", !c.peers.isEmpty {
                let i = c.peers.count - 1
                switch key {
                case "publickey": c.peers[i].publicKey = value
                case "presharedkey": c.peers[i].presharedKey = value
                case "endpoint": c.peers[i].endpoint = value
                case "allowedips": c.peers[i].allowedIPs += list
                case "persistentkeepalive": c.peers[i].keepalive = value.lowercased() == "off" ? 0 : Int(value)
                default: break
                }
            }
        }
        guard Data(base64Encoded: c.privateKey)?.count == 32 else { throw wgErr("PrivateKey missing or invalid") }
        for p in c.peers where Data(base64Encoded: p.publicKey)?.count != 32 { throw wgErr("a peer has a missing or invalid PublicKey") }
        if let t = c.table, !["auto", "main", "off"].contains(t) { throw wgErr("Table must be auto, main or off on macOS") }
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

enum WGCore {
    static let runDir = "/var/run/wgtoggle-wg"        // <name>.name (interface), <name>.state (what to undo); 0644
    static let sockDir = "/var/run/wireguard"          // wireguard-go's UAPI sockets: <utun>.sock

    struct State: Codable {
        var iface: String, routes: [String], endpointRoutes: [String], gateway4: String?, gateway6: String?
        var full4: Bool, full6: Bool, preDown: [String], postDown: [String], dnsServices: [String: [String]], monitorPID: Int32?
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

    @discardableResult
    static func run(_ args: [String], allowFail: Bool = false) throws -> String {
        let p = Process(), pipe = Pipe()
        p.executableURL = URL(fileURLWithPath: args[0])
        p.arguments = Array(args.dropFirst())
        p.standardOutput = pipe; p.standardError = pipe
        try p.run()
        let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        if p.terminationStatus != 0 && !allowFail { throw wgErr("\(args.joined(separator: " ")): \(out)") }
        return out
    }

    /// Hooks run like wg-quick's: %i = real interface, %I = tunnel name, each line in its own bash.
    static func hooks(_ lines: [String], iface: String, name: String) {
        for h in lines {
            let cmd = h.replacingOccurrences(of: "%i", with: iface).replacingOccurrences(of: "%I", with: name)
            print("[#] \(cmd)")
            _ = try? run(["/bin/bash", "-c", cmd], allowFail: true)
        }
    }

    /// Rows of `netstat -nr -f fam`, split into fields.
    static func routeTable(_ fam: String) -> [[String]] {
        let out: String = (try? run(["/usr/sbin/netstat", "-nr", "-f", fam], allowFail: true)) ?? ""
        return out.split(separator: "\n").map { line -> [String] in line.split(separator: " ").map(String.init) }
    }

    static func defaultGateways() -> (String?, String?) {
        func gw(_ fam: String) -> String? {
            for f in routeTable(fam) where f.count > 1 && f[0] == "default" && !f[1].hasPrefix("link#") { return f[1] }
            return nil
        }
        return (gw("inet"), gw("inet6"))
    }

    /// UAPI request/response over wireguard-go's socket.
    static func uapi(_ iface: String, _ message: String) throws -> String {
        guard let c = ManagementClient(path: "\(sockDir)/\(iface).sock", timeout: 5) else { throw wgErr("can't reach wireguard-go for \(iface)") }
        defer { c.close() }
        guard c.send(String(message.dropLast())) else { throw wgErr("write to wireguard-go failed") }   // message ends with "\n\n"
        var lines: [String] = []
        while let l = c.readLine() { if l.isEmpty { break }; lines.append(l) }
        if let e = lines.first(where: { $0.hasPrefix("errno=") }), e != "errno=0" { throw wgErr("wireguard-go: \(e)") }
        return lines.joined(separator: "\n")
    }

    static func up(config path: String, name: String, wireguardGo: String) throws {
        guard isValidName(name) else { throw wgErr("invalid tunnel name") }
        if iface(name) != nil { throw wgErr("\(name) is already up") }
        let cfg = try WGConfig.parse(try String(contentsOfFile: path, encoding: .utf8))
        try FileManager.default.createDirectory(atPath: runDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
        let nameFile = "\(runDir)/\(name).name"
        try? FileManager.default.removeItem(atPath: nameFile)

        // 1. interface (wireguard-go daemonizes and writes the utun name to WG_TUN_NAME_FILE)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: wireguardGo)
        p.arguments = ["utun"]
        p.environment = ["WG_TUN_NAME_FILE": nameFile, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        try p.run(); p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw wgErr("wireguard-go failed to start") }
        var ifname: String?
        for _ in 0..<50 { if let i = iface(name) { ifname = i; break }; Thread.sleep(forTimeInterval: 0.1) }
        guard let i = ifname else { throw wgErr("wireguard-go didn't create an interface") }
        try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: nameFile)
        // wg-quick's runtime file too: split-DNS hooks already written into configs check it.
        FileManager.default.createFile(atPath: "\(sockDir)/\(name).name", contents: Data((i + "\n").utf8))
        print("[+] Interface for \(name) is \(i)")
        var state = State(iface: i, routes: [], endpointRoutes: [], gateway4: nil, gateway6: nil, full4: false, full6: false,
                          preDown: cfg.preDown, postDown: cfg.postDown, dnsServices: [:], monitorPID: nil)
        do {
            hooks(cfg.preUp, iface: i, name: name)
            // 2. config
            _ = try uapi(i, try cfg.uapi(resolve: resolve))
            // 3. addresses, MTU, up
            for a in cfg.addresses {
                if a.contains(":") { try run(["/sbin/ifconfig", i, "inet6", a, "alias"]) }
                else { try run(["/sbin/ifconfig", i, "inet", a, String(a.split(separator: "/")[0]), "alias"]) }
            }
            try run(["/sbin/ifconfig", i, "mtu", String(cfg.mtu ?? autoMTU())])
            try run(["/sbin/ifconfig", i, "up"])
            // 4. routes
            let r = cfg.routes
            for net in r.routes {
                let fam = net.contains(":") ? "-inet6" : "-inet"
                try run(["/sbin/route", "-q", "-n", "add", fam, net, "-interface", i], allowFail: true)
                state.routes.append(net)
            }
            state.full4 = r.full4; state.full6 = r.full6
            if r.full4 || r.full6 { try setEndpointRoutes(&state, cfg: cfg) }
            // 5. global DNS (only when the config asks for it; WGToggle prefers split DNS)
            if !cfg.dns.isEmpty { state.dnsServices = setDNS(cfg.dns, search: cfg.dnsSearch) }
            try saveState(state, name: name)
            // 6. keep server routes right when the network changes (full tunnels only)
            if r.full4 || r.full6 || !cfg.dns.isEmpty {
                let m = Process()
                m.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
                m.arguments = ["wgcore", "monitor", name]
                m.standardOutput = FileHandle.nullDevice; m.standardError = FileHandle.nullDevice
                try? m.run()
                state.monitorPID = m.processIdentifier
                try saveState(state, name: name)
            }
            hooks(cfg.postUp, iface: i, name: name)
        } catch {
            teardown(state, name: name)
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
    static func setEndpointRoutes(_ state: inout State, cfg: WGConfig) throws {
        let (g4, g6) = defaultGateways()
        for ep in state.endpointRoutes { _ = try? run(["/sbin/route", "-q", "-n", "delete", ep.contains(":") ? "-inet6" : "-inet", ep], allowFail: true) }
        state.endpointRoutes = []
        for e in cfg.peers.compactMap(\.endpoint) {
            guard let host = splitEndpoint(e)?.host, let ip = resolve(host) else { continue }
            let v6 = ip.contains(":")
            guard v6 ? state.full6 : state.full4 else { continue }
            if let g = v6 ? g6 : g4 {
                _ = try? run(["/sbin/route", "-q", "-n", "add", v6 ? "-inet6" : "-inet", ip, "-gateway", g], allowFail: true)
            } else {   // no way out: blackhole rather than loop through ourselves
                _ = try? run(["/sbin/route", "-q", "-n", "add", v6 ? "-inet6" : "-inet", ip, v6 ? "::1" : "127.0.0.1", "-blackhole"], allowFail: true)
            }
            state.endpointRoutes.append(ip)
        }
        state.gateway4 = g4; state.gateway6 = g6
    }

    static func setDNS(_ servers: [String], search: [String]) -> [String: [String]] {
        var saved: [String: [String]] = [:]
        let services = ((try? run(["/usr/sbin/networksetup", "-listallnetworkservices"], allowFail: true)) ?? "")
            .split(separator: "\n").dropFirst().map { String($0.hasPrefix("*") ? $0.dropFirst() : $0) }
        for s in services {
            let cur = ((try? run(["/usr/sbin/networksetup", "-getdnsservers", s], allowFail: true)) ?? "")
            saved[s] = cur.contains(" ") ? ["Empty"] : cur.split(separator: "\n").map(String.init)
            _ = try? run(["/usr/sbin/networksetup", "-setdnsservers", s] + servers, allowFail: true)
            _ = try? run(["/usr/sbin/networksetup", "-setsearchdomains", s] + (search.isEmpty ? ["Empty"] : search), allowFail: true)
        }
        return saved
    }

    static func saveState(_ s: State, name: String) throws {
        let d = try JSONEncoder().encode(s)
        let path = "\(runDir)/\(name).state"
        guard FileManager.default.createFile(atPath: path, contents: d, attributes: [.posixPermissions: 0o600]) else { throw wgErr("can't write \(path)") }
    }

    static func loadState(_ name: String) -> State? {
        FileManager.default.contents(atPath: "\(runDir)/\(name).state").flatMap { try? JSONDecoder().decode(State.self, from: $0) }
    }

    static func down(name: String) throws {
        guard isValidName(name) else { throw wgErr("invalid tunnel name") }
        if let s = loadState(name) { teardown(s, name: name); return }
        // Up without a state file: started by wg-quick (older WGToggle) or half-started. Clean up by interface.
        let legacy = (try? String(contentsOfFile: "\(sockDir)/\(name).name", encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let i = iface(name) ?? legacy, i.range(of: "^utun[0-9]+$", options: .regularExpression) != nil else {
            throw wgErr("\(name) isn't up")
        }
        teardown(State(iface: i, routes: [], endpointRoutes: [], gateway4: nil, gateway6: nil, full4: false, full6: false,
                       preDown: [], postDown: [], dnsServices: [:], monitorPID: nil), name: name)
        try? FileManager.default.removeItem(atPath: "\(sockDir)/\(name).name")
    }

    static func teardown(_ s: State, name: String) {
        hooks(s.preDown, iface: s.iface, name: name)
        if let pid = s.monitorPID, pid > 1 { kill(pid, SIGTERM) }
        for (svc, servers) in s.dnsServices { _ = try? run(["/usr/sbin/networksetup", "-setdnsservers", svc] + servers, allowFail: true) }
        // every route through the interface (ours and any a hook added), then the server routes
        for fam in ["inet", "inet6"] {
            for f in routeTable(fam) where f.count > 3 && f.contains(s.iface) && f[0] != "Destination" {
                _ = try? run(["/sbin/route", "-q", "-n", "delete", "-\(fam)", f[0]], allowFail: true)
            }
        }
        for ep in s.endpointRoutes { _ = try? run(["/sbin/route", "-q", "-n", "delete", ep.contains(":") ? "-inet6" : "-inet", ep], allowFail: true) }
        // removing the UAPI socket makes wireguard-go close the interface and exit
        try? FileManager.default.removeItem(atPath: "\(sockDir)/\(s.iface).sock")
        for _ in 0..<30 where (try? run(["/sbin/ifconfig", s.iface], allowFail: false)) != nil { Thread.sleep(forTimeInterval: 0.1) }
        try? FileManager.default.removeItem(atPath: "\(runDir)/\(name).name")
        try? FileManager.default.removeItem(atPath: "\(runDir)/\(name).state")
        try? FileManager.default.removeItem(atPath: "\(sockDir)/\(name).name")
        hooks(s.postDown, iface: s.iface, name: name)
    }

    /// Background (root): while the tunnel exists, re-point server routes when the default gateway changes.
    static func monitor(name: String) {
        let p = Process(), pipe = Pipe()
        p.executableURL = URL(fileURLWithPath: "/sbin/route")
        p.arguments = ["-n", "monitor"]
        p.standardOutput = pipe
        try? p.run()
        let h = pipe.fileHandleForReading
        var buffer = Data()
        while true {
            let chunk = h.availableData
            if chunk.isEmpty { break }
            buffer.append(chunk)
            guard buffer.contains(0x0A) else { continue }
            buffer.removeAll()
            guard var s = loadState(name), (try? run(["/sbin/ifconfig", s.iface])) != nil else { break }
            let (g4, g6) = defaultGateways()
            if g4 != s.gateway4 || g6 != s.gateway6, let path = configPathFor(name),
               let cfg = try? WGConfig.parse((try? String(contentsOfFile: path, encoding: .utf8)) ?? "") {
                try? setEndpointRoutes(&s, cfg: cfg)
                try? saveState(s, name: name)
            }
        }
        p.terminate()
    }

    static func configPathFor(_ name: String) -> String? {
        configDirs.map { "\($0)/\(name).conf" }.first { FileManager.default.fileExists(atPath: $0) }
    }

    /// Helper status lines (name iface hs rx tx / peer … / end N) from UAPI, for every WGToggle tunnel.
    static func status() -> String {
        var lines: [String] = [], tunnels = 0
        let names = ((try? FileManager.default.contentsOfDirectory(atPath: runDir)) ?? []).filter { $0.hasSuffix(".name") }.sorted()
        for f in names {
            let name = String(f.dropLast(5))
            guard let i = iface(name), let text = try? uapi(i, "get=1\n\n") else { continue }
            var peers: [(String, Int, UInt64, UInt64)] = [], cur: (String, Int, UInt64, UInt64)?
            for l in text.split(separator: "\n") {
                let kv = l.split(separator: "=", maxSplits: 1).map(String.init)
                guard kv.count == 2 else { continue }
                switch kv[0] {
                case "public_key":
                    if let c = cur { peers.append(c) }
                    let b64 = Data(stride(from: 0, to: kv[1].count, by: 2).compactMap { off -> UInt8? in
                        let s = kv[1].index(kv[1].startIndex, offsetBy: off); return UInt8(kv[1][s..<kv[1].index(s, offsetBy: 2)], radix: 16)
                    }).base64EncodedString()
                    cur = (b64, 0, 0, 0)
                case "last_handshake_time_sec": cur?.1 = Int(kv[1]) ?? 0
                case "rx_bytes": cur?.2 = UInt64(kv[1]) ?? 0
                case "tx_bytes": cur?.3 = UInt64(kv[1]) ?? 0
                default: break
                }
            }
            if let c = cur { peers.append(c) }
            let hs = peers.map(\.1).max() ?? 0
            lines.append("\(name) \(i) \(hs) \(peers.map(\.2).reduce(0, +)) \(peers.map(\.3).reduce(0, +))")
            tunnels += 1
            for p in peers { lines.append("peer \(name) \(p.0) \(p.1) \(p.2) \(p.3)") }
        }
        lines.append("end \(tunnels)")
        return lines.joined(separator: "\n")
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
            default: throw wgErr("usage: wgcore up|down|status|monitor")
            }
            return 0
        } catch {
            fputs("\(error.localizedDescription)\n", stderr)
            return 1
        }
    }
}
