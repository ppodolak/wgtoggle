import Foundation

// MARK: - Connecting and disconnecting (shared by the app and the CLI)
//
// One place that knows how to bring any tunnel up or down: WireGuard (helper or admin, with keys from the
// Keychain when they live there) and OpenVPN; plus multi-hop ordering. `asRoot` runs a root shell
// (app: password dialog; CLI: sudo); `ask` answers OpenVPN logins.

enum TunnelOps {
    static func up(_ t: Tunnel, asRoot: (String) throws -> String, ask: @escaping OVPNAsker) throws -> String {
        if t.isOpenVPN { return try OpenVPN.start(t, asRoot: asRoot, ask: ask) }
        if Helper.isInstalled && t.path.hasPrefix(Helper.configDir + "/") { return try Helper.run(["up", t.name]) }
        let c = try KeyVault.connectPath(t)
        defer { c.cleanup() }
        return try asRoot(wgCore("up", name: t.name, config: c.path))
    }

    static func down(_ t: Tunnel, asRoot: (String) throws -> String) throws -> String {
        if t.isOpenVPN {
            switch OpenVPN.stop(t, asRoot: asRoot) {
            case .stopped: return "\(t.name) stopped\n"
            case .alreadyStopped: return "\(t.name) wasn't running\n"
            case .timedOut: throw wgErr("\(t.name): openvpn is still running after SIGKILL")
            case .failed(let why): throw wgErr("\(t.name): couldn't stop openvpn: \(why)")
            }
        }
        if Helper.isInstalled && t.path.hasPrefix(Helper.configDir + "/") { return try Helper.run(["down", t.name]) }
        return try asRoot(wgCore("down", name: t.name))
    }

    /// Brings tunnels up; a tunnel set to hop through another one gets that one first, then host routes to
    /// its own servers through it. Stops at the first failure.
    static func upAll(_ tunnels: [Tunnel], asRoot: (String) throws -> String, ask: @escaping OVPNAsker) throws -> String {
        let all = listTunnels()
        var order: [Tunnel] = [], visiting = Set<String>()
        func visit(_ t: Tunnel) throws {
            guard !order.contains(where: { $0.name == t.name }) else { return }
            guard visiting.insert(t.name).inserted else { throw err("multi-hop loop at \(t.name)") }
            if let via = Hops.via[t.name] {
                guard let v = all.first(where: { $0.name == via }) else { throw err("\(t.name) hops through \(via), which doesn't exist") }
                try visit(v)
            }
            order.append(t)
        }
        for t in tunnels { try visit(t) }

        // servers known by name may have moved since the rules were loaded: refresh them first (no prompt needed)
        if KillSwitch.isActive && !KillSwitch.tunnels.isEmpty && Helper.isInstalled && Helper.installedVersion >= 17 {
            _ = try? KillSwitch.apply(asRoot: asRoot)
        }
        var out = ""
        defer { KillSwitch.follow(order, asRoot: asRoot) }   // protected tunnels that came up: let them through
        for t in order {
            if t.isUp { continue }
            var hopIPs: [String] = [], hopIface: String?
            if let via = Hops.via[t.name], let v = all.first(where: { $0.name == via }) {
                guard let iface = Hops.iface(of: v) else { throw err("\(t.name): \(via) is up but its interface isn't known yet") }
                hopIPs = Hops.endpointIPs(t)
                guard !hopIPs.isEmpty else { throw err("\(t.name): no server address to route through \(via)") }
                hopIface = iface
                out += try Hops.addRoutes(hopIPs, iface: iface, for: t.name, asRoot: asRoot)
            }
            out += try up(t, asRoot: asRoot, ask: ask)
            if let iface = hopIface {
                // wg-quick/openvpn may have put their own route to the server in place: make ours win, then check.
                out += try Hops.addRoutes(hopIPs, iface: iface, for: t.name, asRoot: asRoot)
                let wrong = hopIPs.filter { Hops.routeInterface($0) != iface }
                if !wrong.isEmpty { throw err("\(t.name): \(wrong.joined(separator: ", ")) isn't routed through \(iface)") }
                Log.info("\(t.name): hops through \(Hops.via[t.name] ?? "?") (\(iface)) for \(hopIPs.joined(separator: ", "))")
            }
        }
        return out
    }

    /// Takes tunnels down; tunnels hopping through them go first (they'd lose their path anyway).
    /// Keeps going after a failure; returns output and the errors.
    static func downAll(_ tunnels: [Tunnel], asRoot: (String) throws -> String) -> (out: String, errors: [Error]) {
        let all = listTunnels()
        var order: [Tunnel] = []
        func visit(_ t: Tunnel) {
            for dep in all where Hops.via[dep.name] == t.name && dep.isUp { visit(dep) }
            if !order.contains(where: { $0.name == t.name }) { order.append(t) }
        }
        tunnels.forEach(visit)
        var out = "", errors: [Error] = []
        for t in order {
            do { if t.isUp || t.state == .unknown { out += try down(t, asRoot: asRoot) } } catch { errors.append(error) }
            out += Hops.removeRoutes(for: t.name, asRoot: asRoot)
        }
        KillSwitch.follow(order, asRoot: asRoot)   // a protected tunnel that's down: its networks are blocked now
        return (out, errors)
    }

    static func err(_ s: String) -> NSError { NSError(domain: "WGToggle", code: 1, userInfo: [NSLocalizedDescriptionKey: s]) }
}

// MARK: - Multi-hop
//
// "Connect through": tunnel B reaches its VPN server through tunnel A instead of directly. A host route sends
// B's server address(es) into A's interface, so B's encrypted traffic travels inside A. Works with any mix of
// WireGuard and OpenVPN, as long as A's server forwards traffic to B's server.

enum Hops {
    static let key = "hops"
    static let routesKey = "hopRoutes"

    /// tunnel → the tunnel it connects through
    static var via: [String: String] {
        get { (UserDefaults.standard.dictionary(forKey: key) as? [String: String]) ?? [:] }
        set { UserDefaults.standard.set(newValue, forKey: key) }
    }
    /// tunnel → host routes added for it (removed when it goes down)
    static var active: [String: [String]] {
        get { (UserDefaults.standard.dictionary(forKey: routesKey) as? [String: [String]]) ?? [:] }
        set { UserDefaults.standard.set(newValue, forKey: routesKey) }
    }

    /// Server hosts of a config: WireGuard `Endpoint`, OpenVPN `remote`.
    static func endpointHosts(_ conf: String) -> [String] {
        if OpenVPN.isConfig(conf) {
            return OpenVPN.directives(conf).filter { $0.first?.lowercased() == "remote" && $0.count > 1 }.map { $0[1] }
        }
        return confValues(conf, key: "endpoint").compactMap { e in
            if e.hasPrefix("["), let end = e.firstIndex(of: "]") { return String(e[e.index(after: e.startIndex)..<end]) }
            return e.split(separator: ":").first.map(String.init)
        }
    }

    /// Servers with how they're reached (pure, tested): WireGuard endpoints are UDP; OpenVPN `remote host
    /// [port] [proto]`, falling back to the config's `port`/`proto` (1194/udp).
    static func endpoints(_ conf: String) -> [(proto: String, port: Int, host: String)] {
        if OpenVPN.isConfig(conf) {
            let d = OpenVPN.directives(conf)
            func proto(_ p: String?) -> String { (p ?? "udp").lowercased().hasPrefix("tcp") ? "tcp" : "udp" }
            let defPort = d.last { $0[0] == "port" && $0.count > 1 }.flatMap { Int($0[1]) } ?? 1194
            let defProto = proto(d.last { $0[0] == "proto" && $0.count > 1 }?[1])
            return d.filter { $0[0] == "remote" && $0.count > 1 }.map { r in
                (r.count > 3 ? proto(r[3]) : defProto, r.count > 2 ? Int(r[2]) ?? defPort : defPort, r[1])
            }
        }
        return confValues(conf, key: "endpoint").compactMap { e in
            WGCore.splitEndpoint(e.trimmingCharacters(in: .whitespaces)).map { ("udp", $0.port, $0.host) }
        }
    }

    static func resolveAll(_ host: String) -> [String] {
        var hints = addrinfo(ai_flags: 0, ai_family: AF_UNSPEC, ai_socktype: SOCK_DGRAM, ai_protocol: 0,
                             ai_addrlen: 0, ai_canonname: nil, ai_addr: nil, ai_next: nil)
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0 else { return [] }
        defer { freeaddrinfo(res) }
        var ips: [String] = [], p = res
        while let ai = p {
            var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(ai.pointee.ai_addr, ai.pointee.ai_addrlen, &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
                let ip = String(cString: buf)
                if !ips.contains(ip) { ips.append(ip) }
            }
            p = ai.pointee.ai_next
        }
        return ips
    }

    /// Resolved server addresses; loopback and link-local are never re-routed.
    static func endpointIPs(_ t: Tunnel) -> [String] {
        guard let conf = configText(t) else { return [] }
        var ips: [String] = []
        for host in endpointHosts(conf) {
            var hints = addrinfo(ai_flags: 0, ai_family: AF_UNSPEC, ai_socktype: SOCK_DGRAM, ai_protocol: 0,
                                 ai_addrlen: 0, ai_canonname: nil, ai_addr: nil, ai_next: nil)
            var res: UnsafeMutablePointer<addrinfo>?
            guard getaddrinfo(host, nil, &hints, &res) == 0 else { continue }
            var p = res
            while let ai = p {
                var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(ai.pointee.ai_addr, ai.pointee.ai_addrlen, &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let ip = String(cString: buf)
                    if !ips.contains(ip) && !ip.hasPrefix("127.") && ip != "::1" && !ip.lowercased().hasPrefix("fe80") && !ip.hasPrefix("169.254.") { ips.append(ip) }
                }
                p = ai.pointee.ai_next
            }
            freeaddrinfo(res)
        }
        return ips
    }

    /// The running interface of a tunnel.
    static func iface(of t: Tunnel) -> String? {
        let table = interfaceTable()
        if t.isOpenVPN { return OpenVPN.query(t.name)?.localIP.flatMap { ip in table.first { $0.value.addrs.contains(ip) }?.key } }
        if let i = WGCore.iface(t.name) { return i }
        if Helper.isInstalled, let i = Helper.cachedStatus()?[t.name]?.iface { return i }
        return tunnelAddress(t.path).flatMap { a in table.first { $0.value.addrs.contains(a) }?.key }
    }

    static func isIP(_ s: String) -> Bool {
        var a4 = in_addr(), a6 = in6_addr()
        return inet_pton(AF_INET, s, &a4) == 1 || inet_pton(AF_INET6, s, &a6) == 1
    }

    /// Root shell: host routes for `ips` through `iface` (replacing whatever route was there).
    static func routeCommand(_ ips: [String], iface: String) -> String {
        ips.map { ip in
            let fam = ip.contains(":") ? "-inet6 " : ""
            return "/sbin/route -n delete \(fam)-host \(shellQuote(ip)) > /dev/null 2>&1; /sbin/route -n add \(fam)-host \(shellQuote(ip)) -interface \(shellQuote(iface))"
        }.joined(separator: " && ")
    }

    static func deleteCommand(_ ips: [String]) -> String {
        ips.map { "/sbin/route -n delete \($0.contains(":") ? "-inet6 " : "")-host \(shellQuote($0)) > /dev/null 2>&1" }.joined(separator: "; ") + "; true"
    }

    static func addRoutes(_ ips: [String], iface: String, for name: String, asRoot: (String) throws -> String) throws -> String {
        guard iface.range(of: "^utun[0-9]+$", options: .regularExpression) != nil, ips.allSatisfy(isIP) else {
            throw TunnelOps.err("multi-hop: invalid route target")
        }
        var a = active; a[name] = ips; active = a
        if Helper.isInstalled && Helper.installedVersion >= 10 {
            return try ips.map { try Helper.run(["hop-route", $0, iface]) }.joined()
        }
        return try asRoot(routeCommand(ips, iface: iface))
    }

    static func removeRoutes(for name: String, asRoot: (String) throws -> String) -> String {
        guard let ips = active[name], !ips.isEmpty else { return "" }
        var a = active; a[name] = nil; active = a
        if Helper.isInstalled && Helper.installedVersion >= 10 {
            return ips.compactMap { try? Helper.run(["hop-route", $0]) }.joined()
        }
        return (try? asRoot(deleteCommand(ips))) ?? ""
    }

    /// Interface the system would use for `ip` right now (`route -n get`; no root needed).
    static func routeInterface(_ ip: String) -> String? {
        let p = Process(), pipe = Pipe()
        p.executableURL = URL(fileURLWithPath: "/sbin/route")
        p.arguments = ["-n", "get"] + (ip.contains(":") ? ["-inet6"] : []) + [ip]
        p.standardOutput = pipe; p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return nil }
        let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        return out.split(separator: "\n").first { $0.contains("interface:") }?
            .split(separator: ":").last.map { $0.trimmingCharacters(in: .whitespaces) }
    }
}
