import Foundation
import Security

// MARK: - OpenVPN
//
// Each .ovpn config runs as its own root `openvpn` daemon. The app (or CLI) talks to it over OpenVPN's
// management interface: a unix socket in a root-owned directory, handed to the user who started it
// (and restricted to that user by --management-client-user). Over that socket the app releases the start
// hold, answers every kind of login question (username/password, private-key passphrase, static OTP
// challenge, server-driven CRV1 challenge), follows the connection state and reads traffic counters.
// Passwords never touch disk: they come from the macOS Keychain or a prompt.

enum OpenVPN {
    static let configDirs = ["/opt/homebrew/etc/openvpn", "/usr/local/etc/openvpn", "/etc/openvpn"]
    static let rootConfigDir = "/etc/openvpn"
    static let runDir = "/var/run/wgtoggle-ovpn"

    static func socketPath(_ name: String) -> String { "\(runDir)/\(name).sock" }
    static func pidPath(_ name: String) -> String { "\(runDir)/\(name).pid" }

    /// Homebrew installs openvpn into sbin.
    static func binary() -> String? {
        if Helper.toolsInstalled, FileManager.default.isExecutableFile(atPath: "\(Helper.dir)/openvpn") { return "\(Helper.dir)/openvpn" }
        return ["/opt/homebrew/sbin/openvpn", "/usr/local/sbin/openvpn", "/opt/homebrew/bin/openvpn", "/usr/local/bin/openvpn"]
            .first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    // MARK: Config inspection

    /// Directive lines of a config (comments, blank lines and inline <blocks> skipped).
    static func directives(_ conf: String) -> [[String]] {
        var out: [[String]] = []
        var inBlock: String?
        for raw in conf.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if let b = inBlock { if line.lowercased() == "</\(b)>" { inBlock = nil }; continue }
            if line.hasPrefix("<"), line.hasSuffix(">"), !line.hasPrefix("</") { inBlock = String(line.dropFirst().dropLast()).lowercased(); continue }
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }
            out.append(tokenize(line))
        }
        return out
    }

    /// Splits a directive line, honouring "quotes".
    static func tokenize(_ line: String) -> [String] {
        var tokens: [String] = [], cur = "", quoted = false, has = false
        for ch in line {
            if ch == "\"" { quoted.toggle(); has = true; continue }
            if ch.isWhitespace && !quoted { if has { tokens.append(cur); cur = ""; has = false }; continue }
            cur.append(ch); has = true
        }
        if has { tokens.append(cur) }
        return tokens
    }

    /// Looks like an OpenVPN client config (and not a WireGuard one).
    static func isConfig(_ conf: String) -> Bool {
        guard !conf.contains("[Interface]") else { return false }
        let keys = Set(directives(conf).compactMap { $0.first?.lowercased() })
        return keys.contains("remote") || (keys.contains("client") && keys.contains("dev"))
    }

    /// Directives that make OpenVPN run programs as root: shown and approved like WireGuard hooks.
    static let scriptDirectives: Set<String> = ["up", "down", "route-up", "route-pre-down", "ipchange", "tls-verify",
                                                "auth-user-pass-verify", "client-connect", "client-disconnect",
                                                "learn-address", "plugin", "script-security", "setenv", "setenv-safe"]

    static func scriptLines(_ conf: String) -> [String] {
        directives(conf).filter { scriptDirectives.contains($0.first?.lowercased() ?? "") }.map { $0.joined(separator: " ") }
    }

    /// Networks the config routes on its own (`route` / `route-ipv6`); servers usually push more.
    static func routes(_ conf: String) -> [String] {
        directives(conf).compactMap { d in
            guard let k = d.first?.lowercased() else { return nil }
            if k == "route-ipv6", d.count > 1 { return d[1] }
            guard k == "route", d.count > 1 else { return nil }
            if d.count > 2, let bits = maskBits(d[2]) { return "\(d[1])/\(bits)" }
            return d.count > 2 && !d[2].contains(".") ? nil : "\(d[1])/32"
        }
    }

    static func maskBits(_ mask: String) -> Int? {
        var a = in_addr()
        guard inet_pton(AF_INET, mask, &a) == 1 else { return nil }
        let v = UInt32(bigEndian: a.s_addr)
        let bits = v.nonzeroBitCount
        return v == (bits == 0 ? 0 : ~UInt32(0) << (32 - bits)) ? bits : nil
    }

    /// `static-challenge "text" 1` → ("text", echo)
    static func staticChallenge(_ conf: String) -> (text: String, echo: Bool)? {
        guard let d = directives(conf).first(where: { $0.first?.lowercased() == "static-challenge" }), d.count > 1 else { return nil }
        return (d[1], d.count > 2 && d[2] == "1")
    }

    static func needsLogin(_ conf: String) -> Bool { directives(conf).contains { $0.first?.lowercased() == "auth-user-pass" } }

    /// Directives that point at other files. On import those files are inlined, so the config is self-contained
    /// once it's copied into WGToggle's folder. auth-user-pass files are dropped: logins come from the Keychain or a prompt.
    static let fileDirectives = ["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "pkcs12", "crl-verify", "dh", "extra-certs", "secret"]

    /// Returns the config with referenced files inlined, or the names of files that couldn't be read.
    static func inlineFiles(_ conf: String, baseDir: String) -> (conf: String, missing: [String]) {
        var out: [String] = [], missing: [String] = []
        var inBlock = false
        for raw in conf.components(separatedBy: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("<") && !line.hasPrefix("</") && line.hasSuffix(">") { inBlock = true }
            if line.hasPrefix("</") { inBlock = false }
            let t = tokenize(line)
            guard !inBlock, let key = t.first?.lowercased() else { out.append(raw); continue }
            if key == "auth-user-pass", t.count > 1 { out.append("auth-user-pass"); continue }
            guard fileDirectives.contains(key), t.count > 1, t[1] != "[inline]" else { out.append(raw); continue }
            let path = t[1].hasPrefix("/") ? t[1] : "\(baseDir)/\(t[1])"
            guard let data = FileManager.default.contents(atPath: path) else { missing.append(t[1]); out.append(raw); continue }
            if key == "pkcs12" {
                out.append("<pkcs12>\n\(data.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]))\n</pkcs12>")
            } else {
                let body = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                out.append("<\(key)>\n\(body)\n</\(key)>")
                if key == "tls-auth", t.count > 2 { out.append("key-direction \(t[2])") }
            }
        }
        return (out.joined(separator: "\n"), missing)
    }

    // MARK: Runtime state

    /// Running = its pid file names a live process (root's process: kill(0) says EPERM, which still means alive).
    static func isRunning(_ name: String) -> Bool {
        guard let s = try? String(contentsOfFile: pidPath(name), encoding: .utf8),
              let pid = pid_t(s.trimmingCharacters(in: .whitespacesAndNewlines)), pid > 1 else { return false }
        return kill(pid, 0) == 0 || errno == EPERM
    }

    struct Status { var state: String; var localIP: String?; var rx: UInt64 = 0; var tx: UInt64 = 0; var since: Date? }

    /// Current state and counters from the management socket (blocking, short timeout; call off the main thread).
    static func query(_ name: String, timeout: TimeInterval = 3) -> Status? {
        guard let m = ManagementClient(path: socketPath(name), timeout: timeout) else { return nil }
        defer { m.close() }
        guard let stateLines = m.command("state"), let last = stateLines.last(where: { $0.first?.isNumber == true }) else { return nil }
        let f = last.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
        var st = Status(state: f.count > 1 ? f[1] : "UNKNOWN", localIP: f.count > 3 && !f[3].isEmpty ? f[3] : nil)
        if let t = TimeInterval(f[0]) { st.since = Date(timeIntervalSince1970: t) }
        if let stats = m.command("load-stats", multiline: false)?.first {
            for kv in stats.replacingOccurrences(of: "SUCCESS: ", with: "").split(separator: ",") {
                let p = kv.split(separator: "=")
                if p.count == 2, p[0] == "bytesin" { st.rx = UInt64(p[1]) ?? 0 }
                if p.count == 2, p[0] == "bytesout" { st.tx = UInt64(p[1]) ?? 0 }
            }
        }
        return st
    }

    /// Asks the daemon to exit (no root needed: the socket belongs to the user). true if it went away.
    static func stop(_ name: String, timeout: TimeInterval = 10) -> Bool {
        if let m = ManagementClient(path: socketPath(name), timeout: 3) { _ = m.command("signal SIGTERM", multiline: false); m.close() }
        let deadline = Date().addingTimeInterval(timeout)
        while isRunning(name) && Date() < deadline { Thread.sleep(forTimeInterval: 0.2) }
        return !isRunning(name)
    }

    // MARK: Launching (as root)

    /// Root script: `launch NAME USER CONFIG OPENVPN DNSSCRIPT` (DNSSCRIPT empty = the config has its own
    /// up/down scripts). Starts the daemon, waits for its management socket and hands the socket to USER.
    /// Shared by the admin path and the passwordless helper (installed root-owned as ovpn-launch).
    static let launchScript = #"""
        #!/bin/bash
        set -u
        NAME="$1"; U="$2"; CONF="$3"; OVPN="$4"; DNS="${5:-}"
        RUN=\#(runDir)
        [[ "$NAME" =~ ^[a-zA-Z0-9_=+.-]{1,15}$ && "$U" =~ ^[a-zA-Z0-9._-]+$ ]] || { echo "invalid name or user" >&2; exit 2; }
        mkdir -p "$RUN" && chmod 755 "$RUN"
        SOCK="$RUN/$NAME.sock"; PID="$RUN/$NAME.pid"
        if [ -f "$PID" ] && kill -0 "$(cat "$PID")" 2>/dev/null; then echo "$NAME is already running"; exit 1; fi
        rm -f "$SOCK" "$PID"
        args=(--config "$CONF" --daemon "wgtoggle-$NAME" --writepid "$PID" --log "$RUN/$NAME.log"
              --management "$SOCK" unix --management-client-user "$U"
              --management-hold --management-query-passwords --auth-retry interact
              --setenv WGT_NAME "$NAME" --script-security 2 --persist-key)
        [ -n "$DNS" ] && args+=(--up "$DNS" --down "$DNS" --down-pre)
        "$OVPN" "${args[@]}" || { tail -20 "$RUN/$NAME.log" 2>/dev/null; exit 1; }
        for i in $(seq 1 100); do [ -S "$SOCK" ] && break; sleep 0.1; done
        [ -S "$SOCK" ] || { echo "openvpn didn't open its management socket"; tail -20 "$RUN/$NAME.log"; exit 1; }
        chown "$U" "$SOCK" && chmod 600 "$SOCK"
        chmod 644 "$PID"
        """#

    /// Root shell for the admin (password) path: writes the DNS script root-owned, then runs launchScript.
    static func launchCommand(name: String, config: String, user: String, openvpn: String, ownScripts: Bool) -> String {
        let dns = "\(runDir)/dns.sh"
        return """
            mkdir -p \(runDir) && chmod 755 \(runDir)
            cat > \(dns) <<'WGTDNS'
            \(dnsScript())
            WGTDNS
            chmod 755 \(dns)
            /bin/bash -c \(shellQuote(launchScript)) launch \(shellQuote(name)) \(shellQuote(user)) \(shellQuote(config)) \(shellQuote(openvpn)) \(ownScripts ? "''" : shellQuote(dns))
            """
    }

    /// The config brings its own up/down scripts: then ours isn't added (openvpn takes one of each).
    static func hasOwnUpDown(_ conf: String) -> Bool {
        directives(conf).contains { ["up", "down"].contains($0.first?.lowercased() ?? "") }
    }

    /// Up/down script for pushed DNS: `dhcp-option DOMAIN x` (or DOMAIN-SEARCH / DOMAIN-ROUTE) plus
    /// `dhcp-option DNS ip` become split DNS for those domains, with the same shared-domain markers as the
    /// WireGuard hooks, so several tunnels (of either kind) can share a domain. Without a pushed domain nothing
    /// changes: a global DNS takeover would break the other tunnels.
    static func dnsScript(resolverDir R: String = SplitDNS.resolverDir, markerDir M: String = SplitDNS.markerDir,
                          wgRunDir W: String = "/var/run/wireguard", ovpnRunDir O: String = runDir) -> String {
        #"""
        #!/bin/bash
        # WGToggle: pushed DNS for OpenVPN as split DNS (/etc/resolver/<domain>). Called by openvpn as --up/--down.
        R=\#(R); M=\#(M); W=\#(W); O=\#(O)
        dev="${dev:-$1}"; name="${WGT_NAME:-unknown}"
        [[ "$dev" =~ ^utun[0-9]+$ && "$name" =~ ^[a-zA-Z0-9_=+.-]{1,15}$ ]] || exit 0
        servers=""; domains=""
        i=1
        while true; do
          v="foreign_option_$i"; o="${!v}"; [ -n "$o" ] || break
          case "$o" in
            "dhcp-option DNS "*) s="${o#dhcp-option DNS }"; [[ "$s" =~ ^[0-9a-fA-F.:]+$ ]] && servers="${servers}nameserver $s\n" ;;
            "dhcp-option DOMAIN "*|"dhcp-option DOMAIN-SEARCH "*|"dhcp-option DOMAIN-ROUTE "*)
              for d in ${o#dhcp-option * }; do d=$(echo "$d" | tr 'A-Z' 'a-z'); [[ "$d" =~ ^[a-z0-9]([a-z0-9.-]{0,250}[a-z0-9])?$ ]] && domains="$domains $d"; done ;;
          esac
          i=$((i + 1))
        done
        alive() {   # same rule as the WireGuard hooks, plus running OpenVPN daemons
          local m="$1" x i n; x="utun${m##*.if.utun}"; i="${x%%@*}"; n="${x#*@}"
          { [ -S "$W/$i.sock" ] && { [ "$x" = "$i" ] || [ "$(cat "$W/$n.name" 2>/dev/null)" = "$i" ]; }; } && return 0
          [ "$x" != "$i" ] && [ -f "$O/$n.pid" ] && kill -0 "$(cat "$O/$n.pid")" 2>/dev/null && /sbin/ifconfig "$i" >/dev/null 2>&1
        }
        mkdir -p "$R" "$M"
        if [ "$script_type" = "up" ]; then
          [ -n "$servers" ] || exit 0
          for d in $domains; do
            if [ -e "$R/$d" ] && ! ls "$M/$d".if.* >/dev/null 2>&1; then cp -p "$R/$d" "$M/$d.orig"; fi
            printf "$servers" > "$M/$d.if.$dev@$name" && cp "$M/$d.if.$dev@$name" "$R/$d"
          done
        else
          for marker in "$M"/*.if."$dev@$name"; do
            [ -e "$marker" ] || continue
            d=$(basename "$marker"); d="${d%.if.$dev@$name}"
            rm -f "$marker"
            restored=0
            for m in $(ls -t "$M/$d".if.* 2>/dev/null); do
              if alive "$m"; then cp "$m" "$R/$d"; restored=1; break; fi
              rm -f "$m"
            done
            if [ $restored = 0 ]; then if [ -e "$M/$d.orig" ]; then mv "$M/$d.orig" "$R/$d"; else rm -f "$R/$d"; fi; fi
          done
        fi
        exit 0
        """#
    }
}

// MARK: - Management interface client

/// Line-based client for OpenVPN's management socket. Blocking with timeouts; use off the main thread.
final class ManagementClient: @unchecked Sendable {
    private var fd: Int32 = -1
    private var buffer = Data()
    private let timeout: TimeInterval

    init?(path: String, timeout: TimeInterval = 5) {
        self.timeout = timeout
        fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8CString)
        guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else { Darwin.close(fd); return nil }
        withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: bytes.map { UInt8(bitPattern: $0) }) }
        let ok = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard ok == 0 else { Darwin.close(fd); fd = -1; return nil }
    }

    func close() { if fd >= 0 { Darwin.close(fd); fd = -1 } }
    deinit { close() }

    func send(_ line: String) -> Bool {
        let data = Array((line + "\n").utf8)
        return data.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, data.count) } == data.count
    }

    /// Next line, or nil on timeout/EOF.
    func readLine(timeout: TimeInterval? = nil) -> String? {
        let deadline = Date().addingTimeInterval(timeout ?? self.timeout)
        while true {
            if let nl = buffer.firstIndex(of: 0x0A) {
                let line = String(decoding: buffer[buffer.startIndex..<nl], as: UTF8.self)
                buffer.removeSubrange(buffer.startIndex...nl)
                return line.hasSuffix("\r") ? String(line.dropLast()) : line
            }
            let left = deadline.timeIntervalSinceNow
            guard left > 0 else { return nil }
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&pfd, 1, Int32(left * 1000)) == 1 else { return nil }
            var chunk = [UInt8](repeating: 0, count: 4096)
            let n = Darwin.read(fd, &chunk, chunk.count)
            guard n > 0 else { return nil }
            buffer.append(contentsOf: chunk[0..<n])
        }
    }

    /// Sends a command and collects its reply: up to "END" (multiline) or the first SUCCESS/ERROR line.
    /// Real-time notifications (">…") arriving meanwhile are skipped.
    func command(_ cmd: String, multiline: Bool = true) -> [String]? {
        guard send(cmd) else { return nil }
        var lines: [String] = []
        while let l = readLine() {
            if l.hasPrefix(">") { continue }
            if l.hasPrefix("ERROR:") { return nil }
            if !multiline { return [l] }
            if l == "END" { return lines }
            lines.append(l)
        }
        return nil
    }
}

// MARK: - Logins

enum OVPNPrompt: Sendable {
    /// Username/password, optionally with a static challenge (OTP); `retry` after a failed attempt.
    case login(tunnel: String, challenge: String?, echo: Bool, retry: Bool)
    case keyPassphrase(tunnel: String, retry: Bool)
    /// Server-driven challenge (CRV1), e.g. "Enter the code from your app".
    case dynamicChallenge(tunnel: String, text: String, echo: Bool)
}

struct OVPNAnswer: Sendable {
    var username = ""
    var password = ""
    var response = ""     // OTP / challenge response
    var remember = false  // store username/password (or passphrase) in the Keychain
}

/// Supplies answers (app: dialogs + Keychain; CLI: environment, Keychain, terminal). nil = cancel.
typealias OVPNAsker = @Sendable (OVPNPrompt) -> OVPNAnswer?

enum OVPNResult: Equatable { case connected, authFailed, cancelled, failed(String) }

extension OpenVPN {
    /// Management-protocol string quoting.
    static func quote(_ s: String) -> String {
        "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }

    /// CRV1 challenge from ">PASSWORD:Verification Failed: 'Auth' ['CRV1:flags:state:b64user:text']".
    static func parseCRV1(_ line: String) -> (echo: Bool, state: String, user: String, text: String)? {
        guard let r = line.range(of: "['CRV1:"), let end = line.range(of: "']", options: .backwards), r.upperBound < end.lowerBound else { return nil }
        let parts = line[r.upperBound..<end.lowerBound].split(separator: ":", maxSplits: 3, omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 4 else { return nil }
        let user = Data(base64Encoded: parts[2]).map { String(decoding: $0, as: UTF8.self) } ?? ""
        return (parts[0].split(separator: ",").contains("E"), parts[1], user, parts[3])
    }

    /// Static challenge marker on a login request: "… SC:1,Enter OTP" → ("Enter OTP", echo)
    static func parseStaticChallenge(_ line: String) -> (text: String, echo: Bool)? {
        guard let r = line.range(of: " SC:") else { return nil }
        let rest = line[r.upperBound...]
        let echo = rest.hasPrefix("1")
        guard let comma = rest.firstIndex(of: ",") else { return ("", echo) }
        return (String(rest[rest.index(after: comma)...]), echo)
    }

    /// Releases the start hold and answers login questions until the tunnel is up, fails or `timeout` passes.
    /// Runs off the main thread; `ask` may block while the user types.
    static func connect(_ name: String, ask: OVPNAsker, timeout: TimeInterval = 180, socket: String? = nil) -> OVPNResult {
        let deadline = Date().addingTimeInterval(timeout)
        var m: ManagementClient?
        while m == nil && Date() < deadline {
            m = ManagementClient(path: socket ?? socketPath(name), timeout: 2)
            if m == nil { Thread.sleep(forTimeInterval: 0.2) }
        }
        guard let m else { return .failed("couldn't reach openvpn's management socket") }
        defer { m.close() }
        _ = m.send("state on")
        _ = m.send("hold release")
        var authFailures = 0, keyFailures = 0
        var pendingCRV1: (echo: Bool, state: String, user: String, text: String)?
        let giveUp = { (r: OVPNResult) -> OVPNResult in _ = m.send("signal SIGTERM"); return r }

        while Date() < deadline {
            guard let line = m.readLine(timeout: max(1, deadline.timeIntervalSinceNow)) else { continue }
            if line.hasPrefix(">HOLD:") { _ = m.send("hold release"); continue }
            if line.hasPrefix(">STATE:") {
                let f = line.dropFirst(7).split(separator: ",", omittingEmptySubsequences: false)
                if f.count > 1 && f[1] == "CONNECTED" { return .connected }
                if f.count > 1 && f[1] == "EXITING" { return authFailures > 0 ? .authFailed : .failed("openvpn exited") }
                continue
            }
            if line.hasPrefix(">FATAL:") { return .failed(String(line.dropFirst(7))) }
            guard line.hasPrefix(">PASSWORD:") else { continue }

            if line.contains("Verification Failed: 'Auth'") {
                if let crv = parseCRV1(line) { pendingCRV1 = crv; continue }   // the server asks for a second factor
                authFailures += 1
                Credentials.forget(name)
                if authFailures >= 3 { return giveUp(.authFailed) }
                continue
            }
            if line.contains("Verification Failed: 'Private Key'") {
                keyFailures += 1
                Credentials.forget(name + "-key")
                if keyFailures >= 3 { return giveUp(.authFailed) }
                continue
            }
            if line.contains("Need 'Private Key' password") {
                guard let a = Credentials.load(name + "-key").map({ OVPNAnswer(password: $0.password) }) ?? ask(.keyPassphrase(tunnel: name, retry: keyFailures > 0))
                else { return giveUp(.cancelled) }
                if a.remember { Credentials.save(name + "-key", username: "", password: a.password) }
                _ = m.send("password \"Private Key\" \(quote(a.password))")
                continue
            }
            if line.contains("Need 'Auth' username/password") {
                if let crv = pendingCRV1 {
                    pendingCRV1 = nil
                    guard let a = ask(.dynamicChallenge(tunnel: name, text: crv.text, echo: crv.echo)) else { return giveUp(.cancelled) }
                    _ = m.send("username \"Auth\" \(quote(crv.user))")
                    _ = m.send("password \"Auth\" \(quote("CRV1::\(crv.state)::\(a.response)"))")
                    continue
                }
                let sc = parseStaticChallenge(line)
                let stored = authFailures == 0 ? Credentials.load(name) : nil
                var a: OVPNAnswer
                if let stored, sc == nil {
                    a = OVPNAnswer(username: stored.username, password: stored.password)
                } else {
                    guard let asked = ask(.login(tunnel: name, challenge: sc?.text, echo: sc?.echo ?? false, retry: authFailures > 0))
                    else { return giveUp(.cancelled) }
                    a = asked
                    if let stored, a.username.isEmpty, a.password.isEmpty { a.username = stored.username; a.password = stored.password }
                }
                if a.remember { Credentials.save(name, username: a.username, password: a.password) }
                else if stored == nil || authFailures > 0 { Credentials.forget(name) }
                let password = sc != nil
                    ? "SCRV1:\(Data(a.password.utf8).base64EncodedString()):\(Data(a.response.utf8).base64EncodedString())"
                    : a.password
                _ = m.send("username \"Auth\" \(quote(a.username))")
                _ = m.send("password \"Auth\" \(quote(password))")
                continue
            }
        }
        return giveUp(.failed("timed out waiting for the connection"))
    }
}

// MARK: - Keychain

/// Logins and key passphrases per tunnel in the user's login Keychain (generic passwords).
enum Credentials {
    static let service = "WGToggle OpenVPN"

    static func save(_ account: String, username: String, password: String) {
        let data = Data("\(username)\n\(password)".utf8)
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccount as String: account]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlocked
        let st = SecItemAdd(add as CFDictionary, nil)
        if st != errSecSuccess { Log.warn("keychain: couldn't save login for \(account) (\(st))") }
    }

    static func load(_ account: String) -> (username: String, password: String)? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccount as String: account, kSecReturnData as String: true,
                                    kSecMatchLimit as String: kSecMatchLimitOne]
        var out: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess, let data = out as? Data else { return nil }
        let s = String(decoding: data, as: UTF8.self)
        guard let nl = s.firstIndex(of: "\n") else { return nil }
        return (String(s[..<nl]), String(s[s.index(after: nl)...]))
    }

    static func forget(_ account: String) {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                       kSecAttrAccount as String: account] as CFDictionary)
    }
}

// MARK: - Start / stop (shared by the app and the CLI)

extension OpenVPN {
    /// Starts the daemon as root (helper if it can, else `asRoot`), then logs in over the management socket.
    /// `asRoot` runs a root shell command (app: password dialog; CLI: sudo). Throws with a readable message.
    static func start(_ t: Tunnel, asRoot: (String) throws -> String, ask: OVPNAsker) throws -> String {
        guard let ovpn = binary() else {
            throw NSError(domain: "WGToggle", code: 1, userInfo: [NSLocalizedDescriptionKey: "openvpn isn't installed (brew install openvpn)"])
        }
        var out = ""
        if Helper.isInstalled && Helper.installedVersion >= 8 && t.path.hasPrefix(rootConfigDir + "/") {
            out += try Helper.run(["ovpn-up", t.name])
        } else {
            let own = configText(t).map(hasOwnUpDown) ?? false
            let c = try KeyVault.connectPath(t)
            defer { c.cleanup() }   // the daemon has read it by the time the launch returns; --persist-key keeps the key
            out += try asRoot(launchCommand(name: t.name, config: c.path, user: NSUserName(), openvpn: ovpn, ownScripts: own))
        }
        Helper.invalidateCache()
        switch connect(t.name, ask: ask) {
        case .connected:
            Log.info("\(t.name): OpenVPN connected")
            return out
        case .cancelled:
            _ = stop(t, asRoot: asRoot)
            throw NSError(domain: "WGToggle", code: -128, userInfo: [NSLocalizedDescriptionKey: "login cancelled"])
        case .authFailed:
            _ = stop(t, asRoot: asRoot)
            throw NSError(domain: "WGToggle", code: 1, userInfo: [NSLocalizedDescriptionKey: "\(t.name): login failed (wrong username, password, code or passphrase)"])
        case .failed(let why):
            _ = stop(t, asRoot: asRoot)
            throw NSError(domain: "WGToggle", code: 1, userInfo: [NSLocalizedDescriptionKey: "\(t.name): \(why)"])
        }
    }

    /// Asks the daemon to exit over the management socket (no root needed); falls back to root kill.
    @discardableResult
    static func stop(_ t: Tunnel, asRoot: (String) throws -> String) -> String {
        if stop(t.name) { return "\(t.name) stopped\n" }
        if Helper.isInstalled && Helper.installedVersion >= 8, (try? Helper.run(["ovpn-down", t.name])) != nil { return "\(t.name) stopped\n" }
        let pid = shellQuote(pidPath(t.name))
        return (try? asRoot("[ -f \(pid) ] && kill \"$(cat \(pid))\"; sleep 1; true")) ?? ""
    }
}
