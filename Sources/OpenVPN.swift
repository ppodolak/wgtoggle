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

    // MARK: Config syntax (OpenVPN's own rules)

    /// Directive lines, tokenized the way OpenVPN does (`--` prefixes allowed, names lowercased). Inline file
    /// blocks (`<ca>`…`</ca>`) are skipped; `<connection>` blocks hold directives and are read.
    static func directives(_ conf: String) -> [[String]] {
        var out: [[String]] = []
        var inBlock: String?
        for raw in conf.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if let b = inBlock { if line.lowercased() == "</\(b)>" { inBlock = nil }; continue }
            if line.hasPrefix("<"), line.hasSuffix(">") {
                let tag = line.dropFirst().dropLast().lowercased()
                if !tag.hasPrefix("/") && tag != "connection" { inBlock = tag }
                continue
            }
            var t = tokenize(line)
            guard !t.isEmpty else { continue }
            if t[0].hasPrefix("--") { t[0].removeFirst(2) }
            t[0] = t[0].lowercased()
            out.append(t)
        }
        return out
    }

    /// OpenVPN's parse_line: whitespace separates; "double" and 'single' quotes group; backslash escapes the
    /// next character except inside single quotes; `#`/`;` at the start of a token begins a comment.
    static func tokenize(_ line: String) -> [String] {
        enum S { case between, plain, double, single }
        var tokens: [String] = [], cur = "", s = S.between, escaped = false
        for ch in line {
            if escaped { cur.append(ch); escaped = false; if s == .between { s = .plain }; continue }
            if ch == "\\" && s != .single { escaped = true; continue }
            switch s {
            case .between:
                if ch.isWhitespace { continue }
                if ch == "#" || ch == ";" { return tokens }
                if ch == "\"" { s = .double } else if ch == "'" { s = .single } else { cur.append(ch); s = .plain }
            case .plain:
                if ch.isWhitespace { tokens.append(cur); cur = ""; s = .between } else { cur.append(ch) }
            case .double:
                if ch == "\"" { tokens.append(cur); cur = ""; s = .between } else { cur.append(ch) }
            case .single:
                if ch == "'" { tokens.append(cur); cur = ""; s = .between } else { cur.append(ch) }
            }
        }
        if s != .between { tokens.append(cur) }
        return tokens
    }

    /// Looks like an OpenVPN client config (and not a WireGuard one).
    static func isConfig(_ conf: String) -> Bool {
        guard !conf.contains("[Interface]") else { return false }
        let keys = Set(directives(conf).map { $0[0] })
        return keys.contains("remote") || (keys.contains("client") && keys.contains("dev"))
    }

    // MARK: Security policy (enforced by the app, the CLI and, for root-owned configs, the helper)

    /// Directives that make OpenVPN run programs or load code as root: shown and approved like WireGuard hooks.
    static let scriptDirectives: Set<String> = ["up", "down", "route-up", "route-pre-down", "ipchange", "tls-verify",
                                                "auth-user-pass-verify", "client-connect", "client-disconnect",
                                                "learn-address", "plugin", "script-security", "setenv", "setenv-safe",
                                                "iproute", "dns-updown", "tls-crypt-v2-verify", "engine", "providers", "pkcs11-providers"]

    /// Directives a config may not use at all: they write or read files as root, include other files, or take
    /// over the daemon settings (management interface, log, pid file) WGToggle depends on.
    static let refusedDirectives: [String: String] = [
        "config": "includes another file", "cd": "changes the working directory", "chroot": "changes the root directory",
        "daemon": "WGToggle starts the daemon itself", "log": "writes a file as root", "log-append": "writes a file as root",
        "writepid": "writes a file as root", "status": "writes a file as root", "tmp-dir": "changes where root writes files",
        "replay-persist": "writes a file as root", "ifconfig-pool-persist": "writes a file as root",
        "tls-export-cert": "writes files as root", "dev-node": "opens a device chosen by the config",
        "client-config-dir": "server option", "mode": "server option", "server": "server option",
    ]

    struct Policy: Equatable {
        var refused: [String] = []   // reasons the config can't be used
        var scripts: [String] = []   // lines that need approval
        var ownUpDown = false        // brings its own up/down (WGToggle's DNS script is then left out)
    }

    static func policy(_ conf: String) -> Policy {
        var p = Policy()
        for d in directives(conf) {
            let k = d[0]
            if k.hasPrefix("management") { p.refused.append("\(k): WGToggle owns the management interface") }
            else if let why = refusedDirectives[k] { p.refused.append("\(k): \(why)") }
            else if (k == "auth-user-pass" || k == "askpass") && d.count > 1 {
                p.refused.append("\(k) \(d[1]): reads a password file as root (logins come from the Keychain or a prompt)")
            } else if fileDirectives.contains(k), d.count > 1, d[1] != "[inline]", !(k == "dh" && d[1] == "none") {
                p.refused.append("\(k) \(d[1]): file outside the config (import it again to inline it)")
            }
            if scriptDirectives.contains(k) { p.scripts.append(d.joined(separator: " ")) }
            if k == "up" || k == "down" { p.ownUpDown = true }
        }
        return p
    }

    static func scriptLines(_ conf: String) -> [String] { policy(conf).scripts }
    static func hasOwnUpDown(_ conf: String) -> Bool { policy(conf).ownUpDown }

    static func refusal(_ name: String, _ p: Policy) -> NSError {
        NSError(domain: "WGToggle", code: 1, userInfo: [NSLocalizedDescriptionKey:
            "\(name) uses OpenVPN options WGToggle doesn't allow:\n" + p.refused.map { "• \($0)" }.joined(separator: "\n")])
    }

    /// `WGToggle ovpncheck CONFIG` (the helper runs its root-owned copy): 0 = allowed, 3 = allowed and brings its
    /// own up/down scripts, 2 = refused (reasons on stderr).
    static func checkMain(_ args: [String]) -> Int32 {
        guard let path = args.first, let text = try? String(contentsOfFile: path, encoding: .utf8) else {
            fputs("ovpncheck: can't read the config\n", stderr); return 2
        }
        let p = policy(text)
        for r in p.refused { fputs("refused: \(r)\n", stderr) }
        return p.refused.isEmpty ? (p.ownUpDown ? 3 : 0) : 2
    }

    // MARK: Config contents

    /// Networks the config routes on its own (`route` / `route-ipv6`); servers usually push more.
    static func routes(_ conf: String) -> [String] {
        directives(conf).compactMap { d in
            let k = d[0]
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
        guard let d = directives(conf).first(where: { $0[0] == "static-challenge" }), d.count > 1 else { return nil }
        return (d[1], d.count > 2 && d[2] == "1")
    }

    static func needsLogin(_ conf: String) -> Bool { directives(conf).contains { $0[0] == "auth-user-pass" } }

    /// Directives that point at other files. On import those files are inlined, so the config is self-contained
    /// once it's copied into WGToggle's folder. auth-user-pass files are dropped: logins come from the Keychain or a prompt.
    static let fileDirectives = ["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "pkcs12", "crl-verify", "dh", "extra-certs", "secret"]

    /// Returns the config with referenced files inlined, or the names of files that couldn't be read.
    static func inlineFiles(_ conf: String, baseDir: String) -> (conf: String, missing: [String]) {
        var out: [String] = [], missing: [String] = []
        var inBlock = false
        for raw in conf.components(separatedBy: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("<") && line.hasSuffix(">") {
                let tag = line.dropFirst().dropLast().lowercased()
                inBlock = !tag.hasPrefix("/") && tag != "connection"
                out.append(raw); continue
            }
            var t = tokenize(line)
            guard !inBlock, !t.isEmpty else { out.append(raw); continue }
            if t[0].hasPrefix("--") { t[0].removeFirst(2) }
            let key = t[0].lowercased()
            if key == "auth-user-pass", t.count > 1 { out.append("auth-user-pass"); continue }
            guard fileDirectives.contains(key), t.count > 1, t[1] != "[inline]", !(key == "dh" && t[1] == "none") else { out.append(raw); continue }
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

    /// Inline blocks (`<ca>`…`</ca>`) by tag, bodies trimmed. `<connection>` isn't a file block and is skipped.
    static func inlineBlocks(_ conf: String) -> [String: String] {
        var out: [String: String] = [:], cur: String?, body: [String] = []
        for raw in conf.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if let c = cur {
                if line.lowercased() == "</\(c)>" { out[c] = body.joined(separator: "\n"); cur = nil; body = [] } else { body.append(line) }
                continue
            }
            if line.hasPrefix("<"), line.hasSuffix(">"), !line.hasPrefix("</") {
                let tag = line.dropFirst().dropLast().lowercased()
                if tag != "connection" { cur = tag }
            }
        }
        return out
    }

    // MARK: Runtime state

    /// Where an openvpn WGToggle starts lives: the helper's root-owned copy, or Homebrew's (any version in its
    /// Cellar, so a daemon started before `brew upgrade` is still recognised).
    static func isExpectedBinary(_ path: String) -> Bool {
        let p = (path as NSString).resolvingSymlinksInPath
        return p == "\(Helper.dir)/openvpn" || ["/opt/homebrew/Cellar/openvpn/", "/usr/local/Cellar/openvpn/"].contains { p.hasPrefix($0) }
            || ["/opt/homebrew/sbin/openvpn", "/usr/local/sbin/openvpn", "/opt/homebrew/bin/openvpn", "/usr/local/bin/openvpn"].contains(p)
    }

    /// The identity rule (pure, tested): openvpn from an expected path; the PID file was written by root (it lives
    /// in a root-owned folder and openvpn writes it before dropping privileges with `user`, so the daemon itself
    /// may run as any user); and the process started no later than a second after the file was written (a
    /// reused PID belongs to a process that started later).
    static func isOurDaemon(comm: String, path: String?, started: Date, pidWritten: Date, pidFileByRoot: Bool) -> Bool {
        guard comm == "openvpn", let path, isExpectedBinary(path), pidFileByRoot else { return false }
        return started <= pidWritten.addingTimeInterval(1)
    }

    /// PID of the openvpn daemon WGToggle started for this tunnel, or nil. A PID file alone isn't proof: macOS
    /// reuses PIDs, so the process itself is checked (name, executable, start time). Cheap: no config reads.
    static func daemonPID(_ name: String) -> pid_t? {
        let path = pidPath(name)
        guard let s = try? String(contentsOfFile: path, encoding: .utf8),
              let pid = pid_t(s.trimmingCharacters(in: .whitespacesAndNewlines)), pid > 1,
              let attrs = try? FileManager.default.attributesOfItem(atPath: path),
              let written = attrs[.modificationDate] as? Date,
              let dirOwner = (try? FileManager.default.attributesOfItem(atPath: runDir))?[.ownerAccountID] as? NSNumber,
              let p = processInfo(pid) else { return nil }
        let byRoot = (attrs[.ownerAccountID] as? NSNumber)?.intValue == 0 && dirOwner.intValue == 0
        var buf = [CChar](repeating: 0, count: 4096)
        let exe = proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 ? String(cString: buf) : nil
        return isOurDaemon(comm: p.comm, path: exe, started: p.started, pidWritten: written, pidFileByRoot: byRoot) ? pid : nil
    }

    static func isRunning(_ name: String) -> Bool { daemonPID(name) != nil }

    static func waitGone(_ name: String, _ timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while isRunning(name) && Date() < deadline { Thread.sleep(forTimeInterval: 0.2) }
        return !isRunning(name)
    }

    struct Status: Codable, Equatable { var state: String; var localIP: String?; var rx: UInt64 = 0; var tx: UInt64 = 0; var since: Date? }

    /// Current state and counters (blocking, short timeout; call off the main thread). Uses this process's
    /// session for the tunnel, or asks the WGToggle process that holds it (the app, or a CLI mid-connect).
    /// nil while a login is in progress.
    static func query(_ name: String, timeout: TimeInterval = 3, socket: String? = nil) -> Status? {
        let path = socket ?? socketPath(name)
        guard FileManager.default.fileExists(atPath: path), !OVPNSession.connectInProgress(name) else { return nil }
        if let s = OVPNSession.open(name, path: path, wait: 0) { return s.status() }
        guard let reply = OVPNBroker.request(name, "query"), reply.hasPrefix("OK "),
              let st = try? JSONDecoder().decode(Status.self, from: Data(reply.dropFirst(3).utf8)) else { return nil }
        return st
    }

    /// Polite stop over the management session (no root), through whichever WGToggle process holds it.
    /// true when the daemon is gone.
    static func stop(_ name: String, timeout: TimeInterval = 10, socket: String? = nil) -> Bool {
        guard isRunning(name) else { return true }
        let path = socket ?? socketPath(name)
        if let s = OVPNSession.open(name, path: path, wait: 2) { s.requestStop() }
        else { _ = OVPNBroker.request(name, "stop") }
        let gone = waitGone(name, timeout)
        if gone { OVPNSession.existing(path)?.close() }
        return gone
    }

    // MARK: Launching (as root)

    /// Root shell function: prints the PID in pid file $1 only if that process is the openvpn WGToggle started
    /// with this very pid file (it's on its command line), so a reused PID is never signalled.
    static let pidCheck = #"""
        ovpn_pid() { local p; p=$(cat "$1" 2>/dev/null) || return 1; [[ "$p" =~ ^[0-9]+$ ]] || return 1
          /bin/ps -p "$p" -o args= 2>/dev/null | /usr/bin/grep -qF -- "--writepid $1" || return 1; echo "$p"; }
        """#

    /// Root script: `launch NAME USER CONFIG OPENVPN DNSSCRIPT` (DNSSCRIPT empty = the config has its own
    /// up/down scripts). Starts the daemon, waits for its management socket and hands the socket to USER.
    /// Shared by the admin path and the passwordless helper (installed root-owned as ovpn-launch).
    /// Files it creates are private (umask 077); the daemon log keeps this run and the previous one only.
    static let launchScript = #"""
        #!/bin/bash
        set -u
        umask 077
        NAME="$1"; U="$2"; CONF="$3"; OVPN="$4"; DNS="${5:-}"
        RUN=\#(runDir)
        \#(pidCheck)
        [[ "$NAME" =~ ^[a-zA-Z0-9_=+.-]{1,15}$ && "$U" =~ ^[a-zA-Z0-9._-]+$ ]] || { echo "invalid name or user" >&2; exit 2; }
        mkdir -p "$RUN" && chmod 755 "$RUN"
        SOCK="$RUN/$NAME.sock"; PID="$RUN/$NAME.pid"; LOG="$RUN/$NAME.log"
        if ovpn_pid "$PID" > /dev/null; then echo "$NAME is already running"; exit 1; fi
        rm -f "$SOCK" "$PID"
        [ -f "$LOG" ] && mv -f "$LOG" "$LOG.1"
        : > "$LOG" && chmod 600 "$LOG"
        args=(--config "$CONF" --daemon "wgtoggle-$NAME" --writepid "$PID" --log "$LOG"
              --management "$SOCK" unix --management-client-user "$U"
              --management-hold --management-query-passwords --auth-retry interact
              --setenv WGT_NAME "$NAME" --script-security 2 --persist-key)
        [ -n "$DNS" ] && args+=(--up "$DNS" --down "$DNS" --down-pre)
        "$OVPN" "${args[@]}" || { tail -20 "$LOG" 2>/dev/null; exit 1; }
        for i in $(seq 1 100); do [ -S "$SOCK" ] && break; sleep 0.1; done
        [ -S "$SOCK" ] || { echo "openvpn didn't open its management socket"; tail -20 "$LOG"; exit 1; }
        chown "$U" "$SOCK" && chmod 600 "$SOCK"
        chmod 644 "$PID"
        """#

    /// Root script: `stop NAME TERM|KILL`. Signals the tunnel's daemon only after checking it's really ours.
    /// Doesn't wait (the caller does, without holding the root lock the daemon's DNS script needs).
    static let stopScript = #"""
        #!/bin/bash
        set -u
        NAME="$1"; SIG="${2:-TERM}"
        RUN=\#(runDir)
        \#(pidCheck)
        [[ "$NAME" =~ ^[a-zA-Z0-9_=+.-]{1,15}$ && ( "$SIG" == TERM || "$SIG" == KILL ) ]] || { echo "invalid arguments" >&2; exit 2; }
        if p=$(ovpn_pid "$RUN/$NAME.pid"); then kill -"$SIG" "$p" || exit 1; echo "sent SIG$SIG to openvpn for $NAME"
        else echo "$NAME isn't running"; fi
        """#

    static func stopCommand(name: String, signal: String) -> String {
        "/bin/bash -c \(shellQuote(stopScript)) stop \(shellQuote(name)) \(signal)"
    }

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

    /// Up/down script for pushed DNS: `dhcp-option DOMAIN x` (or DOMAIN-SEARCH / DOMAIN-ROUTE) plus
    /// `dhcp-option DNS ip` become split DNS for those domains, with the same shared-domain markers as the
    /// WireGuard hooks, so several tunnels (of either kind) can share a domain. Without a pushed domain nothing
    /// changes: a global DNS takeover would break the other tunnels.
    /// openvpn runs it on its own schedule (reconnects too), so it takes the same root lock as every other
    /// resolver change; if the lock can't be had in 30 s it goes ahead rather than fail the tunnel.
    static func dnsScript(resolverDir R: String = SplitDNS.resolverDir, markerDir M: String = SplitDNS.markerDir,
                          wgRunDir W: String = "/var/run/wireguard", ovpnRunDir O: String = runDir, lock L: String = rootLock) -> String {
        #"""
        #!/bin/bash
        # WGToggle: pushed DNS for OpenVPN as split DNS (/etc/resolver/<domain>). Called by openvpn as --up/--down.
        if [ -z "${WGT_LOCKED:-}" ]; then
          WGT_LOCKED=1 /usr/bin/lockf -k -t 30 \#(L) /bin/bash "$0" "$@" && exit 0
        fi
        umask 022   # resolver files must be world-readable (openvpn runs us with the launch script's umask 077)
        R=\#(R); M=\#(M); W=\#(W); O=\#(O)
        \#(pidCheck)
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
          [ "$x" != "$i" ] && ovpn_pid "$O/$n.pid" > /dev/null && /sbin/ifconfig "$i" >/dev/null 2>&1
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
        var on: Int32 = 1   // a daemon that went away must not kill us with SIGPIPE
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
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

    /// The daemon closed the connection (or it failed): the session can't be used any more.
    private(set) var closed = false

    func send(_ line: String) -> Bool {
        let data = Array((line + "\n").utf8)
        let ok = fd >= 0 && data.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, data.count) } == data.count
        if !ok { closed = true }
        return ok
    }

    /// Next line, or nil on timeout/EOF (timeout 0 = only what has already arrived).
    func readLine(timeout: TimeInterval? = nil) -> String? {
        let deadline = Date().addingTimeInterval(timeout ?? self.timeout)
        while true {
            if let nl = buffer.firstIndex(of: 0x0A) {
                let line = String(decoding: buffer[buffer.startIndex..<nl], as: UTF8.self)
                buffer.removeSubrange(buffer.startIndex...nl)
                return line.hasSuffix("\r") ? String(line.dropLast()) : line
            }
            guard fd >= 0, !closed else { return nil }
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&pfd, 1, Int32(max(0, deadline.timeIntervalSinceNow) * 1000)) == 1 else { return nil }
            var chunk = [UInt8](repeating: 0, count: 4096)
            let n = Darwin.read(fd, &chunk, chunk.count)
            guard n > 0 else { closed = true; return nil }
            buffer.append(contentsOf: chunk[0..<n])
        }
    }

    /// Sends a command and returns its reply. Notifications (">…") go to `onNotify`; any other line that isn't
    /// this command's reply (a late acknowledgement of an earlier command, such as "SUCCESS: 'Auth' password
    /// entered, but not yet verified") is skipped: `accept` says what this command's reply lines look like.
    /// Multiline replies end with "END".
    func command(_ cmd: String, multiline: Bool = true, accept: (String) -> Bool = { _ in true },
                 onNotify: (String) -> Void = { _ in }) -> [String]? {
        while let l = readLine(timeout: 0) { if l.hasPrefix(">") { onNotify(l) } }   // whatever arrived since last time
        guard send(cmd) else { return nil }
        var lines: [String] = []
        while let l = readLine() {
            if l.hasPrefix(">") { onNotify(l); continue }
            if l.hasPrefix("ERROR:") && lines.isEmpty { return nil }
            if multiline {
                if l == "END" { return lines }
                if accept(l) { lines.append(l) }
            } else if accept(l) {
                return [l]
            }
        }
        return nil
    }

    /// Still connected? (Peeks without consuming anything; a closed peer reads as EOF.)
    func isAlive() -> Bool {
        guard fd >= 0, !closed else { return false }
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard poll(&pfd, 1, 0) == 1 else { return true }
        if pfd.revents & Int16(POLLHUP | POLLERR) != 0 { return false }
        var byte: UInt8 = 0
        return recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT) != 0
    }
}

/// One management connection per tunnel, for every WGToggle process of this user: OpenVPN serves one client at a
/// time, so the process that has the connection (the app, or a CLI while it connects) holds a per-user lock file
/// and answers the others over a private broker socket (`query`, `stop`, `ping`), instead of them queueing
/// behind it on the management socket. The connection stays open after connecting, so a server's later
/// re-authentication request is seen; it's kept in a pending file until a process that can ask the user answers
/// it, and answered off the query path, so status updates continue while a login dialog is open.
final class OVPNSession: @unchecked Sendable {
    private static let registry = NSLock()
    nonisolated(unsafe) private static var all: [String: OVPNSession] = [:]   // by socket path; guarded by registry
    /// Answers logins when a server re-authenticates a running tunnel (the app puts its dialogs here).
    static let reauthAsker = LockedBox<OVPNAsker>()
    /// The running daemon's PID for a tunnel (tests replace it: their fake servers have no daemon).
    nonisolated(unsafe) static var pidLookup: @Sendable (String) -> pid_t? = { OpenVPN.daemonPID($0) }
    /// Per-user coordination files (0700): NAME.lock, NAME.broker, NAME.pending.
    static let userDir = NSHomeDirectory() + "/Library/Caches/WGToggle/ovpn"
    static func lockPath(_ name: String) -> String { "\(userDir)/\(name).lock" }
    static func brokerPath(_ name: String) -> String { "\(userDir)/\(name).broker" }
    static func pendingPath(_ name: String) -> String { "\(userDir)/\(name).pending" }
    static func connectLockPath(_ name: String) -> String { "\(userDir)/\(name).connect" }

    /// Held by whoever is bringing the tunnel up, from before the daemon starts until the login is done, so no
    /// other WGToggle process (or the app's status poll) takes the management session in the meantime.
    static func takeConnectLock(_ name: String, wait: TimeInterval = 5) -> Int32? {
        try? FileManager.default.createDirectory(atPath: userDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let fd = Darwin.open(connectLockPath(name), O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return nil }
        let deadline = Date().addingTimeInterval(wait)
        while flock(fd, LOCK_EX | LOCK_NB) != 0 {
            if Date() >= deadline { Darwin.close(fd); return nil }
            Thread.sleep(forTimeInterval: 0.1)
        }
        return fd
    }
    static func releaseConnectLock(_ fd: Int32) { flock(fd, LOCK_UN); Darwin.close(fd) }

    static func connectInProgress(_ name: String) -> Bool {
        guard FileManager.default.fileExists(atPath: connectLockPath(name)) else { return false }
        guard let fd = takeConnectLock(name, wait: 0) else { return true }
        releaseConnectLock(fd)
        return false
    }

    /// The pending file holds login questions as "PID<TAB>line", PID being the daemon that asked. All access
    /// goes through flock on the file itself (other WGToggle processes append and take too).
    static func withPending<T>(_ name: String, _ body: (Int32) -> T) -> T? {
        try? FileManager.default.createDirectory(atPath: userDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let fd = Darwin.open(pendingPath(name), O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }
        guard flock(fd, LOCK_EX) == 0 else { return nil }
        defer { flock(fd, LOCK_UN) }
        return body(fd)
    }

    static func readAll(_ fd: Int32) -> String {
        lseek(fd, 0, SEEK_SET)
        var data = Data(), buf = [UInt8](repeating: 0, count: 4096)
        while true { let n = read(fd, &buf, buf.count); if n <= 0 { break }; data.append(contentsOf: buf[0..<n]) }
        return String(decoding: data, as: UTF8.self)
    }

    static func appendPending(_ name: String, pid: pid_t, _ line: String) {
        _ = withPending(name) { fd in
            lseek(fd, 0, SEEK_END)
            let b = Array("\(pid)\t\(line)\n".utf8)
            _ = b.withUnsafeBytes { write(fd, $0.baseAddress, b.count) }
        }
    }

    /// Next question from the daemon running now (lines from an earlier daemon are dropped).
    static func takePending(_ name: String, pid: pid_t?) -> String? {
        withPending(name) { fd -> String? in
            var lines = readAll(fd).split(separator: "\n").map(String.init)
            var found: String?
            while !lines.isEmpty && found == nil {
                let l = lines.removeFirst()
                let parts = l.split(separator: "\t", maxSplits: 1).map(String.init)
                if parts.count == 2, let p = pid, parts[0] == String(p) { found = parts[1] }
            }
            ftruncate(fd, 0); lseek(fd, 0, SEEK_SET)
            let rest = Array(lines.map { $0 + "\n" }.joined().utf8)
            _ = rest.withUnsafeBytes { write(fd, $0.baseAddress, rest.count) }
            return found
        } ?? nil
    }

    static func hasPending(_ name: String) -> Bool {
        ((try? FileManager.default.attributesOfItem(atPath: pendingPath(name)))?[.size] as? NSNumber)?.intValue ?? 0 > 0
    }

    static func clearPending(_ name: String) { _ = withPending(name) { fd in ftruncate(fd, 0) } }

    let name: String, path: String
    private let client: ManagementClient
    private let lock = NSLock()             // the management conversation and the socket's lifetime
    private var login: OVPNLogin            // first connect; guarded by lock
    private let lockFD: Int32
    private var brokerFD: Int32 = -1        // guarded by registry
    private var cancelled = false, loggingIn = false, authBusy = false, isClosed = false   // guarded by registry

    private init(name: String, path: String, client: ManagementClient, lockFD: Int32) {
        self.name = name; self.path = path; self.client = client; self.lockFD = lockFD
        login = OVPNLogin(name: name, account: "")
    }

    /// Takes the per-user lock for this tunnel without waiting; the open descriptor, or nil if another process
    /// (or another session in this one) has it.
    static func tryLock(_ name: String) -> Int32? {
        try? FileManager.default.createDirectory(atPath: userDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let fd = Darwin.open(lockPath(name), O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return nil }
        if flock(fd, LOCK_EX | LOCK_NB) == 0 { return fd }
        Darwin.close(fd)
        return nil
    }

    /// This process's session for the tunnel, connecting if this process can take the lock (retrying for up
    /// to `wait` seconds). nil if another WGToggle process holds it: use `OVPNBroker` then.
    static func open(_ name: String, path: String, wait: TimeInterval) -> OVPNSession? {
        if let s = existing(path) { return s }
        let deadline = Date().addingTimeInterval(wait)
        while true {
            if let s = existing(path) { return s }   // another thread of this process may have opened it meanwhile
            if let fd = tryLock(name) {
                var c = ManagementClient(path: path, timeout: 3)
                while c == nil && Date() < deadline { Thread.sleep(forTimeInterval: 0.2); c = ManagementClient(path: path, timeout: 3) }
                guard let c else { flock(fd, LOCK_UN); Darwin.close(fd); return nil }
                registry.lock()
                if let s = all[path] { registry.unlock(); c.close(); flock(fd, LOCK_UN); Darwin.close(fd); return s }
                let s = OVPNSession(name: name, path: path, client: c, lockFD: fd)
                all[path] = s
                registry.unlock()
                s.startBroker()
                if let ask = reauthAsker.get(), hasPending(name), !connectInProgress(name) { s.startAuthTask(ask) }
                return s
            }
            // Another process has it. A holder whose daemon went away lets go when asked.
            if OVPNBroker.request(name, "ping", timeout: 1) == "GONE" { continue }
            if Date() >= deadline { return nil }
            Thread.sleep(forTimeInterval: 0.2)
        }
    }

    static func existing(_ path: String) -> OVPNSession? {
        registry.lock()
        let s = all[path]
        registry.unlock()
        guard let s else { return nil }
        if !s.alive() { s.close(); return nil }
        return s
    }

    /// Runs `body` with the connection; nil when another thread is using it and `wait` is false.
    func with<T>(wait: Bool, _ body: (ManagementClient, inout OVPNLogin) -> T) -> T? {
        if wait { lock.lock() } else if !lock.try() { return nil }
        defer { lock.unlock() }
        guard !client.closed || wait else { return nil }
        return body(client, &login)
    }

    /// Connection still usable? Checked under the conversation lock; a session in use counts as alive.
    func alive() -> Bool {
        guard lock.try() else { return true }
        defer { lock.unlock() }
        return client.isAlive()
    }

    func cancel() { Self.registry.lock(); cancelled = true; Self.registry.unlock() }
    var isCancelled: Bool { Self.registry.lock(); defer { Self.registry.unlock() }; return cancelled }
    func resetCancel() { Self.registry.lock(); cancelled = false; Self.registry.unlock() }
    func setLoggingIn(_ v: Bool) { Self.registry.lock(); loggingIn = v; Self.registry.unlock() }

    /// Sessions with a login in progress right now (the menu offers to cancel them).
    static func loginsInProgress() -> [OVPNSession] {
        registry.lock(); defer { registry.unlock() }
        return all.values.filter(\.loggingIn).sorted { $0.name < $1.name }
    }

    /// Ends the session: waits for any conversation on the socket to finish (a login in progress gives up within
    /// a second once cancelled), then closes it, stops the broker and releases the per-user lock.
    func close() {
        Self.registry.lock()
        if isClosed { Self.registry.unlock(); return }
        isClosed = true; cancelled = true
        if Self.all[path] === self { Self.all[path] = nil }
        let b = brokerFD; brokerFD = -1
        Self.registry.unlock()
        lock.lock()
        client.close()
        lock.unlock()
        if b >= 0 { shutdown(b, SHUT_RDWR); Darwin.close(b); unlink(Self.brokerPath(name)) }
        flock(lockFD, LOCK_UN); Darwin.close(lockFD)
    }

    /// SIGTERM over the management connection. Waits for a conversation in progress (a status query takes
    /// seconds at most; a login gives up within a second once cancelled) rather than skipping the request.
    func requestStop() {
        cancel()
        _ = with(wait: !Thread.isMainThread) { m, _ in m.command("signal SIGTERM", multiline: false, accept: { $0.contains("signal") }) }
    }

    /// State and counters over this session; nil while it's busy (a login) or if the reply isn't valid.
    func status() -> OpenVPN.Status? {
        let result: (OpenVPN.Status?, Bool)? = with(wait: false) { m, _ -> (OpenVPN.Status?, Bool) in
            let st = query(m)
            return (st, st != nil || m.isAlive())
        }
        guard let (st, alive) = result else { return nil }   // busy logging in
        if !alive { close() }
        return st
    }

    private func query(_ m: ManagementClient) -> OpenVPN.Status? {
        func notify(_ line: String) { self.notification(line, m) }
        guard let stateLines = m.command("state", accept: { $0.first?.isNumber == true }, onNotify: { notify($0) }),
              let last = stateLines.last else { return nil }
        let f = last.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
        guard f.count > 1, let t = TimeInterval(f[0]) else { return nil }
        var st = OpenVPN.Status(state: f[1], localIP: f.count > 3 && !f[3].isEmpty ? f[3] : nil)
        st.since = Date(timeIntervalSince1970: t)
        guard let stats = m.command("load-stats", multiline: false, accept: { $0.hasPrefix("SUCCESS: nclients=") }, onNotify: { notify($0) })?.first
        else { return nil }
        for kv in stats.dropFirst("SUCCESS: ".count).split(separator: ",") {
            let p = kv.split(separator: "=")
            if p.count == 2, p[0] == "bytesin" { st.rx = UInt64(p[1]) ?? 0 }
            if p.count == 2, p[0] == "bytesout" { st.tx = UInt64(p[1]) ?? 0 }
        }
        return st
    }

    /// A notification on an established tunnel. A start hold is released; a login question is saved in the
    /// pending file, tagged with the daemon's PID (so it's never lost, even if this process can't ask the user,
    /// and never replayed to a later daemon), and answered by the auth task.
    private func notification(_ line: String, _ m: ManagementClient) {
        if line.hasPrefix(">HOLD:") { _ = m.send("hold release"); return }
        guard line.hasPrefix(">PASSWORD:"), let pid = Self.pidLookup(name) else { return }
        Log.info("\(name): OpenVPN asks to log in again")
        Self.appendPending(name, pid: pid, line)
        if let ask = Self.reauthAsker.get() { startAuthTask(ask) }
    }

    /// Answers pending login questions in the background: the dialog doesn't hold the management connection,
    /// only each answer sent does. Each run starts with fresh failure counts (one bad attempt hours ago mustn't
    /// count against today's), and it checks for questions that arrived while it was finishing before going idle.
    func startAuthTask(_ ask: @escaping OVPNAsker) {
        Self.registry.lock()
        if authBusy || isClosed { Self.registry.unlock(); return }
        authBusy = true
        Self.registry.unlock()
        DispatchQueue.global(qos: .userInitiated).async {
            let send: (String) -> Bool = { l in self.lock.lock(); defer { self.lock.unlock() }; return self.client.send(l) }
            var login = OVPNLogin(name: self.name, account: Credentials.account(tunnelNamed: self.name))
            while true {
                while let line = Self.takePending(self.name, pid: Self.pidLookup(self.name)) {
                    switch login.handle(line, send: send, ask: ask, isCancelled: { self.isCancelled }) {
                    case .authFailed?, .cancelled?:
                        Log.warn("\(self.name): re-authentication failed, stopping the tunnel")
                        Self.clearPending(self.name)
                        _ = send("signal SIGTERM")
                        Self.registry.lock(); self.authBusy = false; Self.registry.unlock()
                        return
                    default: break
                    }
                }
                Self.registry.lock()
                if !Self.hasPending(self.name) || self.isClosed { self.authBusy = false; Self.registry.unlock(); return }
                Self.registry.unlock()
            }
        }
    }

    // MARK: Broker (answers other WGToggle processes of this user)

    private func startBroker() {
        let p = Self.brokerPath(name)
        unlink(p)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return }
        var addr = sockaddr_un(); addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(p.utf8CString)
        guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else { Darwin.close(fd); return }
        withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: bytes.map { UInt8(bitPattern: $0) }) }
        let ok = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        guard ok == 0, chmod(p, 0o600) == 0, listen(fd, 4) == 0 else { Darwin.close(fd); return }
        Self.registry.lock(); brokerFD = fd; Self.registry.unlock()
        let t = Thread { [weak self] in
            while true {
                let c = accept(fd, nil, nil)
                guard c >= 0 else { return }
                guard let self else { Darwin.close(c); return }
                self.serve(c)
            }
        }
        t.start()
    }

    private func serve(_ c: Int32) {
        var on: Int32 = 1
        setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: 2, tv_usec: 0)
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var buf = [UInt8](repeating: 0, count: 64)
        let n = read(c, &buf, buf.count)
        let cmd = n > 0 ? String(decoding: buf[0..<n], as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines) : ""
        var reply: String
        switch cmd {
        case "ping":
            reply = alive() ? "OK" : "GONE"   // a daemon that exited has closed the connection
        case "query":
            if let st = status(), let d = try? JSONEncoder().encode(st) { reply = "OK " + String(decoding: d, as: UTF8.self) } else { reply = "BUSY" }
        case "stop": requestStop(); reply = "OK"
        default: reply = "ERROR unknown request"
        }
        let out = Array((reply + "\n").utf8)
        _ = out.withUnsafeBytes { write(c, $0.baseAddress, out.count) }
        Darwin.close(c)
        if reply == "GONE" { close() }
    }
}

/// Talks to the WGToggle process that holds a tunnel's management session (same user only: 0700 folder).
enum OVPNBroker {
    static func request(_ name: String, _ cmd: String, timeout: TimeInterval = 3) -> String? {
        guard let c = ManagementClient(path: OVPNSession.brokerPath(name), timeout: timeout) else { return nil }
        defer { c.close() }
        guard c.send(cmd) else { return nil }
        return c.readLine()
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

    /// Releases the start hold and answers login questions until the tunnel is up, fails or is cancelled.
    /// `timeout` covers waiting on the network only: time the user spends in a login dialog doesn't count.
    /// Runs off the main thread; `ask` may block while the user types.
    static func connect(_ name: String, ask: @escaping OVPNAsker, timeout: TimeInterval = 60, socket: String? = nil) -> OVPNResult {
        guard let s = OVPNSession.open(name, path: socket ?? socketPath(name), wait: timeout) else {
            return .failed("couldn't reach openvpn's management socket")
        }
        let account = Credentials.account(tunnelNamed: name)
        s.resetCancel()
        s.setLoggingIn(true)
        defer { s.setLoggingIn(false) }
        let result = s.with(wait: true) { m, login -> OVPNResult in
            login = OVPNLogin(name: name, account: account)
            _ = m.send("state on")
            _ = m.send("hold release")
            let start = Date()
            while true {
                if s.isCancelled { _ = m.send("signal SIGTERM"); return .cancelled }
                let left = timeout + login.askedFor + start.timeIntervalSinceNow
                guard left > 0 else { _ = m.send("signal SIGTERM"); return .failed("timed out waiting for the connection") }
                guard let line = m.readLine(timeout: min(1, left)) else {
                    if m.closed { return .failed("openvpn closed the management connection") }
                    continue
                }
                guard let r = login.handle(line, send: { m.send($0) }, ask: ask, isCancelled: { s.isCancelled }) else { continue }
                if r == .connected { _ = m.send("state off") } else { _ = m.send("signal SIGTERM") }
                return r
            }
        } ?? .failed("busy")
        if result != .connected { s.close() }
        return result
    }
}

/// Answers OpenVPN's login questions: the first connect and later re-authentication of a running tunnel.
struct OVPNLogin {
    let name: String, account: String
    var authFailures = 0, keyFailures = 0
    var askedFor: TimeInterval = 0   // time spent waiting for the user
    var pendingCRV1: (echo: Bool, state: String, user: String, text: String)?

    var isCancelled = false          // set from the caller on each line

    private mutating func asking(_ ask: OVPNAsker, _ p: OVPNPrompt) -> OVPNAnswer? {
        if isCancelled { return nil }   // never open a dialog for a connect that's being stopped
        let t = Date()
        defer { askedFor -= t.timeIntervalSinceNow }
        return ask(p)
    }

    /// One management line; nil = keep going.
    mutating func handle(_ line: String, send: (String) -> Bool, ask: OVPNAsker, isCancelled: () -> Bool = { false }) -> OVPNResult? {
        self.isCancelled = isCancelled()
        if line.hasPrefix(">HOLD:") { _ = send("hold release"); return nil }
        if line.hasPrefix(">STATE:") {
            let f = line.dropFirst(7).split(separator: ",", omittingEmptySubsequences: false)
            if f.count > 1 && f[1] == "CONNECTED" { authFailures = 0; keyFailures = 0; return .connected }
            if f.count > 1 && f[1] == "EXITING" { return authFailures > 0 ? .authFailed : .failed("openvpn exited") }
            return nil
        }
        if line.hasPrefix(">FATAL:") { return .failed(String(line.dropFirst(7))) }
        guard line.hasPrefix(">PASSWORD:") else { return nil }
        let keyAccount = account + "-key"

        if line.contains("Verification Failed: 'Auth'") {
            if let crv = OpenVPN.parseCRV1(line) { pendingCRV1 = crv; return nil }   // the server asks for a second factor
            authFailures += 1
            Credentials.forget(account)
            return authFailures >= 3 ? .authFailed : nil
        }
        if line.contains("Verification Failed: 'Private Key'") {
            keyFailures += 1
            Credentials.forget(keyAccount)
            return keyFailures >= 3 ? .authFailed : nil
        }
        if line.contains("Need 'Private Key' password") {
            let stored = keyFailures == 0 ? Credentials.load(keyAccount).map { OVPNAnswer(password: $0.password) } : nil
            guard let a = stored ?? asking(ask, .keyPassphrase(tunnel: name, retry: keyFailures > 0)) else { return .cancelled }
            if a.remember { Credentials.save(keyAccount, username: "", password: a.password) }
            _ = send("password \"Private Key\" \(OpenVPN.quote(a.password))")
            return nil
        }
        guard line.contains("Need 'Auth' username/password") else { return nil }
        if let crv = pendingCRV1 {
            pendingCRV1 = nil
            guard let a = asking(ask, .dynamicChallenge(tunnel: name, text: crv.text, echo: crv.echo)) else { return .cancelled }
            _ = send("username \"Auth\" \(OpenVPN.quote(crv.user))")
            _ = send("password \"Auth\" \(OpenVPN.quote("CRV1::\(crv.state)::\(a.response)"))")
            return nil
        }
        let sc = OpenVPN.parseStaticChallenge(line)
        let stored = authFailures == 0 ? Credentials.load(account) : nil
        var a: OVPNAnswer
        if let stored, sc == nil {
            a = OVPNAnswer(username: stored.username, password: stored.password)
        } else {
            guard let asked = asking(ask, .login(tunnel: name, challenge: sc?.text, echo: sc?.echo ?? false, retry: authFailures > 0))
            else { return .cancelled }
            a = asked
            if let stored, a.username.isEmpty, a.password.isEmpty { a.username = stored.username; a.password = stored.password }
        }
        if a.remember { Credentials.save(account, username: a.username, password: a.password) }
        else if stored == nil || authFailures > 0 { Credentials.forget(account) }
        let password = sc != nil
            ? "SCRV1:\(Data(a.password.utf8).base64EncodedString()):\(Data(a.response.utf8).base64EncodedString())"
            : a.password
        _ = send("username \"Auth\" \(OpenVPN.quote(a.username))")
        _ = send("password \"Auth\" \(OpenVPN.quote(password))")
        return nil
    }
}

// MARK: - Keychain

/// Logins and key passphrases in the user's login Keychain (generic passwords). They belong to the server and
/// trust the config describes, not to the tunnel's name: renaming keeps them, and a config that points at another
/// server, trusts another CA or uses another client certificate never gets them. Two accounts on the same server
/// can be kept apart with a comment in the config: `# wgtoggle-login: work`.
enum Credentials {
    static let service = "WGToggle OpenVPN"

    /// Text that identifies whom a config logs in to: where it connects, how it verifies the server (CA, names,
    /// fingerprints, remote-cert-tls), its client certificate, and an optional login label. Public material only.
    static func identity(_ conf: String) -> String {
        let keys: Set<String> = ["remote", "port", "proto", "verify-x509-name", "remote-cert-tls", "verify-hash", "peer-fingerprint"]
        var parts = OpenVPN.directives(conf).filter { keys.contains($0[0]) }.map { $0.joined(separator: " ").lowercased() }
        let blocks = OpenVPN.inlineBlocks(conf)
        for tag in ["ca", "cert", "pkcs12", "peer-fingerprint"] {
            if let b = blocks[tag] { parts.append("\(tag)-block " + sha256(Data(b.filter { !$0.isWhitespace }.utf8))) }
        }
        for line in conf.split(whereSeparator: \.isNewline) {
            let l = line.trimmingCharacters(in: .whitespaces)
            if l.lowercased().hasPrefix("# wgtoggle-login:") { parts.append("login " + l.dropFirst("# wgtoggle-login:".count).trimmingCharacters(in: .whitespaces)) }
        }
        return parts.sorted().joined(separator: "\n")
    }

    static func account(forConfig conf: String) -> String { "login-" + sha256(Data(identity(conf).utf8)).prefix(32) }

    /// The 1.17 account (remote/port/proto/verify-x509-name only), for moving logins saved then.
    static func v1Account(forConfig conf: String) -> String {
        let id = OpenVPN.directives(conf).filter { ["remote", "port", "proto", "verify-x509-name"].contains($0[0]) }
            .map { $0.joined(separator: " ").lowercased() }.sorted().joined(separator: "\n")
        return "server-" + sha256(Data(id.utf8)).prefix(32)
    }

    /// `WGToggle ovpnidentity CONFIG` (the helper's root copy, for root-owned configs the user can't read):
    /// prints the account and the 1.17 account; no secrets.
    static func identityMain(_ args: [String]) -> Int32 {
        guard let p = args.first, let c = try? String(contentsOfFile: p, encoding: .utf8) else { return 2 }
        print("\(account(forConfig: c)) \(v1Account(forConfig: c))")
        return 0
    }

    /// Last account computed per tunnel name, for prefilling dialogs without reading configs on the main thread.
    static let known = LockedBox<[String: String]>()

    /// (account, older accounts to move logins from).
    static func accounts(tunnelNamed name: String) -> (account: String, older: [String]) {
        guard let t = listTunnels().first(where: { $0.name == name && $0.isOpenVPN }) else { return ("tunnel-" + name, []) }
        var pair: (String, String)?
        if t.path.hasPrefix(OpenVPN.rootConfigDir + "/") && !FileManager.default.isReadableFile(atPath: t.path) {
            if Helper.isInstalled && Helper.installedVersion >= 14, let out = try? Helper.run(["ovpn-identity", name]) {
                let f = out.split(separator: " ").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                if f.count == 2, f.allSatisfy({ $0.range(of: "^[a-z]+-[0-9a-f]{32}$", options: .regularExpression) != nil }) { pair = (f[0], f[1]) }
            }
            if pair == nil, let meta = configText(t) { pair = (v1Account(forConfig: meta), v1Account(forConfig: meta)) }   // older helper
        } else if var c = configText(t) {
            // the identity covers <pkcs12>: use the whole config even when its key part lives in the Keychain
            if KeyVault.isStripped(c), let key = KeyVault.load(name) { c = KeyVault.merge(c, key: key) }
            pair = (account(forConfig: c), v1Account(forConfig: c))
        }
        guard let (a, v1) = pair else { return ("tunnel-" + name, []) }
        var k = known.get() ?? [:]; k[name] = a; known.set(k)
        return (a, [v1, name].filter { $0 != a })
    }

    static func account(tunnelNamed name: String) -> String {
        let a = accounts(tunnelNamed: name)
        migrate(from: a.older, to: a.account)
        return a.account
    }

    /// Moves logins saved under older accounts. The old entry is removed only after the new one was saved and
    /// read back intact, so a Keychain failure never loses a login.
    static func migrate(from older: [String], to account: String) {
        for suffix in ["", "-key"] where load(account + suffix) == nil {
            for old in older {
                guard let l = load(old + suffix) else { continue }
                if save(account + suffix, username: l.username, password: l.password) { forget(old + suffix) }
                break
            }
        }
    }

    /// When a tunnel is removed: forget its logins (current and older accounts) unless another tunnel uses them.
    static func forgetIfUnused(_ removed: Tunnel) {
        let mine = accounts(tunnelNamed: removed.name)
        let others = listTunnels().filter { $0.isOpenVPN && $0.path != removed.path }.map { accounts(tunnelNamed: $0.name) }
        let inUse = Set(others.flatMap { [$0.account] + $0.older })
        for a in [mine.account] + mine.older where !inUse.contains(a) { forget(a); forget(a + "-key") }
        forget(removed.name); forget(removed.name + "-key")
    }

    /// Saves (updating an existing item in place) and reads it back: true only if the Keychain now holds exactly this.
    @discardableResult
    static func save(_ account: String, username: String, password: String) -> Bool {
        let data = Data("\(username)\n\(password)".utf8)
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccount as String: account]
        var st = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if st == errSecItemNotFound {
            var add = query
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlocked
            st = SecItemAdd(add as CFDictionary, nil)
        }
        guard st == errSecSuccess, let back = load(account), back.username == username, back.password == password else {
            Log.warn("keychain: couldn't save login for \(account) (\(st))")
            return false
        }
        return true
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
    static func start(_ t: Tunnel, asRoot: (String) throws -> String, ask: @escaping OVPNAsker) throws -> String {
        guard let ovpn = binary() else {
            throw NSError(domain: "WGToggle", code: 1, userInfo: [NSLocalizedDescriptionKey: "openvpn isn't installed (brew install openvpn)"])
        }
        let text = configText(t)
        if let text { let p = policy(text); if !p.refused.isEmpty { throw refusal(t.name, p) } }
        guard let connectLock = OVPNSession.takeConnectLock(t.name) else {
            throw NSError(domain: "WGToggle", code: 1, userInfo: [NSLocalizedDescriptionKey: "\(t.name) is already being connected"])
        }
        defer { OVPNSession.releaseConnectLock(connectLock) }
        OVPNSession.clearPending(t.name)   // questions from an earlier daemon don't apply to this one
        var out = ""
        if Helper.isInstalled && Helper.installedVersion >= 12 && t.path.hasPrefix(rootConfigDir + "/") {
            out += try Helper.run(["ovpn-up", t.name])   // the helper checks the policy again on the root-owned file
        } else {
            let c = try KeyVault.connectPath(t)
            defer { c.cleanup() }   // the daemon has read it by the time the launch returns; --persist-key keeps the key
            out += try asRoot(launchCommand(name: t.name, config: c.path, user: NSUserName(), openvpn: ovpn,
                                            ownScripts: text.map(hasOwnUpDown) ?? false))
        }
        Helper.invalidateCache()
        let result = connect(t.name, ask: ask)
        if result == .connected { Log.info("\(t.name): OpenVPN connected"); return out }
        let (code, why): (Int, String)
        switch result {
        case .cancelled: (code, why) = (-128, "login cancelled")
        case .authFailed: (code, why) = (1, "\(t.name): login failed (wrong username, password, code or passphrase)")
        case .failed(let w): (code, why) = (1, "\(t.name): \(w)")
        case .connected: (code, why) = (0, "")
        }
        // The daemon must not outlive a failed login. If it does, say so: the tunnel then shows as up and
        // `wgtoggle down` (or the menu) can retry.
        var cleanup = ""
        switch stop(t, asRoot: asRoot) {
        case .stopped, .alreadyStopped: break
        case .timedOut: cleanup = "; openvpn is still running after SIGKILL"
        case .failed(let e): cleanup = "; also couldn't stop openvpn: \(e)"
        }
        if !cleanup.isEmpty { Log.error("\(t.name): \(why)\(cleanup)") }
        throw NSError(domain: "WGToggle", code: cleanup.isEmpty ? code : 1,
                      userInfo: [NSLocalizedDescriptionKey: why + cleanup + (cleanup.isEmpty ? "" : " (disconnect it to retry)")])
    }

    enum StopResult: Equatable { case stopped, alreadyStopped, timedOut, failed(String) }

    /// Stops the daemon and checks it's gone: politely over the management session, then SIGTERM as root, then
    /// SIGKILL as root (after which split DNS is repaired, since the daemon's down script couldn't run). Root steps
    /// only signal a process verified to be this tunnel's openvpn, and never wait while holding the root lock.
    static func stop(_ t: Tunnel, asRoot: (String) throws -> String) -> StopResult {
        guard isRunning(t.name) else { OVPNSession.existing(socketPath(t.name))?.close(); return .alreadyStopped }
        if stop(t.name) { return .stopped }
        let helper = Helper.isInstalled && Helper.installedVersion >= 12
        do {
            Log.warn("\(t.name): openvpn didn't stop on request, sending SIGTERM")
            _ = try helper ? Helper.run(["ovpn-down", t.name]) : asRoot(stopCommand(name: t.name, signal: "TERM"))
            if waitGone(t.name, 8) { return .stopped }
            Log.warn("\(t.name): openvpn ignored SIGTERM, sending SIGKILL")
            _ = try helper ? Helper.run(["ovpn-kill", t.name])
                           : asRoot(stopCommand(name: t.name, signal: "KILL") + "; sleep 0.5; /bin/bash -c \(shellQuote(SplitDNS.repairScript()))")
        } catch {
            return .failed(error.localizedDescription)
        }
        return waitGone(t.name, 3) ? .stopped : .timedOut
    }
}
