import Foundation

// MARK: - Kill switch (per tunnel)
//
// Traffic meant for a protected tunnel may only leave through that tunnel's own interface: not Wi-Fi or
// Ethernet, and not another VPN. Rules live in macOS's own pf firewall, in the `com.apple/wgtoggle` anchor
// (the default /etc/pf.conf already evaluates `com.apple/*`, so nothing system-wide is edited). They don't
// name physical interfaces, so a USB or Thunderbolt adapter plugged in later is covered too.
//
// Two kinds of protection, picked per tunnel from what it routes:
// - Private networks (e.g. 10.20.0.0/16): those networks only through the tunnel; everything else is untouched.
// - Full tunnel (0.0.0.0/0, ::/0, or close to it): all traffic only through the tunnel (IPv4 and IPv6), except
//   loopback, DHCP, IPv6 neighbour discovery, the VPN servers, your own exceptions, and (standard mode only) the
//   local network. DNS outside the tunnel only goes to resolvers you allow. Only one full tunnel can be protected.
// Rules keep no connection state (so nothing they once allowed outlives them), and loading them cuts existing
// connections to the networks they protect.
// The rules depend on which interface each tunnel has, so they're reloaded whenever a protected tunnel goes up
// or down, and checked (and reloaded if missing) after wake, network changes and periodically.
// pf rules don't survive a reboot, so a mistake can't lock anyone out for good.

enum KillSwitch {
    static let key = "killSwitchTunnels"
    static let anchor = "com.apple/wgtoggle"
    /// Written by root when rules are loaded; /var/run is cleared at boot, so it also says "active since boot".
    static let stateFile = "/var/run/wgtoggle-killswitch"
    /// Boot-time enforcement (passwordless mode): a root LaunchDaemon loads the "everything down" form of the
    /// last policy at startup, before anyone logs in. The policy it loads lives in `bootFile` (root-only).
    static let bootPlist = "/Library/LaunchDaemons/com.wgtoggle.killswitch.plist"
    static let bootFile = "/var/db/wgtoggle-killswitch.boot"
    static var bootEnabled: Bool { FileManager.default.fileExists(atPath: bootPlist) }

    static let bootPlistText = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
          <key>Label</key><string>com.wgtoggle.killswitch</string>
          <key>ProgramArguments</key><array><string>/usr/bin/lockf</string><string>-k</string><string>-t</string><string>120</string>
            <string>\(rootLock)</string><string>/bin/bash</string><string>\(Helper.dir)/killswitch.sh</string><string>--boot</string></array>
          <key>RunAtLoad</key><true/>
          <key>WatchPaths</key><array><string>/var/run/resolv.conf</string></array>
        </dict></plist>
        """

    static var tunnels: Set<String> {
        get { Set(UserDefaults.standard.stringArray(forKey: key) ?? []) }
        set { UserDefaults.standard.set(Array(newValue).sorted(), forKey: key) }
    }

    /// What pf was last told to enforce (root-written); empty = off.
    static var activeRules: [String] {
        ((try? String(contentsOfFile: stateFile, encoding: .utf8)) ?? "").split(separator: "\n").map(String.init)
    }
    static var isActive: Bool { FileManager.default.fileExists(atPath: stateFile) }

    /// Strict: full tunnels don't except the local network either.
    static var strict: Bool {
        get { UserDefaults.standard.bool(forKey: "killSwitchStrict") }
        set { UserDefaults.standard.set(newValue, forKey: "killSwitchStrict") }
    }
    /// Networks always allowed outside the tunnel (e.g. a printer subnet in strict mode).
    static var exceptions: [String] {
        get { UserDefaults.standard.stringArray(forKey: "killSwitchExceptions") ?? [] }
        set { UserDefaults.standard.set(newValue, forKey: "killSwitchExceptions") }
    }
    /// DNS resolvers a full tunnel that's down may use to find its server again.
    static var resolvers: [String] {
        get { UserDefaults.standard.stringArray(forKey: "killSwitchResolvers") ?? [] }
        set { UserDefaults.standard.set(newValue, forKey: "killSwitchResolvers") }
    }

    struct PolicyError: Error, LocalizedError { let errorDescription: String? }

    /// A route this short covers (nearly) everything: the tunnel is a full tunnel.
    static func isFull(_ c: (bytes: [UInt8], bits: Int)) -> Bool { c.bits < (c.bytes.count == 4 ? 8 : 16) }

    /// Rule tokens for the root script, most specific network first so a broader tunnel's pass rule can't let a
    /// narrower tunnel's traffic out:
    ///   srv:P:PORT:IP   a VPN server (any tunnel's): only its protocol (udp/tcp) and port
    ///   allow:NET       an exception you added
    ///   net:NET[@IFACE] NET only through IFACE (no IFACE: the tunnel is down, NET is blocked)
    ///   full[@IFACE]    everything only through IFACE
    ///   lan             (standard mode) the local network stays reachable outside a full tunnel
    ///   dns:IP          a resolver a full tunnel that's down may use
    ///   host:P:PORT:NAME=IP,IP a server known by name and its addresses (resolved again at startup)
    static func tokens(for chosen: [(tunnel: Tunnel, routes: [String], iface: String?)], servers: [(proto: String, port: Int, ip: String)],
                       serverNames: [(proto: String, port: Int, host: String, ips: [String])] = [],
                       exceptions: [String] = [], resolvers: [String] = [], strict: Bool = false) throws -> [String] {
        var nets: [(net: String, bits: Int, iface: String?)] = [], full: [String] = []
        for c in chosen {
            var isFullTunnel = false
            for r in c.routes {
                guard let p = parseCIDR(r) else { continue }
                if isFull(p) { isFullTunnel = true; continue }
                nets.append((r, p.bits, c.iface))
            }
            if isFullTunnel { full.append(c.iface.map { "full@\($0)" } ?? "full") }
        }
        if full.count > 1 {
            let names = chosen.filter { $0.routes.contains { parseCIDR($0).map(isFull) ?? false } }.map(\.tunnel.name)
            throw PolicyError(errorDescription: "only one full tunnel can be protected (\(names.joined(separator: ", "))): otherwise one would carry the other's traffic when it's down")
        }
        let allow = Array(Set(servers.map { "srv:\($0.proto):\($0.port):\($0.ip)" })).sorted()
            + Array(Set(serverNames.filter { !Hops.isIP($0.host) }.map { "host:\($0.proto):\($0.port):\($0.host)=\($0.ips.sorted().joined(separator: ","))" })).sorted()
            + Array(Set(exceptions)).sorted().map { "allow:\($0)" }
        // most specific first; for the same network, a tunnel that's up (pass) before the block
        let netTokens = nets.sorted { a, b in
            if a.bits != b.bits { return a.bits > b.bits }
            if (a.iface != nil) != (b.iface != nil) { return a.iface != nil }
            return a.net < b.net
        }.map { n in n.iface.map { "net:\(n.net)@\($0)" } ?? "net:\(n.net)" }
        var seen = Set<String>()
        let fullExtras = full.isEmpty ? [] : (strict ? [] : ["lan"]) + resolvers.sorted().map { "dns:\($0)" }
        return (allow + netTokens + full.sorted() + fullExtras).filter { seen.insert($0).inserted }
    }

    /// Root script: `killswitch TOKEN...` loads the rules (no args = turn off). Shared by the admin path and the
    /// passwordless helper (installed root-owned as killswitch.sh). `killswitch --status` checks pf is enabled and
    /// the anchor really holds rules (exit 0 = intact, 3 = not).
    static let script = #"""
        #!/bin/bash
        set -euo pipefail
        A=\#(anchor); STATE=\#(stateFile); TOKEN=/var/db/wgtoggle-pf.token
        if [ "${1:-}" = "--status" ]; then
          # one line "state=…" (always exit 0): off | pf-disabled | anchor-not-evaluated | rules-missing | rules-modified | enforced
          [ -s "$STATE" ] || { echo "state=off"; exit 0; }
          /sbin/pfctl -s info 2>/dev/null | grep -q "Status: Enabled" || { echo "state=pf-disabled"; exit 0; }
          /sbin/pfctl -s rules 2>/dev/null | grep -q '^anchor "com.apple/\*"' || { echo "state=anchor-not-evaluated"; exit 0; }
          live=$(/sbin/pfctl -a "$A" -s rules 2>/dev/null)
          [ -n "$live" ] || { echo "state=rules-missing"; exit 0; }
          [ ! -e "$STATE.incomplete" ] || { echo "state=incomplete"; exit 0; }
          [ "$(printf '%s\n' "$live" | /usr/bin/shasum -a 256 | cut -c1-64)" = "$(cat "$STATE.sum" 2>/dev/null)" ] || { echo "state=rules-modified"; exit 0; }
          # a rule pf evaluates before Apple's anchors can let traffic past ours: a "pass … quick", or another anchor
          /sbin/pfctl -s rules 2>/dev/null | awk '/^anchor "com\.apple\/\*"/ {exit} /^pass .* quick/ || /^anchor / {f=1; exit} END {exit !f}' \
            && { echo "state=overridden"; exit 0; }
          echo "state=enforced"; exit 0
        fi
        BOOT=\#(bootFile)
        # at startup (LaunchDaemon, under the root lock): the saved policy, every tunnel treated as down. Also run
        # again when DNS settings change (network up), so servers known by name get their current addresses; once
        # WGToggle has loaded its own policy after startup, these runs leave it alone.
        booting=0
        if [ "${1:-}" = "--boot" ]; then
          [ -s "$BOOT" ] || exit 0
          [ "$(cat "$STATE.source" 2>/dev/null || echo boot)" = boot ] || { echo "policy loaded by WGToggle since startup; leaving it"; exit 0; }
          set -- $(cat "$BOOT")
          [ $# -gt 0 ] || exit 0
          booting=1
        fi
        print_only=0; if [ "${1:-}" = "--print" ]; then print_only=1; shift; fi
        v4='^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; v6='^[0-9a-fA-F:]+$'; ifre='^utun[0-9]+$'
        allow=""; rules=""; full_up=""; full_down=0; lan=0; dns=""; kill=""
        for t in "$@"; do
          case "$t" in
            allow:*) ip="${t#allow:}"; a="${ip%/*}"
              [[ "$ip" != */* || "${ip#*/}" =~ ^[0-9]{1,3}$ ]] || { echo "invalid address: $t" >&2; exit 2; }
              if [[ "$a" =~ $v4 ]]; then allow="$allow"$'\n'"pass out quick inet from any to $ip no state"
              elif [[ "$a" =~ $v6 ]]; then allow="$allow"$'\n'"pass out quick inet6 from any to $ip no state"
              else echo "invalid address: $t" >&2; exit 2; fi ;;
            srv:*) rest="${t#srv:}"; p="${rest%%:*}"; rest="${rest#*:}"; port="${rest%%:*}"; ip="${rest#*:}"
              [[ "$p" == udp || "$p" == tcp ]] && [[ "$port" =~ ^[0-9]{1,5}$ ]] && (( port >= 1 && port <= 65535 )) || { echo "invalid server: $t" >&2; exit 2; }
              if [[ "$ip" =~ $v4 ]]; then allow="$allow"$'\n'"pass out quick inet proto $p from any to $ip port $port no state"
              elif [[ "$ip" =~ $v6 ]]; then allow="$allow"$'\n'"pass out quick inet6 proto $p from any to $ip port $port no state"
              else echo "invalid server: $t" >&2; exit 2; fi ;;
            dns:*) ip="${t#dns:}"
              [[ "$ip" =~ $v4 || "$ip" =~ $v6 ]] || { echo "invalid resolver: $t" >&2; exit 2; }
              dns="$dns $ip" ;;
            lan) lan=1 ;;
            net:*) n="${t#net:}"; ifc=""
              if [[ "$n" == *@* ]]; then ifc="${n#*@}"; n="${n%@*}"; [[ "$ifc" =~ $ifre ]] || { echo "invalid interface: $t" >&2; exit 2; }; fi
              ip="${n%/*}"; len="${n#*/}"
              [[ "$n" == */* && "$len" =~ ^[0-9]{1,3}$ ]] || { echo "invalid network: $t" >&2; exit 2; }
              if [[ "$ip" =~ $v4 ]]; then fam=inet; elif [[ "$ip" =~ $v6 ]]; then fam=inet6; else echo "invalid network: $t" >&2; exit 2; fi
              if [ -n "$ifc" ]; then rules="$rules"$'\n'"pass out quick on $ifc $fam from any to $n no state"; fi
              rules="$rules"$'\n'"block return out quick $fam from any to $n"
              if [ $fam = inet ]; then kill="$kill 0.0.0.0/0@$n"; else kill="$kill ::/0@$n"; fi ;;
            full) full_down=1; kill="$kill 0.0.0.0/0@0.0.0.0/0 ::/0@::/0" ;;
            full@*) ifc="${t#full@}"; [[ "$ifc" =~ $ifre ]] || { echo "invalid interface: $t" >&2; exit 2; }; full_up="$full_up $ifc"
              kill="$kill 0.0.0.0/0@0.0.0.0/0 ::/0@::/0" ;;
            host:*) rest="${t#host:}"; p="${rest%%:*}"; rest="${rest#*:}"; port="${rest%%:*}"; hn="${rest#*:}"; known=""
              if [[ "$hn" == *=* ]]; then known="${hn#*=}"; hn="${hn%%=*}"; fi
              [[ "$p" == udp || "$p" == tcp ]] && [[ "$port" =~ ^[0-9]{1,5}$ ]] && [[ "$hn" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]] \
                || { echo "invalid server name: $t" >&2; exit 2; }
              # a server known by name: its addresses when WGToggle last looked them up; at startup it's resolved
              # again and, when that works, only the new addresses are allowed (old ones would stay open otherwise)
              ips="${known//,/ }"
              if [ "$booting" = 1 ]; then
                fresh=$(/usr/bin/dscacheutil -q host -a name "$hn" 2>/dev/null | awk '/^ip(v6)?_address:/ {print $2}')
                [ -z "$fresh" ] || ips="$fresh"
              fi
              for ip in $ips; do
                if [[ "$ip" =~ $v4 ]]; then allow="$allow"$'\n'"pass out quick inet proto $p from any to $ip port $port no state"
                elif [[ "$ip" =~ $v6 ]]; then allow="$allow"$'\n'"pass out quick inet6 proto $p from any to $ip port $port no state"
                else echo "invalid server address: $t" >&2; exit 2; fi
              done ;;
            *) echo "invalid rule: $t" >&2; exit 2 ;;
          esac
        done
        if [ $# -eq 0 ] && [ $print_only = 0 ]; then
          # every step is checked; on a failure the state files stay, so status still shows the rules and a retry works
          /sbin/pfctl -q -a "$A" -F all 2>/dev/null || true
          [ -z "$(/sbin/pfctl -a "$A" -s rules 2>/dev/null)" ] || { echo "the kill switch rules couldn't be removed" >&2; exit 1; }
          if [ -s "$TOKEN" ] && /sbin/pfctl -s References 2>/dev/null | grep -qw "$(cat "$TOKEN")"; then
            /sbin/pfctl -q -X "$(cat "$TOKEN")" 2>/dev/null || true
            ! /sbin/pfctl -s References 2>/dev/null | grep -qw "$(cat "$TOKEN")" || { echo "rules removed, but pf's reference couldn't be released" >&2; exit 1; }
          fi
          rm -f "$TOKEN" "$STATE" "$STATE.sum" "$STATE.incomplete"; echo app > "$STATE.source"
          if [ -f \#(bootPlist) ]; then : > "$BOOT"; fi   # nothing to protect at startup either
          echo "kill switch off"; exit 0
        fi
        rules_text() {
          echo "pass out quick on lo0 all no state"
          echo "$allow"
          echo "$rules"
          if [ -n "$full_up" ] || [ $full_down = 1 ]; then
            for i in $full_up; do echo "pass out quick on $i all no state"; done
            echo "pass out quick inet proto udp from any port 68 to any port 67 no state"
            echo "pass out quick inet6 proto udp from fe80::/10 port 546 to ff02::1:2 port 547 no state"
            # IPv6 neighbour discovery and router solicitation only (not ping or anything else over ICMPv6)
            echo "pass out quick inet6 proto icmp6 from any to { fe80::/10 ff02::/16 } icmp6-type { neighbrsol neighbradv routersol } no state"
            if [ $lan = 1 ]; then
              echo "pass out quick inet from any to { 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 224.0.0.0/4 255.255.255.255 } no state"
              echo "pass out quick inet6 from any to { fe80::/10 fc00::/7 ff00::/8 } no state"
            fi
            # a protected full tunnel that's down may only use the resolvers you allowed to find its server again
            if [ -z "$full_up" ]; then for r in $dns; do echo "pass out quick proto { udp tcp } from any to $r port 53 no state"; done; fi
            echo "block return out quick all"
          fi
        }
        if [ $print_only = 1 ]; then rules_text | sed '/^$/d'; exit 0; fi
        rules_text | sed '/^$/d' | /sbin/pfctl -q -a "$A" -f -
        # Enable pf with our own reference (released when we turn off, so other users of pf aren't affected).
        if [ ! -s "$TOKEN" ] || ! /sbin/pfctl -s References 2>/dev/null | grep -q "$(cat "$TOKEN")"; then
          /sbin/pfctl -E 2>&1 | sed -n 's/.*Token : //p' > "$TOKEN"
        fi
        # the policy is recorded at once (so turning off and status work), but it only counts as enforced once
        # every step below succeeded
        : > "$STATE.incomplete"; rm -f "$STATE.sum"
        printf '%s\n' "$@" > "$STATE"; chmod 644 "$STATE"
        if [ "$booting" = 1 ]; then echo boot > "$STATE.source"; else echo app > "$STATE.source"; fi; chmod 644 "$STATE.source"
        # boot-time enforcement on: keep its policy in step (interfaces dropped: at startup every tunnel is down)
        if [ -f \#(bootPlist) ]; then
          for t in "$@"; do echo "${t%@utun*}"; done | sort -u > "$BOOT.tmp" && chmod 600 "$BOOT.tmp" && mv "$BOOT.tmp" "$BOOT"
        fi
        n=$(/sbin/pfctl -a "$A" -s rules 2>/dev/null | grep -c . || true)
        [ "$n" -gt 0 ] || { echo "pf didn't take the rules" >&2; exit 1; }
        # connections opened before the rules existed: cut the ones to protected networks (with a full tunnel, all of
        # them: the rules are stateless, so only states other anchors created can be cut); failing to is an error
        kill_failed=""
        for k in $(printf '%s\n' $kill | sort -u); do /sbin/pfctl -q -k "${k%@*}" -k "${k#*@}" 2>/dev/null || kill_failed="$kill_failed ${k#*@}"; done
        [ -z "$kill_failed" ] || { echo "rules loaded, but existing connections to$kill_failed couldn't be cut" >&2; exit 1; }
        printf '%s\n' "$(/sbin/pfctl -a "$A" -s rules 2>/dev/null)" | /usr/bin/shasum -a 256 | cut -c1-64 > "$STATE.sum"; chmod 644 "$STATE.sum"
        rm -f "$STATE.incomplete"
        echo "kill switch on ($n rules): $*"
        """#

    /// Root shell for the admin path.
    static func command(_ tokens: [String]) -> String {
        "/bin/bash -c \(shellQuote(script)) killswitch \(tokens.map(shellQuote).joined(separator: " "))"
    }

    /// Per-tunnel protection label for the menu and CLI.
    static func kind(_ t: Tunnel) -> String {
        (configText(t).map(tunnelRoutes) ?? []).contains { parseCIDR($0).map(isFull) ?? false } ? "full tunnel" : "private networks"
    }

    /// What the rules should be right now: chosen tunnels' networks bound to their current interfaces. Throws
    /// rather than return a weaker policy when a chosen tunnel's config can't be read or its interface isn't
    /// known: the rules that are loaded then stay as they are.
    static func currentTokens() throws -> [String] {
        let all = listTunnels()
        var chosen: [(tunnel: Tunnel, routes: [String], iface: String?)] = []
        for name in tunnels.sorted() {
            guard let t = all.first(where: { $0.name == name }) else {
                // removing a tunnel takes it off the list first; one that just isn't found (moved, unmounted) keeps its rules
                throw PolicyError(errorDescription: "\(name) is protected but its config wasn't found, so the kill switch rules were left as they are")
            }
            guard let text = configText(t) else {
                throw PolicyError(errorDescription: "can't read \(name)'s config, so the kill switch rules were left as they are")
            }
            let iface = t.isUp ? Hops.iface(of: t) : nil
            if t.isUp && iface == nil { throw PolicyError(errorDescription: "\(name) is up but its interface isn't known yet; rules left as they are") }
            chosen.append((t, tunnelRoutes(text), iface))
        }
        guard !chosen.isEmpty else { return [] }
        let endpoints = all.flatMap { t in configText(t).map(Hops.endpoints) ?? [] }
        // servers given by address are fixed (srv:); ones given by name carry their current addresses (host:NAME=IPS),
        // so startup can swap them for newer ones
        let servers = endpoints.filter { Hops.isIP($0.host) }.map { (proto: $0.proto, port: $0.port, ip: $0.host) }
        let named = endpoints.filter { !Hops.isIP($0.host) }.map { (proto: $0.proto, port: $0.port, host: $0.host, ips: Hops.resolveAll($0.host).filter(Hops.isIP)) }
        return try tokens(for: chosen, servers: servers, serverNames: named, exceptions: exceptions, resolvers: resolvers, strict: strict)
    }

    /// Loads the rules for the currently chosen tunnels (or turns off). `asRoot` = admin prompt or sudo.
    @discardableResult
    static func apply(asRoot: (String) throws -> String) throws -> String {
        let t = try currentTokens()
        let out: String
        if Helper.isInstalled && Helper.installedVersion >= 17 {
            out = try Helper.run(["killswitch"] + forHelper(t))
        } else {
            out = try asRoot(command(t))
        }
        Log.info("kill switch: \(t.isEmpty ? "off" : t.joined(separator: " "))")
        return out
    }

    /// Helper v17 knows host:P:PORT:NAME only without its addresses.
    static func forHelper(_ t: [String]) -> [String] {
        Helper.installedVersion >= 18 ? t : t.map { $0.hasPrefix("host:") ? String($0.prefix { $0 != "=" }) : $0 }
    }

    /// After tunnels went up or down: a protected tunnel's interface changed, so the rules must follow.
    static func follow(_ changed: [Tunnel], asRoot: (String) throws -> String) {
        guard changed.contains(where: { tunnels.contains($0.name) }) else { return }
        do { try apply(asRoot: asRoot) } catch { Log.error("kill switch: couldn't update the rules: \(error.localizedDescription)") }
    }

    /// What pf is really doing, as the root check reports it.
    enum Enforcement: String {
        case enforced, off, pfDisabled = "pf-disabled", anchorNotEvaluated = "anchor-not-evaluated"
        case rulesMissing = "rules-missing", rulesModified = "rules-modified", incomplete, overridden, unknown

        var summary: String {
            switch self {
            case .enforced: return "enforced"
            case .off: return "off"
            case .pfDisabled: return "NOT enforced: pf is disabled"
            case .anchorNotEvaluated: return "NOT enforced: pf doesn't evaluate WGToggle's rules"
            case .rulesMissing: return "NOT enforced: the rules are gone"
            case .rulesModified: return "NOT as loaded: the rules were changed"
            case .incomplete: return "NOT fully enforced: connections opened before the rules couldn't be cut"
            case .overridden: return "may be bypassed: another firewall rule is checked before WGToggle's"
            case .unknown: return "unknown (checking needs passwordless mode or sudo)"
            }
        }
    }

    static func parseEnforcement(_ out: String) -> Enforcement {
        out.split(separator: "\n").first { $0.hasPrefix("state=") }.flatMap { Enforcement(rawValue: String($0.dropFirst(6))) } ?? .unknown
    }

    /// Asks root (helper, no prompt) what's enforced; `.unknown` without the helper.
    static func enforcement() -> Enforcement {
        guard Helper.isInstalled, Helper.installedVersion >= 17, let out = try? Helper.run(["killswitch-status"]) else { return .unknown }
        return parseEnforcement(out)
    }

    /// Last verified state, for the menu (updated by `verify`).
    static let lastState = LockedBox<Enforcement>()
    /// Why the wanted policy couldn't be worked out last time (unreadable config, unknown interface…), if so.
    static let lastPolicyError = LockedBox<String>()

    /// Helper only (no prompts): is pf enforcing exactly the rules it should? Reloads them when pf was disabled,
    /// flushed or changed, or when they no longer match the tunnels' interfaces. Returns the problem it fixed.
    static func verify() -> String? {
        guard !tunnels.isEmpty, Helper.isInstalled, Helper.installedVersion >= 17 else { return nil }
        // what pf enforces is checked first and always, whether or not the wanted policy can be worked out
        let state = enforcement()
        lastState.set(state)
        let want: [String]
        do { want = forHelper(try currentTokens()); lastPolicyError.clear() } catch {
            lastPolicyError.set(error.localizedDescription)   // shown apart from the enforcement state
            return state == .enforced || state == .unknown ? nil : "\(state.summary) (and the policy can't be worked out: \(error.localizedDescription))"
        }
        var problem: String?
        // overridden: reloading can't fix another firewall's rule; the menu shows it
        if state != .enforced && state != .unknown && state != .overridden { problem = state.summary }
        else if activeRules != want { problem = "rules didn't match the tunnels' interfaces" }
        guard let problem else { return nil }
        do { _ = try Helper.run(["killswitch"] + want) } catch { return "\(problem), and reloading failed: \(error.localizedDescription)" }
        lastState.set(enforcement())
        return problem
    }
}
