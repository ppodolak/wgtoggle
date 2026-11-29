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
    ///   allow:IP        a VPN server (any tunnel's), always reachable
    ///   net:NET[@IFACE] NET only through IFACE (no IFACE: the tunnel is down, NET is blocked)
    ///   full[@IFACE]    everything only through IFACE
    ///   lan             (standard mode) the local network stays reachable outside a full tunnel
    ///   dns:IP          a resolver a full tunnel that's down may use
    static func tokens(for chosen: [(tunnel: Tunnel, routes: [String], iface: String?)], servers: [String],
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
        let allow = Array(Set(servers + exceptions)).sorted().map { "allow:\($0)" }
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
          [ -s "$STATE" ] || { echo "off"; exit 3; }
          /sbin/pfctl -s info 2>/dev/null | grep -q "Status: Enabled" || { echo "pf is disabled"; exit 3; }
          /sbin/pfctl -s rules 2>/dev/null | grep -q '^anchor "com.apple/\*"' || { echo "pf doesn't evaluate the com.apple anchors"; exit 3; }
          now=$(/sbin/pfctl -a "$A" -s rules 2>/dev/null | /usr/bin/shasum -a 256 | cut -c1-64)
          [ "$now" = "$(cat "$STATE.sum" 2>/dev/null)" ] || { echo "rules differ from what was loaded"; exit 3; }
          echo "intact"; exit 0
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
            full) full_down=1 ;;
            full@*) ifc="${t#full@}"; [[ "$ifc" =~ $ifre ]] || { echo "invalid interface: $t" >&2; exit 2; }; full_up="$full_up $ifc" ;;
            *) echo "invalid rule: $t" >&2; exit 2 ;;
          esac
        done
        if [ $# -eq 0 ] && [ $print_only = 0 ]; then
          /sbin/pfctl -q -a "$A" -F all 2>/dev/null || true
          if [ -s "$TOKEN" ]; then /sbin/pfctl -q -X "$(cat "$TOKEN")" 2>/dev/null || true; fi
          rm -f "$TOKEN" "$STATE" "$STATE.sum"
          echo "kill switch off"; exit 0
        fi
        rules_text() {
          echo "pass out quick on lo0 all no state"
          echo "$allow"
          echo "$rules"
          if [ -n "$full_up" ] || [ $full_down = 1 ]; then
            for i in $full_up; do echo "pass out quick on $i all no state"; done
            echo "pass out quick inet proto udp from any port 68 to any port 67 no state"
            echo "pass out quick inet6 proto udp from any port 546 to any port 547 no state"
            echo "pass out quick inet6 proto icmp6 all no state"
            echo "pass out quick inet6 from any to ff02::/16 no state"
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
        printf '%s\n' "$@" > "$STATE"; chmod 644 "$STATE"
        n=$(/sbin/pfctl -a "$A" -s rules 2>/dev/null | grep -c . || true)
        [ "$n" -gt 0 ] || { echo "pf didn't take the rules" >&2; exit 1; }
        /sbin/pfctl -a "$A" -s rules 2>/dev/null | /usr/bin/shasum -a 256 | cut -c1-64 > "$STATE.sum"; chmod 644 "$STATE.sum"
        # connections opened before the rules existed: cut the ones to protected networks (others are left alone)
        for k in $kill; do /sbin/pfctl -q -k "${k%@*}" -k "${k#*@}" 2>/dev/null || true; done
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
            guard let t = all.first(where: { $0.name == name }) else { continue }   // deleted: nothing left to protect
            guard let text = configText(t) else {
                throw PolicyError(errorDescription: "can't read \(name)'s config, so the kill switch rules were left as they are")
            }
            let iface = t.isUp ? Hops.iface(of: t) : nil
            if t.isUp && iface == nil { throw PolicyError(errorDescription: "\(name) is up but its interface isn't known yet; rules left as they are") }
            chosen.append((t, tunnelRoutes(text), iface))
        }
        guard !chosen.isEmpty else { return [] }
        return try tokens(for: chosen, servers: all.flatMap(Hops.endpointIPs), exceptions: exceptions, resolvers: resolvers, strict: strict)
    }

    /// Loads the rules for the currently chosen tunnels (or turns off). `asRoot` = admin prompt or sudo.
    @discardableResult
    static func apply(asRoot: (String) throws -> String) throws -> String {
        let t = try currentTokens()
        let out: String
        if Helper.isInstalled && Helper.installedVersion >= 15 {
            out = try Helper.run(["killswitch"] + t)
        } else {
            out = try asRoot(command(t))
        }
        Log.info("kill switch: \(t.isEmpty ? "off" : t.joined(separator: " "))")
        return out
    }

    /// After tunnels went up or down: a protected tunnel's interface changed, so the rules must follow.
    static func follow(_ changed: [Tunnel], asRoot: (String) throws -> String) {
        guard changed.contains(where: { tunnels.contains($0.name) }) else { return }
        do { try apply(asRoot: asRoot) } catch { Log.error("kill switch: couldn't update the rules: \(error.localizedDescription)") }
    }

    /// Helper only (no prompts): are the rules pf enforces still the ones they should be? Reloads them if pf was
    /// disabled or flushed, or if they no longer match the tunnels' interfaces. Returns the problem it fixed, or nil.
    static func verify() -> String? {
        guard !tunnels.isEmpty, Helper.isInstalled, Helper.installedVersion >= 15 else { return nil }
        let want: [String]
        do { want = try currentTokens() } catch { return nil }   // can't tell what's right: leave the loaded rules alone
        var problem: String?
        if (try? Helper.run(["killswitch-status"])) == nil { problem = "the rules pf enforces weren't the ones WGToggle loaded (pf disabled, flushed or changed)" }
        else if activeRules != want { problem = "rules didn't match the tunnels' interfaces" }
        guard let problem else { return nil }
        do { _ = try Helper.run(["killswitch"] + want) } catch { return "\(problem), and reloading failed: \(error.localizedDescription)" }
        return problem
    }
}
