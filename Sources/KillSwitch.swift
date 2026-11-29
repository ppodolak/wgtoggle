import Foundation

// MARK: - Kill switch (per tunnel)
//
// While a protected tunnel is down, traffic to its networks must not leak out over Wi-Fi/Ethernet.
// Rules live in macOS's own pf firewall, in the `com.apple/wgtoggle` anchor (the default /etc/pf.conf
// already evaluates `com.apple/*`, so nothing system-wide is edited). They block the protected networks
// on every non-tunnel interface; traffic through a tunnel (utun) is never touched, and the normal
// internet is never blocked. pf rules don't survive a reboot, so a mistake can't lock anyone out for good.

enum KillSwitch {
    static let key = "killSwitchTunnels"
    static let anchor = "com.apple/wgtoggle"
    /// Written by root when rules are loaded; /var/run is cleared at boot, so it also says "active since boot".
    static let stateFile = "/var/run/wgtoggle-killswitch"

    static var tunnels: Set<String> {
        get { Set(UserDefaults.standard.stringArray(forKey: key) ?? []) }
        set { UserDefaults.standard.set(Array(newValue).sorted(), forKey: key) }
    }

    /// Networks pf currently blocks (from the root-written state file); empty = off.
    static var activeNets: [String] {
        ((try? String(contentsOfFile: stateFile, encoding: .utf8)) ?? "").split(separator: "\n").map(String.init)
    }
    static var isActive: Bool { FileManager.default.fileExists(atPath: stateFile) }

    /// Networks to protect for the chosen tunnels. Default-ish routes (prefix shorter than /8, or /16 for
    /// IPv6) are left out: blocking those would cut the normal internet, which a per-tunnel switch must not do.
    static func nets(for chosen: [Tunnel]) -> (nets: [String], skipped: [String]) {
        var nets: [String] = [], skipped: [String] = []
        for t in chosen {
            for r in configText(t).map(tunnelRoutes) ?? [] {
                guard let c = parseCIDR(r) else { continue }
                if c.bits < (c.bytes.count == 4 ? 8 : 16) { skipped.append("\(t.name): \(r)"); continue }
                if !nets.contains(r) { nets.append(r) }
            }
        }
        return (nets, skipped)
    }

    /// Root script: `killswitch NET...` loads the block rules (no args = turn off).
    /// Shared by the admin path and the passwordless helper (installed root-owned as killswitch.sh).
    static let script = #"""
        #!/bin/bash
        set -euo pipefail
        A=\#(anchor); STATE=\#(stateFile); TOKEN=/var/db/wgtoggle-pf.token
        v4=""; v6=""
        for n in "$@"; do
          if [[ "$n" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$ ]]; then v4="$v4 $n"
          elif [[ "$n" =~ ^[0-9a-fA-F:]+/[0-9]{1,3}$ ]]; then v6="$v6 $n"
          else echo "invalid network: $n" >&2; exit 2; fi
        done
        if [ -z "$v4$v6" ]; then
          /sbin/pfctl -q -a "$A" -F all 2>/dev/null || true
          if [ -s "$TOKEN" ]; then /sbin/pfctl -q -X "$(cat "$TOKEN")" 2>/dev/null || true; fi
          rm -f "$TOKEN" "$STATE"
          echo "kill switch off"; exit 0
        fi
        # every interface that isn't a tunnel or loopback (Wi-Fi, Ethernet, USB, Thunderbolt…)
        ifs=$(/sbin/ifconfig -l | tr ' ' '\n' | grep -vE '^(lo|utun|gif|stf|awdl|llw|anpi|ipsec|ppp)[0-9]*$' | tr '\n' ' ')
        [ -n "$ifs" ] || { echo "no network interfaces found" >&2; exit 1; }
        {
          [ -n "$v4" ] && echo "block return out quick on { $ifs } inet from any to {$v4 }"
          [ -n "$v6" ] && echo "block return out quick on { $ifs } inet6 from any to {$v6 }"
          true
        } | /sbin/pfctl -q -a "$A" -f -
        # Enable pf with our own reference (released when we turn off, so other users of pf aren't affected).
        if [ ! -s "$TOKEN" ] || ! /sbin/pfctl -s References 2>/dev/null | grep -q "$(cat "$TOKEN")"; then
          /sbin/pfctl -E 2>&1 | sed -n 's/.*Token : //p' > "$TOKEN"
        fi
        printf '%s\n' $v4 $v6 > "$STATE"; chmod 644 "$STATE"
        echo "kill switch on for:$v4$v6 (interfaces: $ifs)"
        """#

    /// Root shell for the admin path.
    static func command(_ nets: [String]) -> String {
        "/bin/bash -c \(shellQuote(script)) killswitch \(nets.map(shellQuote).joined(separator: " "))"
    }

    /// Loads the rules for the currently chosen tunnels (or turns off). `asRoot` = admin prompt or sudo.
    static func apply(asRoot: (String) throws -> String) throws -> String {
        let chosen = listTunnels().filter { tunnels.contains($0.name) }
        let n = nets(for: chosen)
        if !n.skipped.isEmpty { Log.warn("kill switch: not blocking default-like routes: \(n.skipped.joined(separator: ", "))") }
        let out: String
        if Helper.isInstalled && Helper.installedVersion >= 9 {
            out = try Helper.run(["killswitch"] + n.nets)
        } else {
            out = try asRoot(command(n.nets))
        }
        Log.info("kill switch: \(n.nets.isEmpty ? "off" : n.nets.joined(separator: ", "))")
        return out
    }
}
