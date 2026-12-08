import AppKit
import CryptoKit

// MARK: - Passwordless mode
//
// Without a Developer ID we can't ship an SMAppService daemon, so passwordless mode uses sudo with a
// rule that allows exactly one root-owned script and nothing else:
//
//   /Library/PrivilegedHelperTools/wgtoggle/
//     wgtoggle-helper        root:wheel 0755  validates args, only runs root-owned /etc/wireguard/<name>.conf
//     wgtoggle-root,         root-owned COPIES of this app's binary (WireGuard core) and wireguard-go
//     wireguard-go, openvpn  (+ openvpn and its libraries); the originals are user-writable,
//     wireguard-go, lib/     so running them as root without a password would hand root to any user process)
//   /etc/sudoers.d/wgtoggle  "<user> ALL=(root) NOPASSWD: /Library/PrivilegedHelperTools/wgtoggle/wgtoggle-helper"
//   /etc/wireguard/          root:wheel 0755, configs root:wheel 0600
//
// Up/down/status run without a password. Anything that changes configs or the helper still asks.

enum Helper {
    static let dir = "/Library/PrivilegedHelperTools/wgtoggle"
    static let path = "\(dir)/wgtoggle-helper"
    static let sudoers = "/etc/sudoers.d/wgtoggle"
    static let configDir = "/etc/wireguard"
    static let journal = "/var/db/wgtoggle-install.journal"

    static var isInstalled: Bool {
        let fm = FileManager.default
        guard fm.fileExists(atPath: path), fm.fileExists(atPath: sudoers),
              let a = try? fm.attributesOfItem(atPath: path) else { return false }
        return (a[.ownerAccountID] as? Int) == 0
    }

    /// The script sudo is allowed to run. Kept tiny and strict.
    static let script = #"""
    #!/bin/bash
    # wgtoggle-helper: the only command WGToggle may run as root without a password.
    set -euo pipefail
    H=/Library/PrivilegedHelperTools/wgtoggle
    export PATH="$H:/usr/bin:/bin:/usr/sbin:/sbin"
    DIR=/etc/wireguard
    cmd="${1:-}"; name="${2:-}"
    [[ $# -le 2 || "$cmd" == killswitch || ( "$cmd" == hop-route && $# -le 3 ) ]] || { echo "too many arguments" >&2; exit 2; }
    check_conf() {
      [[ "$name" =~ ^[a-zA-Z0-9_=+.-]{1,15}$ ]] || { echo "invalid tunnel name" >&2; exit 2; }
      conf="$DIR/$name.conf"
      [[ -f "$conf" && ! -L "$conf" ]] || { echo "no such tunnel: $conf" >&2; exit 2; }
      [[ "$(stat -f %u "$conf")" == 0 && "$(stat -f %u "$DIR")" == 0 ]] || { echo "$conf must be owned by root" >&2; exit 2; }
      [[ $(( 0$(stat -f %Lp "$conf") & 022 )) == 0 ]] || { echo "$conf is group/world writable" >&2; exit 2; }
    }
    check_ovpn() {
      [[ "$name" =~ ^[a-zA-Z0-9_=+.-]{1,15}$ ]] || { echo "invalid tunnel name" >&2; exit 2; }
      conf="/etc/openvpn/$name.ovpn"
      [[ -f "$conf" && ! -L "$conf" ]] || { echo "no such tunnel: $conf" >&2; exit 2; }
      [[ "$(stat -f %u "$conf")" == 0 && "$(stat -f %u /etc/openvpn)" == 0 ]] || { echo "$conf must be owned by root" >&2; exit 2; }
      [[ $(( 0$(stat -f %Lp "$conf") & 022 )) == 0 ]] || { echo "$conf is group/world writable" >&2; exit 2; }
    }
    case "$cmd" in
      version) echo \#(currentVersion) ;;
      dns-reset)
        exec /usr/bin/lockf -k -t 120 \#(rootLock) "$H/wgtoggle-root" wgcore dns-repair --reset ;;
      dns-repair)
        # split-DNS resolvers, then global DNS (a config's DNS =) left behind by a crash or reboot
        exec /usr/bin/lockf -k -t 120 \#(rootLock) /bin/bash -c '/bin/bash -c "$1"; "$0" wgcore dns-repair' "$H/wgtoggle-root" \#(shellQuote(SplitDNS.repairScript())) ;;
      up|down)
        check_conf
        if [[ "$cmd" == up ]]; then exec /usr/bin/lockf -k -t 120 \#(rootLock) "$H/wgtoggle-root" wgcore up "$conf" "$name" "$H/wireguard-go"; fi
        exec /usr/bin/lockf -k -t 120 \#(rootLock) "$H/wgtoggle-root" wgcore down "$name" ;;
      meta)
        # Routing/DNS/script lines for conflict checks. Never prints keys (WireGuard keys or OpenVPN key blocks).
        if [[ -e "/etc/openvpn/$name.ovpn" ]]; then
          check_ovpn
          grep -iE '^[[:space:]]*(--)?(client|dev|remote|port|proto|verify-x509-name|route|route-ipv6|dhcp-option|static-challenge|auth-user-pass|up|down|route-up|route-pre-down|ipchange|tls-verify|auth-user-pass-verify|plugin|script-security|setenv|setenv-safe|iproute|dns-updown|tls-crypt-v2-verify|engine|providers|pkcs11-providers)([[:space:]]|$)' "$conf" || true
        else
          check_conf
          grep -iE '^[[:space:]]*(\[Interface\]|\[Peer\]|Address|AllowedIPs|Endpoint|DNS|PreUp|PostUp|PreDown|PostDown)[[:space:]]*(=|$)' "$conf" || true
        fi ;;
      ovpn-identity)
        # Keychain account for a root-owned config: hashes of public material only (servers, CA, client cert)
        check_ovpn
        exec "$H/wgtoggle-root" ovpnidentity "$conf" ;;
      ovpn-up)
        # Start a root-owned OpenVPN config; the management socket goes to the user who ran sudo.
        check_ovpn
        u="${SUDO_USER:-}"
        [[ "$u" =~ ^[a-zA-Z0-9._-]+$ ]] || { echo "unknown user" >&2; exit 2; }
        [[ -x "$H/openvpn" ]] || { echo "openvpn isn't part of the helper: update the helper after brew install openvpn" >&2; exit 2; }
        # OpenVPN option policy, enforced here on the root-owned file (0 ok, 3 ok with its own up/down, else refused)
        rc=0; "$H/wgtoggle-root" ovpncheck "$conf" || rc=$?
        case "$rc" in 0) dns="$H/ovpn-dns.sh" ;; 3) dns="" ;; *) exit 2 ;; esac
        exec /usr/bin/lockf -k -t 120 \#(rootLock) /bin/bash "$H/ovpn-launch" "$name" "$u" "$conf" "$H/openvpn" "$dns" ;;
      hop-route)
        # Multi-hop: host route for a VPN server through another tunnel's interface (no IFACE = remove).
        # same system-wide lock as every other route change (the background monitors take it too)
        if [[ -z "${WGT_LOCKED:-}" ]]; then WGT_LOCKED=1 exec /usr/bin/lockf -k -t 120 \#(rootLock) /bin/bash "$0" "$@"; fi
        ip="${2:-}"; ifc="${3:-}"
        [[ "$ip" =~ ^[0-9a-fA-F.:]+$ ]] || { echo "invalid address" >&2; exit 2; }
        [[ -z "$ifc" || "$ifc" =~ ^utun[0-9]+$ ]] || { echo "invalid interface" >&2; exit 2; }
        fam=""; [[ "$ip" == *:* ]] && fam="-inet6"
        /sbin/route -n delete $fam -host "$ip" > /dev/null 2>&1 || true
        if [[ -n "$ifc" ]]; then /sbin/route -n add $fam -host "$ip" -interface "$ifc"; fi ;;
      killswitch-boot)
        # boot-time enforcement on|off: a root LaunchDaemon that loads the saved policy at startup
        case "$name" in
          on)
            printf '%s\n' \#(shellQuote(KillSwitch.bootPlistText)) > \#(KillSwitch.bootPlist).tmp
            chown root:wheel \#(KillSwitch.bootPlist).tmp && chmod 644 \#(KillSwitch.bootPlist).tmp && mv \#(KillSwitch.bootPlist).tmp \#(KillSwitch.bootPlist)
            if [ -s \#(KillSwitch.stateFile) ]; then sed 's/@utun[0-9]*$//' \#(KillSwitch.stateFile) | sort -u > \#(KillSwitch.bootFile); else : > \#(KillSwitch.bootFile); fi
            chmod 600 \#(KillSwitch.bootFile); echo "kill switch enforced from startup" ;;
          off)
            /bin/launchctl bootout system/com.wgtoggle.killswitch 2>/dev/null || true
            rm -f \#(KillSwitch.bootPlist) \#(KillSwitch.bootFile); echo "kill switch no longer enforced from startup" ;;
          *) echo "usage: killswitch-boot on|off" >&2; exit 2 ;;
        esac ;;
      killswitch-status)
        exec /bin/bash "$H/killswitch.sh" --status ;;
      killswitch)
        # Per-tunnel kill switch: every argument is a rule token (validated by the script).
        shift
        exec /usr/bin/lockf -k -t 120 \#(rootLock) /bin/bash "$H/killswitch.sh" "$@" ;;
      ovpn-down)
        # SIGTERM to this tunnel's openvpn, only if the PID really is that daemon; the app waits for it to exit.
        exec /bin/bash "$H/ovpn-stop" "$name" TERM ;;
      ovpn-kill)
        # Last resort: SIGKILL, then repair split DNS (a killed daemon can't run its down script).
        /bin/bash "$H/ovpn-stop" "$name" KILL || exit 1
        sleep 0.5
        exec /usr/bin/lockf -k -t 120 \#(rootLock) /bin/bash -c \#(shellQuote(SplitDNS.repairScript())) ;;
      status)
        # name iface latest-handshake rx tx, peer lines, end N (no keys are printed)
        exec "$H/wgtoggle-root" wgcore status ;;   # completeness marker: number of tunnel lines above
      *) echo "usage: wgtoggle-helper up|down|meta|ovpn-up|ovpn-down|ovpn-kill NAME | killswitch TOKEN… | killswitch-status | status | dns-repair | version" >&2; exit 2 ;;
    esac
    """#

    /// Root installer: copies tools + their Homebrew dylibs into the helper dir, rewires library paths,
    /// writes the helper and a visudo-checked sudoers rule, and moves configs into /etc/wireguard.
    /// Root-owned tool copies exist (installed by passwordless mode or on their own).
    static var toolsInstalled: Bool {
        let fm = FileManager.default
        guard fm.fileExists(atPath: "\(dir)/wgtoggle-root"), fm.fileExists(atPath: "\(dir)/wireguard-go"),
              let a = try? fm.attributesOfItem(atPath: dir) else { return false }
        return (a[.ownerAccountID] as? Int) == 0
    }

    /// `sudoers: false` installs only the root-owned tool copies (password prompts stay).
    /// `allowUnverified`: the user approved using the local Homebrew copies because verified ones couldn't be
    /// downloaded (offline). Never used for a checksum mismatch, bad metadata or an unsupported Mac.
    static func installer(user: String, moveFrom: [String], sudoers withRule: Bool = true, allowUnverified: Bool = false) -> String {
        let moves = moveFrom.map { src -> String in
            let name = ((src as NSString).lastPathComponent as NSString).deletingPathExtension
            let dest = src.hasSuffix(".ovpn") || OpenVPN.configDirs.contains((src as NSString).deletingLastPathComponent)
                ? shellQuote("\(OpenVPN.rootConfigDir)/\(name).ovpn") : shellQuote("\(configDir)/\(name).conf")
            // record for rollback, copy, then verify byte for byte (set -e aborts and rolls back on mismatch)
            return """
                touchpath \(dest)
                install -o root -g wheel -m 600 \(shellQuote(src)) \(dest)
                cmp -s \(shellQuote(src)) \(dest)
                """
        }.joined(separator: "\n")
        return #"""
        #!/bin/bash
        set -euo pipefail
        H=\#(dir)
        NEW="$H.new.$$"
        S=\#(sudoers)
        # Transaction with a root-owned journal (survives kill/power loss). Every change is journaled BEFORE it's
        # made; "committed" is journaled before cleanup. On the next run: no "committed" = undo everything in it,
        # "committed" = just finish the cleanup.
        J=\#(journal)
        mkdir -p "$(dirname "$J")"
        undo() {   # replay the journal backwards; keep the journal unless every step worked
          set +e
          local failed=0
          while IFS=' ' read -r op path; do
            case "$op" in
              new) rm -rf "$path" || failed=1 ;;                                       # created by us: remove
              backup-start) rm -rf "$path.wgtoggle-bak.tmp" ;;                         # backup never finished; original untouched
              backup) if [[ -e "$path.wgtoggle-bak" ]]; then rm -rf "$path" && mv "$path.wgtoggle-bak" "$path" || failed=1; fi ;;
            esac
          done < <(tail -r "$J" 2>/dev/null)
          if [[ $failed == 0 ]]; then rm -f "$J"; else echo "rollback incomplete, journal kept at $J" >&2; fi
          /bin/sync
          return $failed
        }
        finish() {   # committed: drop the backups
          set +e
          while IFS=' ' read -r op path; do [[ "$op" == backup ]] && rm -rf "$path.wgtoggle-bak"; done < "$J"
          rm -f "$J"
        }
        if [[ -e "$J" ]]; then
          if grep -qx committed "$J"; then echo "finishing an earlier install" >&2; finish
          else echo "recovering interrupted install" >&2; undo || { echo "can't recover the earlier install, see $J" >&2; exit 1; }; fi
        fi
        rm -rf "$H".new.*
        : > "$J"; chmod 600 "$J"
        # Journal a path, then back it up (or note it as new). Call BEFORE changing the path.
        # Crash-safe: the backup is made under a temp name, verified, then published with an atomic rename.
        # Only a published backup ("backup" line) is ever restored; the original is changed only after that.
        touchpath() {
          if [[ -e "$1" ]]; then
            echo "backup-start $1" >> "$J"; /bin/sync
            rm -rf "$1.wgtoggle-bak.tmp" "$1.wgtoggle-bak"
            cp -Rp "$1" "$1.wgtoggle-bak.tmp"
            diff -rq "$1" "$1.wgtoggle-bak.tmp" > /dev/null || { echo "backup of $1 doesn't match" >&2; exit 1; }
            mv "$1.wgtoggle-bak.tmp" "$1.wgtoggle-bak"
            echo "backup $1" >> "$J"; /bin/sync
          else
            echo "new $1" >> "$J"; /bin/sync
          fi
        }
        COMMITTED=0
        trap 'rc=$?; if [[ $rc -ne 0 && $COMMITTED == 0 ]]; then echo "install failed, rolling back" >&2; undo; fi' EXIT
        BREW=""
        for p in /opt/homebrew /usr/local; do [[ -x "$p/bin/wireguard-go" ]] && BREW="$p" && break; done
        [[ -n "$BREW" ]] || { echo "wireguard-go not found (brew install wireguard-go)" >&2; exit 1; }
        rm -rf "$NEW"; mkdir -p "$NEW/lib"
        # WGToggle's own core (this app's binary) and wireguard-go; nothing else is needed for WireGuard.
        cp \#(shellQuote(Bundle.main.executablePath ?? CommandLine.arguments[0])) "$NEW/wgtoggle-root"
        # wireguard-go (and openvpn with its libraries) from Homebrew's official bottles, SHA-256 checked against
        # Homebrew's API, not from the local Homebrew folder. Offline: local copies, recorded as unverified.
        OVPN=""; for p in "$BREW/sbin/openvpn" "$BREW/bin/openvpn"; do [[ -x "$p" ]] && OVPN=--openvpn; done
        brc=0; "$NEW/wgtoggle-root" bottles "$NEW" $OVPN > /dev/null || brc=$?
        if [[ $brc == 0 ]]; then
          echo "tools: verified Homebrew bottles"
        elif [[ $brc != 3 ]]; then
          echo "ABORTED: the tools couldn't be verified (see above); nothing was installed" >&2; exit 1
        elif [[ \#(allowUnverified ? "1" : "0") != 1 ]]; then
          echo "WGTOGGLE-NEEDS-OFFLINE-APPROVAL: verified tools couldn't be downloaded (offline?); nothing was installed" >&2; exit 1
        else
          echo "WARNING: approved by the user: copying unverified tools from the local Homebrew install" >&2
          rm -rf "$NEW/lib"; mkdir -p "$NEW/lib"
          for b in wireguard-go; do
            src=$(/usr/bin/readlink -f "$BREW/bin/$b") || { echo "missing $b" >&2; exit 1; }
            cp "$src" "$NEW/$b"
          done
          # OpenVPN is optional: copied when it's installed.
          for p in "$BREW/sbin/openvpn" "$BREW/bin/openvpn"; do
            if [[ -x "$p" ]]; then cp "$(/usr/bin/readlink -f "$p")" "$NEW/openvpn"; break; fi
          done
          # Bundle Homebrew dylibs (bash needs readline/ncurses/gettext) and point binaries at the copies.
          changed=1
          while [[ $changed == 1 ]]; do
            changed=0
            for f in "$NEW"/wireguard-go "$NEW"/openvpn "$NEW"/lib/*.dylib; do
              [[ -f "$f" ]] || continue
              for dep in $(otool -L "$f" | awk 'NR>1 {print $1}' | grep -E '^(/opt/homebrew|/usr/local/(opt|Cellar|lib))' || true); do
                base=$(basename "$dep")
                if [[ ! -f "$NEW/lib/$base" ]]; then cp "$(/usr/bin/readlink -f "$dep")" "$NEW/lib/$base"; chmod u+w "$NEW/lib/$base"; changed=1; fi
                if [[ "$f" == "$NEW/lib/"* ]]; then
                  install_name_tool -change "$dep" "@loader_path/$base" "$f" 2>/dev/null
                else
                  install_name_tool -change "$dep" "@loader_path/lib/$base" "$f" 2>/dev/null
                fi
              done
            done
          done
          for l in "$NEW"/lib/*.dylib; do [[ -f "$l" ]] && install_name_tool -id "@loader_path/$(basename "$l")" "$l" 2>/dev/null; done
          echo "source: local Homebrew install, NOT verified ($(date -u +%FT%TZ))" > "$NEW/PROVENANCE"
        fi
        for f in "$NEW"/wireguard-go "$NEW"/openvpn "$NEW"/lib/*.dylib; do [[ -f "$f" ]] && codesign -f -s - "$f" 2>/dev/null; done
        if [[ -f "$NEW/openvpn" ]]; then "$NEW/openvpn" --version > /dev/null || { echo "bundled openvpn does not run" >&2; exit 1; }; fi
        "$NEW/wireguard-go" --version > /dev/null || { echo "copied wireguard-go does not run" >&2; exit 1; }
        cat > "$NEW/wgtoggle-helper" <<'HELPER'
        \#(script)
        HELPER
        cat > "$NEW/ovpn-launch" <<'OVPNLAUNCH'
        \#(OpenVPN.launchScript)
        OVPNLAUNCH
        cat > "$NEW/ovpn-stop" <<'OVPNSTOP'
        \#(OpenVPN.stopScript)
        OVPNSTOP
        cat > "$NEW/ovpn-dns.sh" <<'OVPNDNS'
        \#(OpenVPN.dnsScript())
        OVPNDNS
        cat > "$NEW/killswitch.sh" <<'KILLSWITCH'
        \#(KillSwitch.script)
        KILLSWITCH
        chown -R root:wheel "$NEW"; chmod -R go-w "$NEW"; chmod 644 "$NEW/PROVENANCE"; chmod 755 "$NEW" "$NEW"/wgtoggle-root "$NEW"/wireguard-go "$NEW"/wgtoggle-helper "$NEW"/ovpn-launch "$NEW"/ovpn-stop "$NEW"/ovpn-dns.sh "$NEW"/killswitch.sh
        if [[ -f "$NEW/openvpn" ]]; then chmod 755 "$NEW/openvpn"; fi
        mkdir -p /Library/PrivilegedHelperTools
        touchpath "$H"; rm -rf "$H"; mv "$NEW" "$H"
        touchpath "$S"
        \#(withRule ? sudoersAndConfigs(user: user, moves: moves) : "rm -f \(sudoers)")
        # post-install checks: tools run, helper answers
        # explicit exits: /bin/bash 3.2 does not apply set -e to a failing [[ ]]
        "$H/wireguard-go" --version > /dev/null || { echo "installed wireguard-go does not run" >&2; exit 1; }
        [[ "$("$H/wgtoggle-helper" version)" == \#(currentVersion) ]] || { echo "installed helper does not answer" >&2; exit 1; }
        echo committed >> "$J"; /bin/sync; COMMITTED=1
        finish
        echo "helper installed"
        """#
    }

    static func sudoersAndConfigs(user: String, moves: String) -> String {
        #"""
        RULE=$(mktemp)
        echo "\#(user) ALL=(root) NOPASSWD: $H/wgtoggle-helper" > "$RULE"
        visudo -cf "$RULE" >/dev/null
        install -o root -g wheel -m 440 "$RULE" \#(sudoers); rm -f "$RULE"

        mkdir -p \#(configDir); chown root:wheel \#(configDir); chmod 755 \#(configDir)
        mkdir -p \#(OpenVPN.rootConfigDir); chown root:wheel \#(OpenVPN.rootConfigDir); chmod 755 \#(OpenVPN.rootConfigDir)
        \#(moves)
        """#
    }

    /// One admin prompt. The script is staged in a root-only path and hash-checked before it runs,
    /// so a user process can't swap it between writing and execution.
    static func install(movingConfigs: [Tunnel], sudoers withRule: Bool = true, allowUnverified: Bool = false) throws -> String {
        let user = NSUserName()
        guard user.range(of: "^[a-zA-Z0-9._-]+$", options: .regularExpression) != nil else {
            throw NSError(domain: "WGToggle", code: 1, userInfo: [NSLocalizedDescriptionKey: "Unsupported user name"])
        }
        let text = installer(user: user, moveFrom: withRule ? movingConfigs.map(\.path) : [], sudoers: withRule, allowUnverified: allowUnverified)
        // Fingerprint the sources now: a source changed while the install ran must not be deleted afterwards.
        let before = Dictionary(movingConfigs.compactMap { t in FileManager.default.contents(atPath: t.path).map { (t.path, sha256($0)) } },
                                uniquingKeysWith: { a, _ in a })
        let hash = sha256(Data(text.utf8))
        let tmp = NSTemporaryDirectory() + "wgtoggle-install-\(UUID().uuidString).sh"
        try text.write(toFile: tmp, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(atPath: tmp) }
        // Unique staging file per run; the whole job already holds the root lock (see detachedLauncher).
        let out = try runAsAdmin("""
            S=$(/usr/bin/mktemp /var/root/wgtoggle-install.XXXXXXXX) && \
            install -o root -g wheel -m 700 \(shellQuote(tmp)) "$S" && \
            echo "\(hash)  $S" | shasum -a 256 -c - >/dev/null && \
            /bin/bash "$S"; rc=$?; rm -f "$S"; exit $rc
            """)
        // Configs now live in /etc/wireguard; remove the user-writable copies so they can't shadow them,
        // but only if they're still exactly what was migrated.
        var problems: [String] = []
        for t in withRule ? movingConfigs : [] {
            guard let data = FileManager.default.contents(atPath: t.path), sha256(data) == before[t.path] else {
                problems.append("\(t.path) changed during the install and was kept; the root-owned copy has the earlier version")
                continue
            }
            do { try FileManager.default.removeItem(atPath: t.path) }
            catch { problems.append("couldn't remove \(t.path): \(error.localizedDescription)") }
        }
        if !problems.isEmpty {
            Log.warn("helper install: " + problems.joined(separator: "; "))
            Notify.error("Check your configs after the install", problems.joined(separator: "\n"))
        }
        return out
    }

    /// Bump when the helper script changes; older installs get an "update" prompt.
    static let currentVersion = 18

    /// Set by the app: its main thread must never wait for sudo. The CLI leaves it off and simply waits.
    nonisolated(unsafe) static var uiMode = false

    nonisolated(unsafe) private static var versionCache: Int?

    /// Asked once per process (and again after install/uninstall); status reads depend on it.
    /// On the main thread without a cached answer it returns 0 ("not known yet") and asks in the background.
    static var installedVersion: Int {
        lock.lock(); let cached = versionCache; lock.unlock()
        if let v = cached { return v }
        guard isInstalled else { return 0 }
        if uiMode && Thread.isMainThread { DispatchQueue.global().async { _ = fetchVersion() }; return 0 }
        return fetchVersion()
    }

    private static func fetchVersion() -> Int {
        let v = Int((try? run(["version"]))?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "") ?? 1
        lock.lock(); versionCache = v; lock.unlock()
        return v
    }

    static var needsUpdate: Bool { let v = installedVersion; return isInstalled && v > 0 && v < currentVersion }

    /// Config text without keys, for root-only configs (conflict checks). nil if unavailable.
    static func meta(_ name: String) -> String? {
        guard isInstalled, installedVersion >= 2 else { return nil }
        return try? run(["meta", name])
    }

    private static let lock = NSLock()
    nonisolated(unsafe) private static var cache: (Date, [String: Status]?)?
    nonisolated(unsafe) private static var lastFailed = false
    nonisolated(unsafe) private static var generation = 0        // bumped by invalidateCache(): older in-flight results are dropped
    nonisolated(unsafe) private static var refreshing = false    // at most one helper status call at a time

    /// `status()` is a sudo call; `isUp` is asked many times per second while the menu is open.
    /// nil = the helper couldn't be asked (yet), which callers show as "unknown", never as "down".
    /// The main thread never waits for sudo: it gets the cached answer (or nil) and a background refresh starts.
    static func cachedStatus() -> [String: Status]? {
        lock.lock()
        let cached = cache, fresh = cached.map { Date().timeIntervalSince($0.0) < 2 } ?? false
        lock.unlock()
        if fresh { return cached?.1 }
        if uiMode && Thread.isMainThread {
            DispatchQueue.global().async { _ = refresh() }
            return cached?.1
        }
        return refresh() ?? cached?.1
    }

    /// One fetch at a time; a result is only stored if no invalidation happened while it ran.
    @discardableResult
    private static func refresh() -> [String: Status]? {
        lock.lock()
        if refreshing { let c = cache?.1; lock.unlock(); return c }
        refreshing = true
        let gen = generation
        lock.unlock()
        let s = status()   // outside the lock: a slow helper call must not block other readers
        lock.lock()
        if gen == generation { cache = (Date(), s) }
        refreshing = false
        lock.unlock()
        return s
    }

    /// Call after connecting/disconnecting so the next check reads fresh state.
    static func invalidateCache() { lock.lock(); cache = nil; versionCache = nil; generation += 1; lock.unlock() }


    /// The install failed only because verified tools couldn't be downloaded: the user may approve local copies.
    static func needsOfflineApproval(_ e: Error) -> Bool { "\(e.localizedDescription)".contains("WGTOGGLE-NEEDS-OFFLINE-APPROVAL") }

    static func uninstall() throws {
        try runAsAdmin("rm -f \(sudoers) \(KillSwitch.bootPlist) \(KillSwitch.bootFile) && rm -rf \(shellQuote(dir))")
    }

    /// Runs the helper via `sudo -n` (never prompts). Returns combined output; throws on failure.
    /// Never blocks forever: a stuck `wg show` (e.g. a hung wireguard-go) would otherwise freeze the caller.
    /// up/down may legitimately take a while; status/meta/version should answer in well under a second.
    @discardableResult
    static func run(_ args: [String], timeout: TimeInterval? = nil, command: [String]? = nil) throws -> String {
        let limit = timeout ?? (["up", "down", "dns-repair"].contains(args.first ?? "") ? 60 : 5)
        let p = Process()
        let pipe = Pipe()
        let cmd = command ?? (["/usr/bin/sudo", "-n", path] + args)   // `command`: tests only
        p.executableURL = URL(fileURLWithPath: cmd[0])
        p.arguments = Array(cmd.dropFirst())
        p.standardOutput = pipe
        p.standardError = pipe
        let exited = DispatchSemaphore(value: 0)
        p.terminationHandler = { _ in exited.signal() }
        try p.run()
        // The reader thread hands its result over through a lock; we only read it after it signalled.
        let box = LockedBox<Data>()
        let readDone = DispatchSemaphore(value: 0)
        DispatchQueue.global().async { box.set(pipe.fileHandleForReading.readDataToEndOfFile()); readDone.signal() }
        if exited.wait(timeout: .now() + limit) == .timedOut {
            p.terminate()
            if exited.wait(timeout: .now() + 2) == .timedOut { kill(p.processIdentifier, SIGKILL) }
            throw NSError(domain: "WGToggle", code: -2, userInfo: [NSLocalizedDescriptionKey: "helper \(args.first ?? "") timed out after \(Int(limit))s"])
        }
        guard readDone.wait(timeout: .now() + 2) == .success, let data = box.get() else {
            // Process exited but its output never finished: don't accept partial output as an answer.
            throw NSError(domain: "WGToggle", code: -3, userInfo: [NSLocalizedDescriptionKey: "helper \(args.first ?? "") output incomplete"])
        }
        let out = String(decoding: data, as: UTF8.self)
        guard p.terminationStatus == 0 else {
            throw NSError(domain: "WGToggle", code: Int(p.terminationStatus),
                          userInfo: [NSLocalizedDescriptionKey: out.isEmpty ? "helper failed" : out])
        }
        return out
    }

    struct Peer { let key: String; let handshake: Date?; let rx: UInt64; let tx: UInt64 }
    struct Status { let iface: String; let handshake: Date?; let rx: UInt64; let tx: UInt64; var peers: [Peer] = [] }


    /// Sets the failure flag; true when it changed (so each transition is logged once).
    private static func flagFailure(_ failed: Bool) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard lastFailed != failed else { return false }
        lastFailed = failed
        return true
    }

    static func status() -> [String: Status]? {
        guard isInstalled else { return nil }
        do {
            let out = try run(["status"])
            guard let parsed = parseStatus(out, strict: installedVersion >= 6) else {   // v6+ has the end marker
                if flagFailure(true) { Log.error("helper status incomplete, tunnel state unknown", detail: out) }
                return nil
            }
            if flagFailure(false) { Log.info("helper status works again") }
            return parsed
        } catch {
            if flagFailure(true) { Log.error("helper status failed, tunnel state unknown", detail: error.localizedDescription) }
            return nil
        }
    }

    /// `name iface hs rx tx` per tunnel, then `peer name key hs rx tx` per peer (helper v3+).
    /// strict (helper v6+): every line parses, no duplicate tunnels, peers only for listed tunnels,
    /// and the last line is `end N` with N = number of tunnel lines. Anything else: nil (state unknown).
    static func parseStatus(_ out: String, strict: Bool = false) -> [String: Status]? {
        var r: [String: Status] = [:]
        var sawEnd = false
        let date = { (t: TimeInterval) in t > 0 ? Date(timeIntervalSince1970: t) : nil }
        for line in out.split(separator: "\n") {
            let f = line.split(separator: " ").map(String.init)
            if strict && sawEnd { return nil }   // nothing may follow the end marker
            if f.count == 5, let hs = TimeInterval(f[2]), let rx = UInt64(f[3]), let tx = UInt64(f[4]) {
                if strict && (r[f[0]] != nil || !isValidName(f[0]) || f[1].range(of: "^utun[0-9]+$", options: .regularExpression) == nil || hs < 0) { return nil }
                r[f[0]] = Status(iface: f[1], handshake: date(hs), rx: rx, tx: tx, peers: r[f[0]]?.peers ?? [])
            } else if f.count == 6, f[0] == "peer", let hs = TimeInterval(f[3]), let rx = UInt64(f[4]), let tx = UInt64(f[5]) {
                if strict && (r[f[1]] == nil || hs < 0 || r[f[1]]!.peers.contains { $0.key == f[2] }) { return nil }   // orphan or duplicate peer
                r[f[1]]?.peers.append(Peer(key: f[2], handshake: date(hs), rx: rx, tx: tx))
            } else if f.count == 2, f[0] == "end", let n = Int(f[1]) {
                if strict && n != r.count { return nil }      // records missing or extra
                sawEnd = true
            } else if strict {
                return nil   // garbled line
            }
        }
        return strict && !sawEnd ? nil : r
    }
}

/// Value handed from one thread to another under a lock.
final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T?
    func set(_ v: T) { lock.lock(); value = v; lock.unlock() }
    func get() -> T? { lock.lock(); defer { lock.unlock() }; return value }
    func clear() { lock.lock(); value = nil; lock.unlock() }
}
