# Security policy

WGToggle brings tunnels up as root, and passwordless mode installs a sudo rule, so security reports are taken seriously.

## Reporting a vulnerability

Please **don't** open a public issue. Instead:

- use [GitHub private vulnerability reporting](https://github.com/ppodolak/wgtoggle/security/advisories/new), or
- email p.podolak@gmail.com with "WGToggle security" in the subject.

Include the version, steps to reproduce and what an attacker could gain. You'll get a reply within a few days. Once a fix is released you'll be credited in the release notes unless you'd rather not be.

## Supported versions

Only the latest release gets fixes. Update with `brew upgrade --cask wgtoggle` or from [Releases](https://github.com/ppodolak/wgtoggle/releases/latest).

## Scope

Especially interesting:

- running code as root without the user's approval (hooks, the helper script, the installer, the sudoers rule)
- bypassing hook approval or the helper's checks
- leaking private keys (files, logs, exports, diagnostics)

How the app protects against these, and what it can't protect against, is described in the [README](README.md#security).

## Threat model

**What WGToggle protects:** your WireGuard private keys and OpenVPN logins, and root on your Mac. It configures tunnels as root and, in passwordless mode, installs a sudo rule.

**Trust boundary: your macOS user account.** Anything running as you can already read your files, change Homebrew, change `WGToggle.app` itself, and wait for your next password prompt. WGToggle can't defend against that, and doesn't claim to. It does make sure that such code can't get root *without* you: no prompt is skipped, and nothing it can change is ever run as root without your password.

| Asset / path | How it's protected |
|---|---|
| Root via passwordless mode | sudo allows exactly one root-owned script; it accepts only `up`/`down`/`meta`/`status`/`dns-repair`/`version`/`ovpn-up`/`ovpn-down`/`ovpn-kill`/`killswitch`/`hop-route`, validates names and arguments, and only runs root-owned configs in `/etc/wireguard` and `/etc/openvpn` |
| Root via the tools it runs | system directories first in `PATH`; only system tools plus root-owned copies of WGToggle's core, `wireguard-go` and `openvpn` (passwordless mode or **Use Root-Owned VPN Tools**) |
| OpenVPN config options | one policy, checked at import, before every connect, and again by the helper (its root-owned copy of WGToggle) on root-owned configs: options that write or read files as root (`status`, `log`, `writepid`, `tmp-dir`, `auth-user-pass FILE`, `askpass FILE`, file paths for `ca`/`cert`/`key`/…), include files (`config`, `cd`, `chroot`) or touch the management interface (`management*`) are refused; options that run programs or load code (`up`, `down`, `plugin`, `engine`, `providers`, `iproute`, …) must be approved per config hash. The parser follows OpenVPN's own rules (quotes, escapes, `--` prefixes, `<connection>` blocks) |
| OpenVPN logins | asked over the management socket (root-owned folder, socket handed only to you and restricted to your user); one session per tunnel, kept open so a server's re-authentication is answered; passwords only in your login Keychain, keyed by the server the config points at (remote, port, protocol, verify-x509-name), not by its name; OTP codes never stored; removed with the last tunnel that uses them |
| OpenVPN daemon identity | a PID file is never trusted alone: the process must be `openvpn`, started before the PID file was written (app) or have that PID file on its command line (root scripts), so a reused PID is never reported as the tunnel or signalled |
| Stopping OpenVPN | management request, then SIGTERM, then SIGKILL (root, after the identity check), each followed by a check that the daemon is gone; after SIGKILL split DNS is repaired. Failures and timeouts are reported, not ignored |
| OpenVPN daemon logs | `/var/run/wgtoggle-ovpn/NAME.log`, root-owned `0600` (umask 077), this run and the previous one only; not included in WGToggle's log export |
| Server-pushed settings | routes come from the server; pushed DNS only becomes split DNS for pushed domains (validated as hostnames and IP addresses), never a global DNS change |
| OpenVPN scripts (`up`, `plugin`, …) | shown and approved per config hash, like WireGuard hooks; WGToggle's own DNS script is root-owned and takes the same system-wide lock as every other resolver change, even when openvpn runs it on a reconnect |
| Root via config hooks (`PostUp`…) | shown and approved per config hash before they run; configs in `/etc/wireguard` are root-owned |
| Private keys | configs `0600`; keys redacted from logs, exports and privileged job output before it reaches disk; `meta` never prints key lines |
| Privileged job output | root-owned `0711` directory with an unguessable `0600` output file handed to you only when complete; removed a minute later |
| Overlapping root changes | one system-wide lock (`/var/run/wgtoggle-root.lock`) for every privileged job, helper `up`/`down` and DNS repair; the app refuses new admin work while a timed-out job still runs |
| Broken installs | root-owned journal, crash-safe backups (copied, verified, then published), rollback or completion on the next run |
| Kill switch | pf rules bound to each protected tunnel's own interface, most specific network first, without naming physical interfaces, all stateless; loading them cuts existing connections to protected networks. Full tunnels block everything else (IPv4 and IPv6) except loopback, DHCP, neighbour discovery, VPN servers, explicit exceptions and resolvers, and the LAN unless strict; only one full tunnel can be protected. An unreadable config never weakens the loaded rules. Verified every minute, after wake and network changes: pf enabled, `com.apple/*` anchors evaluated, and a fingerprint of the loaded rules unchanged |
| Connecting (WireGuard) | strict config parsing (unknown keys, bad numbers and addresses are errors); a connect only succeeds when the UAPI reply is complete, every route is in the routing table through the tunnel, and every PreUp/PostUp hook succeeded; otherwise it's undone |
| Disconnecting (WireGuard) | runtime state is kept until the interface is really gone; wireguard-go is only signalled if its PID still has the exact start time and executable recorded at connect; a failed connect reports whether undoing it worked. Tunnels left by wg-quick (older versions) are cleaned up without running Homebrew tools as root |
| Global DNS (`DNS =` in a config) | originals (servers and search domains, per network service) saved in root-owned `/var/db/wgtoggle-globaldns` before a service is changed (one that can't be read isn't changed); tunnels share it as a stack, the last one out restores; every change is read back, and the backup is only removed after a verified restore. A damaged backup stops all changes until `wgtoggle dns repair --reset` |
| Route changes | the background route monitor and multi-hop routes take the same system-wide root lock as connects, DNS repair and the kill switch |

**Known limits:**
- **Dependency provenance.** The root-owned copies of `wireguard-go`, `openvpn` and its libraries are taken from Homebrew's official bottles: the installer (running as root) downloads them and checks each against the SHA-256 published by Homebrew's API over HTTPS, and records formula, version, bottle tag and hash in `PROVENANCE`. Offline, it falls back to the local Homebrew files and records that they're unverified. What's verified is that the files are Homebrew's; WGToggle can't vouch for Homebrew's build itself. The installer is still started from the app, which runs as you (see the trust boundary above).
- **Not notarized.** Releases are ad-hoc signed. Each release has a SHA-256 file and a GitHub build provenance attestation (`gh attestation verify WGToggle-x.y.z.dmg --repo ppodolak/wgtoggle`), which ties the DMG to the public CI run that built it.
- **Hook approvals live in your user's preferences.** Code running as you can pre-approve hooks; this only matters for configs your user can write (not for root-owned ones in passwordless mode).
