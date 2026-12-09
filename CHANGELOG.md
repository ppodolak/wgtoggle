# Changelog

## 1.22.0 - 2026-12-09

### Added
- Import from other apps: menu → Import from Tunnelblick or Viscosity…, or `wgtoggle import --from-apps`. Tunnelblick `.tblk`, Viscosity exports (`.visc`, `.visz`), the WireGuard app's exported zip and folders of configs can be imported directly too.
- Config editor: checks the config as you type and shows the first mistake with its line (Save stays off until it parses), shows the interface's public key, and has a New Key Pair button. Add Tunnel starts from a template when the clipboard holds no config.
- Network rules: an Ethernet rule (wins over Wi-Fi while a cable is connected), and rules that turn every tunnel off on a network you trust (`wgtoggle wifi set "HomeNet" -`). The menu item is now Switch by Network.
- Release builds are signed with a Developer ID (hardened runtime) and notarized when the repository has the signing secrets; otherwise they stay ad hoc signed, and the release notes say which.

### Security
- Global DNS: services are listed whether enabled or not. A service switched off while connected keeps its backup and is restored; only a service that no longer exists is dropped. Only enabled services get the tunnel's DNS.
- Global DNS: a failure to reapply DNS after a network change is no longer silent. The menu and `wgtoggle status` show it until a later change or `wgtoggle dns repair` succeeds.
- Kill switch: rules only count as enforced once existing connections were cut too; until then the status is `incomplete` and the app reloads them.
- Kill switch: turning off checks the anchor is empty and pf's reference is released; if not, it reports an error and keeps its state so a retry works.
- Kill switch: a server known by name carries the addresses it had when the rules were loaded. At startup they're replaced by fresh ones when the name resolves, so old addresses no longer stay open next to new ones.
- Kill switch status reports `overridden` when pf checks another `pass … quick` rule or anchor before Apple's anchors.

### Changed
- Passwordless helper v18 (the app still works with v17).

### Tests
- Mixed run: each WireGuard tunnel needs a status record, a handshake from the last 3 minutes and growing received bytes; CPU use has a limit (`MIXED_MAX_CPU`, default 10% of one core), and a running WGToggle app is measured too.
- Kill switch on real pf: a rule ahead of Apple's anchors is reported; turning off leaves an empty anchor; startup drops a server's old address.

## 1.21.0 - 2026-11-29

### Security
- Tool verification on Macs Homebrew no longer builds the newest version for (some Intel Macs): the installed version's bottle is taken from Homebrew's registry by the SHA-256 its index lists.
- Tool verification fails closed: a checksum mismatch, malformed package information or a Mac without a verified build aborts the helper install; only when Homebrew can't be reached does the app offer the local copies, and only after you approve them.
- Full-tunnel kill switch: loading it also cuts existing connections outside the tunnel (pf states created by other rules); failing to cut them is reported as an error.
- The kill switch check always refreshes what pf really enforces, even when the wanted policy can't be worked out; that error is shown on its own line in the menu.
- Boot-time kill switch: runs under the system-wide root lock; servers known by name are resolved again when the network comes up (DNS settings change), so a server whose address changed isn't locked out; once WGToggle has loaded its own policy after startup, startup runs leave it alone. The app also refreshes the policy at launch and before connecting.
- Global DNS: if macOS can't list the network services, nothing is changed and no backup is touched; every enabled service must be backed up and get the tunnel's DNS, or the connect fails.

### Changed
- Passwordless helper v17.

### Tests
- Strict full-tunnel kill switch on real pf with a live connection (everything but one address excepted, so the runner keeps working); boot-time refresh of servers known by name; an OpenVPN plus two WireGuard tunnels mixed run with CPU and memory checks on every push (2 min) and in the weekly soak (10 min, up to 24 h on a self-hosted Mac).

## 1.20.0 - 2026-11-29

### Security
- **Verified tool copies**: the passwordless helper's `wireguard-go`, `openvpn` and openvpn's libraries come from Homebrew's official bottles, checked against the SHA-256 Homebrew's API publishes, instead of the user-writable local Homebrew folder. The source is recorded in `PROVENANCE` and shown by `wgtoggle version`; offline installs fall back visibly.
- Kill switch: VPN servers are only allowed on their protocol and port; outside a full tunnel, ICMPv6 is limited to neighbour discovery and router solicitation.
- Kill switch: explicit enforcement states (`enforced`, `pf-disabled`, `anchor-not-evaluated`, `rules-missing`, `rules-modified`) in `wgtoggle killswitch verify` and the menu; a protected tunnel whose config isn't found keeps its rules (removing a tunnel unprotects it on purpose).
- Kill switch: optional enforcement from startup (`wgtoggle killswitch boot on`, menu → Enforce from Startup), via a root LaunchDaemon that loads the policy before anyone logs in.

### Fixed
- A connect fails (and is undone) when its global DNS can't be applied.
- Global DNS follows network services by their system ID, so renaming a service doesn't break restoring it; an unreadable backup counts as damaged, not missing.
- Multi-hop and the kill switch now see the servers of root-owned WireGuard configs (passwordless mode).

### Changed
- Passwordless helper v16.

### Tests
- A pf state created by another anchor's `keep state` rule is removed when the kill switch loads; IPv6 packets to a protected network are counted as blocked by pf; boot-time enforcement; a weekly soak test (WireGuard rounds with handshake, DNS and kill switch checks against a clean baseline, then the OpenVPN suite).

## 1.19.0 - 2026-11-29

### Security
- Kill switch rules are stateless, and loading them cuts existing connections to protected networks: a connection opened earlier can't keep flowing (tested with a live TCP connection on real pf).
- The kill switch check compares a fingerprint of the rules pf really holds and checks the `com.apple/*` anchors are evaluated, instead of only counting rules. `wgtoggle killswitch verify` runs it on demand.
- An unreadable config or an unknown interface leaves the loaded kill switch rules alone instead of loading weaker ones.
- Full-tunnel kill switch: DNS outside the tunnel only to resolvers you allow (`wgtoggle killswitch resolver add IP`); strict mode without the local network; explicit exceptions (`allow NET`). Only one full tunnel can be protected at a time.
- Tunnels left by wg-quick are taken down without running Homebrew's wg-quick or bash as root.
- wireguard-go is only signalled when its PID still has the exact start time and executable recorded at connect.

### Fixed
- A failed connect says whether undoing it worked (and keeps the state to retry when it didn't).
- Server routes of full tunnels are shared between tunnels using the same server and replaced in place on network changes, so a failed update keeps the old route.
- Network changes are detected by gateway *and* interface (Wi-Fi to Ethernet behind the same router).
- Global DNS: every change is read back; the backup is only removed after a verified restore; a service whose settings can't be read isn't changed; a damaged backup stops changes until `wgtoggle dns repair --reset`.

### Changed
- Passwordless helper v15.

### Tests
- A real WireGuard handshake and encrypted keepalives between two tunnels on the CI runner; global DNS restore failures injected with a fake `networksetup`.

## 1.18.0 - 2026-11-29

### Added
- **Profiles by Wi-Fi network**: tie a profile to a Wi-Fi network (or to all other networks) and WGToggle switches when you join it (on its own in passwordless mode, otherwise with a notification). Menu → Profiles → Switch by Wi-Fi, or `wgtoggle wifi`.
- **Traffic history per tunnel**: daily received/sent totals for 90 days, as a chart (menu → Traffic History…) and `wgtoggle traffic [NAME] [--days N] [--json]`.
- Shell completions cover every command.

### Security
- **Kill switch** rules are bound to each protected tunnel's own interface: its traffic can't leave over Wi-Fi, Ethernet or another VPN, and a narrower protected network is blocked even inside a broader tunnel. Rules don't name physical interfaces, so adapters plugged in later are covered.
- **Full-tunnel kill switch**: a protected tunnel that routes everything (`0.0.0.0/0`, `::/0`) now blocks all other traffic (IPv4 and IPv6) except LAN, loopback and the VPN servers; before, such routes were skipped. Private-network tunnels behave as before.
- The kill switch is verified (pf enabled, rules loaded, matching the tunnels' interfaces) every minute, after wake and after network changes, and reloaded if needed (passwordless mode).
- Multi-hop routes and the background route monitor take the system-wide root lock.

### Fixed
- WireGuard connects fail (and are undone) when a route can't be installed or isn't in the routing table afterwards, when a server would be routed into its own tunnel, when wireguard-go's reply is incomplete, or when a `PreUp`/`PostUp` hook fails (as with wg-quick; add `|| true` to a hook that may fail).
- Disconnecting keeps the runtime state until the interface is really gone, stopping wireguard-go by verified PID if needed, so a failed teardown can be retried.
- Global DNS (`DNS =`) restores search domains too, is shared correctly between tunnels (the last one out restores the original), and survives a crash or reboot: the originals are kept in `/var/db`, and `dns repair` and app launch put them back.
- Configs are validated strictly: unknown keys or sections, out-of-range ports, MTU and keepalive, bad addresses and endpoints are errors with the line number.
- Moving private keys to or from the Keychain is all or nothing; `wgtoggle keys` shows where each config's key lives, and passwordless mode says why it isn't used.
- Tunnels started by wg-quick (older versions) are taken down by wg-quick when it's still installed, so its DNS changes are undone too.

- OpenVPN: one management session per tunnel for **all** WGToggle processes of a user. The app or CLI that holds it answers the others through a private broker socket (status, stop), so the CLI and the app no longer queue behind each other on OpenVPN's single management connection.
- OpenVPN: a server's request to log in again is kept until a process that can ask you answers it (it used to be dropped when the CLI saw it first), and the login dialog no longer holds up status updates.
- OpenVPN: replies are matched to the command that was sent, so a late acknowledgement can't be taken for status data; closing the connection waits for any conversation in progress.
- OpenVPN: a daemon is recognised only if it's `openvpn` from the helper or Homebrew, owned by root (unless the config drops privileges), and started before its PID file was written.
- OpenVPN: if the daemon can't be stopped after a failed or cancelled login, both problems are reported.
- OpenVPN: a connect holds a per-user lock from before the daemon starts until the login is done, so the app's status poll can't take over a login started from the CLI; deleting a tunnel while it connects no longer risks a hang; login questions from an earlier daemon are never replayed to a new one; one failed re-login no longer counts against later ones.
- OpenVPN: daemons that drop privileges (`user nobody`) are recognised again (ownership is proven by the root-written PID file), and state checks no longer read configs.
- OpenVPN logins: removing a tunnel also removes logins saved by 1.17 unless another tunnel uses them; `<pkcs12>` configs get their own login.
- OpenVPN logins in the Keychain: moving them to a new account never deletes the old entry unless the new one was saved and read back; saving updates in place. The account now also covers the CA, the client certificate and the server verification options, and `# wgtoggle-login: LABEL` keeps two accounts on one server apart.

### Changed
- Passwordless helper v14 (update it from Settings).

## 1.17.0 - 2026-11-29

### Security
- **OpenVPN option policy**, enforced at import, before every connect and by the passwordless helper on root-owned configs: options that write or read files as root, include other files or touch the management interface are refused; more code-loading options (`engine`, `providers`, `iproute`, …) need approval.
- The OpenVPN config parser follows OpenVPN's rules (single quotes, backslash escapes, `--` prefixes, `<connection>` blocks), so options can't hide from the checks.
- A reused PID is never mistaken for a tunnel's openvpn or signalled: the process is identified, not just the PID file.
- OpenVPN daemon logs are private (`0600`) and only this run and the previous one are kept.
- OpenVPN logins in the Keychain are tied to the server a config points at, not its name. Existing logins move over once.

### Fixed
- Disconnecting OpenVPN checks that the daemon is gone (request, SIGTERM, then SIGKILL with split DNS repair) and reports a failure instead of ignoring it.
- OpenVPN's DNS script takes the same root lock as other resolver changes, also on reconnects.
- The strict concurrency CI check now fails on compile errors too.

### Changed
- One management session per OpenVPN tunnel for login, status and stop, instead of a new connection per status poll. A server asking a running tunnel to log in again gets the login dialog.
- The OpenVPN connect timeout counts only time spent waiting on the network, not time in a login dialog. **Cancel Login** in the menu stops a login that's waiting on the server.
- Passwordless helper v12 (update it from Settings).

## 1.16.0 - 2026-11-29

### Changed
- **No more wg-quick or `wg`.** WGToggle now brings WireGuard tunnels up itself and only needs `wireguard-go`: config over its UAPI socket, addresses, MTU (auto = default interface − 80), routes, full tunnels (`0.0.0.0/0`, `::/0`) with direct routes to the servers that follow network changes, `Table = off`, global `DNS =` with restore, and `PreUp`/`PostUp`/`PreDown`/`PostDown` with `%i`/`%I`. Tunnels started by older versions can still be turned off. The Homebrew cask now depends on `wireguard-go` instead of `wireguard-tools`.
- Passwordless helper v11: no root copies of bash, wg-quick or wg anymore.

### Added
- **Kill switch** per tunnel (pf): while a protected tunnel is down, its networks are blocked instead of leaking to the local network.
- **Multi-hop**: route a tunnel's server through another tunnel.
- **Private keys in the Keychain** (optional): configs keep a marker instead of the key.
- **Siri and Shortcuts** actions, and `wgtoggle://` links (up, down, toggle, profile, up-all, down-all).
- `wgtoggle genkey` and `wgtoggle pubkey`.

## 1.15.0 - 2026-11-29

### Added
- **OpenVPN support.** `.ovpn` configs run next to WireGuard tunnels with the same menu, profiles, auto-connect, health and connectivity checks, Network Inspector and CLI.
  - Every login type: certificate only, username/password, encrypted private key, static challenge (OTP), server challenge (CRV1). Logins can be remembered in the Keychain; OTP codes never are.
  - Pushed DNS (`dhcp-option DNS` + `DOMAIN`) becomes split DNS, shared safely with WireGuard tunnels.
  - Import inlines referenced certificate/key files; `openvpn` is installed with Homebrew when needed.
  - Passwordless mode (helper v8) includes a root-owned `openvpn` and `/etc/openvpn`.
  - CLI logins from `WGTOGGLE_OVPN_*` environment variables, the Keychain or the terminal.
- `wgtoggle import FILE [NAME]` for WireGuard and OpenVPN configs.
- Network Inspector shows live routes from the routing table (including server-pushed ones) and the tunnel type.
- CI: real OpenVPN servers on every runner, connecting with each login type, wrong password, pushed routes and DNS, and the passwordless helper.

## 1.14.3 - 2026-11-29

### Fixed
- Turning on passwordless mode could delete a config that was edited while the install ran. Originals are only removed if they're unchanged; otherwise they're kept and you're told.
- The cleanup of old privileged job results could remove the folder of a job that was still running; it now only removes finished ones.
- DNS repair at launch only runs with helper v7+, which takes the system-wide lock.
- A slow statistics sample can't pile up behind the 5-second timer anymore (one at a time).

### Changed
- CI runs the self-tests and the real integration test on macOS 15, macOS 26 and Intel (macOS 15). GitHub no longer offers macOS 13/14 runners, so those versions are built for but not tested.
- Releases can be re-run safely: an existing release gets its files re-uploaded, and the cask is only committed when it actually changes.

## 1.14.2 - 2026-11-28

### Fixed
- A spurious "connected" notification at launch in passwordless mode: the brief "unknown" state before the helper's first answer counted as "down" (and could also trigger an unneeded auto-reconnect). Unknown is now never treated as a change.

## 1.14.1 - 2026-11-28

No code change: the fix described for this version was missing from the build. It shipped in 1.14.2.

## 1.14.0 - 2026-11-28

### Added
- Connectivity checks per tunnel (TCP `host:port` or an HTTP(S) URL), every 30 s while up; shown in the menu and notified on failure. `wgtoggle check` and `wgtoggle health`.
- Network Inspector window (⌘I): routes, DNS domains, checks, conflicts and active resolvers.
- **Resume Auto-restart** for a tunnel that's suspected of being used on another device.
- Release DMGs carry a GitHub build provenance attestation.
- Threat model in SECURITY.md.
- CI: Thread Sanitizer run, Swift 6 strict-concurrency gate (zero warnings), and a real integration test (real wg-quick tunnel, real helper install, helper-driven up/down).

### Changed
- Every privileged job (admin actions, helper up/down, DNS repair, installs) takes one system-wide lock, so jobs from the app, the CLI or another instance never overlap. A timed-out job blocks new admin work until it finishes.
- Privileged job output: private (`0600`) file in a root-owned unlistable directory, keys redacted before it's written, removed a minute after the job.
- Installer backups are crash-safe (copied, verified, published by rename) and a failed rollback keeps the journal for the next attempt. Staging files are unique per run.
- The app's main thread never waits for the helper: first status reads return "unknown" briefly while a background refresh runs; results from before a change can't overwrite newer ones.
- Stricter helper status parsing: duplicate peers, invalid interface names and negative timestamps are rejected.
- Passwordless helper v7.
- "May be in use on another device" is worded as a suspicion (an unstable network can look the same).

### Fixed
- Output of a helper call could be read while still being written (data race); incomplete output is now an error.

## 1.13.1 - 2026-11-27

### Changed
- Menu bar icon uses outlined shields in every state: outline (all down), half (some up), outline with a check (all up), outline with ! (a tunnel looks stuck).

## 1.13.0 - 2026-11-27

### Added
- Detects a config that's probably connected on another device (stuck again shortly after recovering): explains it in a notification and in the menu, and pauses auto-restart for that tunnel so the two devices don't keep stealing the connection from each other. Connecting manually clears it.

## 1.12.2 - 2026-11-27

### Fixed
- The app froze (spinning cursor) while an admin action ran after the password prompt, most noticeably when updating the passwordless helper. The main thread now only shows the password dialog; the work runs as a detached root job and the app waits for its result in the background, so the menu and icon stay responsive.

## 1.12.1 - 2026-11-27

### Fixed
- The app could freeze if a helper call hung (for example a stuck `wireguard-go`): helper calls now time out (5 s for status, 60 s for connect/disconnect), the menu and icon read the cached status instead of waiting for sudo, and a slow call no longer blocks other readers.
- Restart history per tunnel is trimmed to the last 15 minutes.

## 1.12.0 - 2026-11-27

### Changed
- Helper installation keeps a root-owned journal (`/var/db/wgtoggle-install.journal`). An install killed at any point, including a first install or during cleanup, is undone or finished correctly by the next run.
- Passwordless helper v6: status output is verified (record count, no duplicates, nothing after the end marker, no orphan peers). Anything off means "unknown".
- In passwordless mode the tunnel's real interface (from wg-quick's runtime file) decides its state; address matching is only used without the helper.
- `wgtoggle status --strict` uses one snapshot for both the output and the exit code.
- `wgtoggle profile` stops at the first failed stage and rolls back right away.

### Fixed
- Split-DNS markers written by 1.9/1.10 hooks (no tunnel name) were removed by `dns repair` even while their tunnel was running.

## 1.11.1 - 2026-11-27

### Added
- Notification at launch when the passwordless helper is older than the app needs. Click it to update (one password prompt).

## 1.11.0 - 2026-11-27

### Added
- `wgtoggle status --strict`: exit 4 if any tunnel's state can't be determined.
- An install that was interrupted (power loss, killed) is recovered automatically by the next one.

### Changed
- Split-DNS markers record the tunnel name as well as its `utun`, and are checked against wg-quick's runtime file. A reused `utun` after a reboot no longer keeps a dead tunnel's resolver.
- `wgtoggle profile` refuses to start when a tunnel's state is unknown, and verifies the rollback with the same rules.
- Passwordless helper v5: status output ends with a completeness marker; incomplete or garbled output means "unknown" instead of partial data.
- Rollback keeps restoring the remaining parts even if one step fails.

### Fixed
- Two configs with the same interface address could be mixed up; without the helper they now show "unknown".

## 1.10.0 - 2026-11-27

### Added
- `wgtoggle dns repair`, and automatic repair at launch in passwordless mode: resolvers left by a crashed tunnel or a reboot are rebuilt, restored or removed.

### Changed
- Root commands use system directories first in `PATH`, and `wg-quick` is always started by absolute path. A planted file in Homebrew's `bin` can't shadow `cp`, `install` or other system tools anymore.
- Helper installation is a full transaction: any failure (including explicit exits) restores the previous helper, sudo rule and migrated or overwritten configs; a failed first install leaves nothing behind.
- A failing passwordless helper makes tunnel state "unknown" instead of looking like everything is down.
- Passwordless helper v4 (`dns-repair`).

### Fixed
- The installer's post-install check never aborted: macOS's bash 3.2 ignores `set -e` for a failing `[[ ]]`.
- Profile verification could read cached state right after a change; the cache is now cleared after every connect/disconnect. Unknown tunnels make profile verification report "incomplete" (exit 4).

## 1.9.0 - 2026-11-27

### Added
- Keys are redacted from logs (file, unified log, Log Explorer exports).
- Helper installer rolls back to the previous helper and sudo rule if any step fails, and checks every migrated config byte for byte.
- `wgtoggle profile` reports whether the rollback worked (exit `1` restored, `3` rollback failed).

### Changed
- Split-DNS state moved to `/var/db/wgtoggle-dns` so it survives reboots. Configs converted by earlier versions keep working.
- A peer is flagged as soon as anything is sent to it without a fresh handshake (unreachable peers only send small handshake attempts).
- `wgtoggle routes` says it shows configured AllowedIPs.

### Fixed
- `wgtoggle down` skipped tunnels whose state was unknown.
- Peer monitoring kept data for tunnels that were down and peers that were removed.
- Routing-message parsing reads unaligned data safely and stops on malformed lengths.

## 1.8.0 - 2026-11-27

### Added
- Per-peer health for configs with several peers (passwordless mode): a peer that gets traffic but no handshake is shown in the menu and notified, even when other peers work. `wgtoggle status --json` lists peers.

### Changed
- Passwordless helper v3 (per-peer status). **Settings → Update Passwordless Helper…** appears if you use passwordless mode.
- `AppDelegate.swift` split into extensions: menu bar, tunnel actions, config editing, settings.

## 1.7.0 - 2026-11-27

### Added
- **Settings → Use Root-Owned wg-quick**: root-owned tool copies without passwordless mode. Password prompts stay; Homebrew's user-writable files are no longer run as root.
- `wgtoggle profile` switches under one lock, verifies the result and restores the previous tunnels if the switch fails.
- `wgtoggle conflicts` exits with `4` and names the tunnels it couldn't inspect instead of reporting success.
- IPv6-only tunnels are detected and monitored.

### Changed
- Shared split DNS keeps each tunnel's nameservers: when one tunnel disconnects, the resolver is rebuilt from a tunnel that's still running. A resolver file that existed before WGToggle is restored afterwards.
- A tunnel whose state can't be verified (unreadable config, no helper) is shown as "status unknown" instead of up.
- Version comparison handles prereleases (`1.7.0` is newer than `1.7.0-beta.2`).

### Fixed
- A scheduled automatic restart could reconnect a tunnel you had disconnected in the meantime.

## 1.6.0 - 2026-11-27

### Added
- Two tunnels can share a split-DNS domain: hooks written by WGToggle track which running tunnels use a resolver and only remove it when the last one disconnects. No more warning for configs that use them.
- Shell completion for zsh, bash and fish (commands, tunnel names, profiles), installed by the Homebrew cask.
- The app and `wgtoggle` no longer change tunnels at the same time (shared lock; the CLI waits, the app reports busy).
- `wgtoggle list --names` and `--profiles` for scripts and completion.

## 1.5.0 - 2026-11-27

### Added
- `wgtoggle routes`, `conflicts`, `dns` and `version`. Stable exit codes; JSON output now has a `version` field.
- Conflict checks also cover root-owned configs in passwordless mode (via a key-free `meta` helper command).
- Auto-restart backoff: 10 s, 20 s, 40 s, then a 15 minute pause, so an unreachable server doesn't cause endless reconnects.
- **Settings → Update Passwordless Helper…** when a newer helper is available.

### Changed
- Health check trusts a fresh handshake when one is known, so one-way traffic no longer looks stuck.
- Code split into `Core.swift`, `AppDelegate.swift` and a small `main.swift`.

### Fixed
- With root-owned configs, a tunnel whose `wireguard-go` had died could be shown as up as long as any other tunnel was running. Status is now checked per tunnel, and the helper skips stale name files.

## 1.4.0 - 2026-11-27

### Added
- `wgtoggle` command line tool (installed by the Homebrew cask).
- IPv6 overlap checks and warnings for `::/0`, invalid `AllowedIPs` entries, and split DNS domains shared by two tunnels.
- README screenshots, demo GIF and a `--demo` mode used to make them.

### Changed
- When passwordless mode is installed, password-prompted commands also use the root-owned tool copies instead of Homebrew's.
- Command output is marked private in the unified log.
- CI: read-only build job, separate release job holding write access and the tap token, actions pinned to commit SHAs, Dependabot for actions.

### Fixed
- Traffic counters resetting after a tunnel restart could trigger a false "stuck" warning.
- Log Explorer level filters were hard to read when enabled.

## 1.3.0 - 2026-11-26

### Added
- Live stats per tunnel: traffic, last handshake and IP. Hold ⌥ to copy the IP.
- Stuck tunnel detection (traffic out, nothing back) with a notification and optional automatic restart.
- Passwordless mode using a root-owned helper and a narrow sudoers rule.
- Split DNS conversion when importing a config with a global `DNS =` line.
- Auto-connect at launch, after wake, after network changes and when a tunnel drops.
- Profiles, tunnel editing, QR code import, global shortcut ⌃⌥⌘T.
- Update check against GitHub Releases.
- About window.
- `--diagnose` command line flag.
- Self-tests, run in CI.
- Homebrew cask: `brew install --cask ppodolak/tap/wgtoggle`.

### Fixed
- Connecting and disconnecting failed with "Authorization failed" in 1.2.0.
- Tunnels were shown as up after `wireguard-go` had exited.

## 1.2.0 - 2026-11-26

### Added
- Log Explorer window, notifications, connecting animation, Show in Dock, Buy Me a Coffee link.
- Hook approval, overlap and DNS warnings when adding tunnels.
- Import several configs, paste a config, drag files onto the app, remove tunnels.

### Known issues
- Connecting and disconnecting fail with "Authorization failed". Fixed in 1.3.0.
