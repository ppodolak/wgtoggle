# Contributing

Thanks for wanting to help. Bug reports, ideas and pull requests are all welcome.

## Reporting a bug

Open an [issue](https://github.com/ppodolak/wgtoggle/issues/new/choose) and include:

- macOS version and WGToggle version (menu → **About WGToggle**)
- what you did, what you expected, what happened
- the output of `--diagnose` (it prints no keys):

  ```bash
  /Applications/WGToggle.app/Contents/MacOS/WGToggle --diagnose
  ```

- relevant lines from the Log Explorer (menu → **Log Explorer…** → select → Copy)

Never paste a full `.conf` file. It contains your private key.

Security problems: please don't open a public issue, see [SECURITY.md](SECURITY.md).

## Development

Requirements: macOS 13+, Xcode Command Line Tools (`xcode-select --install`), Homebrew with `wireguard-go` (and `openvpn` for the OpenVPN tests).

```bash
git clone https://github.com/ppodolak/wgtoggle.git
cd wgtoggle
./build.sh        # build/WGToggle.app and build/WGToggle.dmg
Tests/run.sh      # self-tests
open build/WGToggle.app
```

There's no Xcode project. The app is plain Swift compiled with `swiftc`:

| File | What's in it |
|---|---|
| `Sources/main.swift` | entry point: app or command line |
| `Sources/AppDelegate.swift` | app state, launch, icon |
| `Sources/AppDelegate+*.swift` | menu bar, tunnel actions, config editing, settings |
| `Sources/Core.swift` | tunnels, config parsing, conflicts, hook approval, logging, admin commands |
| `Sources/CLI.swift` | `wgtoggle` command line tool |
| `Sources/OpenVPN.swift` | OpenVPN configs, launch, management interface, logins, Keychain |
| `Sources/Helper.swift` | passwordless mode |
| `Sources/Stats.swift` | traffic counters, stuck detection |
| `Sources/Features.swift` | split DNS, profiles, auto-connect, updates, shortcut, QR |
| `Sources/LogExplorer.swift` | log window (SwiftUI) |
| `Sources/Notify.swift` | notifications |

## Pull requests

- Keep them focused. One change per PR is easier to review.
- Run `Tests/run.sh` and add a test when you change parsing, the helper or anything security related.
- Anything that runs as root (hooks, the helper script, the installer) gets extra scrutiny. Explain why the change is safe.
- No new dependencies unless there's a very good reason.
- Update the README if behaviour changes, and add a line to [CHANGELOG.md](CHANGELOG.md) under *Unreleased*.

## Releases

Maintainers tag a version (`git tag v1.4.0 && git push origin v1.4.0`). CI builds the DMG, publishes the release and updates the Homebrew cask.

### Signing and notarization

Tag builds are signed with a Developer ID and notarized when these repository secrets exist (otherwise the release is ad hoc signed):

| Secret | What |
|---|---|
| `DEVELOPER_ID_P12` | the "Developer ID Application" certificate and key, exported as .p12, base64 |
| `DEVELOPER_ID_P12_PASSWORD` | the .p12's password |
| `NOTARY_APPLE_ID`, `NOTARY_TEAM_ID` | Apple ID and team ID of the developer account |
| `NOTARY_PASSWORD` | an app-specific password for that Apple ID |

Locally: `SIGN_IDENTITY="Developer ID Application: …" ./build.sh` (add the `NOTARY_*` variables to notarize too).

## Long runs, reboots and sleep

CI runs `Tests/soak.sh` weekly (WireGuard rounds against a clean baseline, then OpenVPN and two WireGuard tunnels up together, with CPU and memory of the tunnel processes). For a 24-hour run, start the **soak** workflow by hand with `mixed_minutes: 1440` and `self_hosted: true` on a Mac registered as a self-hosted runner (GitHub-hosted runners stop after a few hours).

Real reboots, sleep/wake and Wi-Fi/Ethernet changes need a real Mac. With passwordless mode, a protected tunnel and `wgtoggle killswitch boot on`:
1. Restart. Before logging in nothing protected may get through; after logging in, `wgtoggle killswitch verify` says `enforced`.
2. Sleep for a few minutes, wake, and check `wgtoggle status` and `wgtoggle killswitch verify` again.
3. Switch between Wi-Fi and Ethernet with a full tunnel up; it must stay up and `wgtoggle dns` / `scutil --dns` must still show its DNS.

