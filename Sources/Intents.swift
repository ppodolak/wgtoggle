import AppIntents
import AppKit

// MARK: - Shortcuts / Siri (App Intents)
//
// Actions in the Shortcuts app: connect, disconnect or toggle a tunnel, switch profile, connect/disconnect all,
// and ask whether a tunnel is up. Siri runs them by phrase or via any shortcut. They run inside WGToggle and use
// the same code as the menu (password prompt unless passwordless mode is on).

struct TunnelEntity: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "VPN Tunnel"
    static let defaultQuery = TunnelQuery()
    let id: String
    var displayRepresentation: DisplayRepresentation { DisplayRepresentation(title: "\(id)") }
}

struct TunnelQuery: EntityQuery {
    func entities(for identifiers: [String]) async throws -> [TunnelEntity] {
        let names = Set(listTunnels().map(\.name))
        return identifiers.filter(names.contains).map(TunnelEntity.init)
    }
    func suggestedEntities() async throws -> [TunnelEntity] { listTunnels().map { TunnelEntity(id: $0.name) } }
}

struct ProfileEntity: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "VPN Profile"
    static let defaultQuery = ProfileQuery()
    let id: String
    var displayRepresentation: DisplayRepresentation { DisplayRepresentation(title: "\(id)") }
}

struct ProfileQuery: EntityQuery {
    func entities(for identifiers: [String]) async throws -> [ProfileEntity] {
        identifiers.filter { Profiles.all[$0] != nil }.map(ProfileEntity.init)
    }
    func suggestedEntities() async throws -> [ProfileEntity] { Profiles.all.keys.sorted().map(ProfileEntity.init) }
}

enum IntentError: Error, CustomLocalizedStringResourceConvertible {
    case noTunnel(String), notRunning
    var localizedStringResource: LocalizedStringResource {
        switch self {
        case .noTunnel(let n): return "There's no tunnel named \(n)."
        case .notRunning: return "WGToggle isn't ready yet."
        }
    }
}

@MainActor
private func appDelegate() throws -> AppDelegate {
    guard let d = NSApp.delegate as? AppDelegate else { throw IntentError.notRunning }
    return d
}

@MainActor
private func findTunnel(_ name: String) throws -> Tunnel {
    guard let t = listTunnels().first(where: { $0.name == name }) else { throw IntentError.noTunnel(name) }
    return t
}

/// Waits (up to `seconds`) until `done` holds; the actual work runs in the app's background queue.
@MainActor
private func waitUntil(_ seconds: Double = 90, _ done: () -> Bool) async -> Bool {
    for _ in 0..<Int(seconds * 2) {
        if done() { return true }
        try? await Task.sleep(nanoseconds: 500_000_000)
    }
    return done()
}

struct ConnectTunnelIntent: AppIntent {
    static let title: LocalizedStringResource = "Connect VPN Tunnel"
    static let description = IntentDescription("Connects a WireGuard or OpenVPN tunnel in WGToggle.")
    @Parameter(title: "Tunnel") var tunnel: TunnelEntity

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let t = try findTunnel(tunnel.id)
        try appDelegate().setState([t], up: true)
        let ok = await waitUntil { t.isUp }
        return .result(dialog: IntentDialog(stringLiteral: ok ? "\(tunnel.id) is connected." : "\(tunnel.id) isn't connected yet."))
    }
}

struct DisconnectTunnelIntent: AppIntent {
    static let title: LocalizedStringResource = "Disconnect VPN Tunnel"
    static let description = IntentDescription("Disconnects a tunnel in WGToggle.")
    @Parameter(title: "Tunnel") var tunnel: TunnelEntity

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let t = try findTunnel(tunnel.id)
        try appDelegate().setState([t], up: false)
        let ok = await waitUntil { !t.isUp }
        return .result(dialog: IntentDialog(stringLiteral: ok ? "\(tunnel.id) is disconnected." : "\(tunnel.id) is still disconnecting."))
    }
}

struct ToggleTunnelIntent: AppIntent {
    static let title: LocalizedStringResource = "Toggle VPN Tunnel"
    @Parameter(title: "Tunnel") var tunnel: TunnelEntity

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let t = try findTunnel(tunnel.id)
        let goingUp = !t.isUp
        try appDelegate().setState([t], up: goingUp)
        let ok = await waitUntil { t.isUp == goingUp }
        let state = ok ? (goingUp ? "connected" : "disconnected") : (goingUp ? "still connecting" : "still disconnecting")
        return .result(dialog: IntentDialog(stringLiteral: "\(tunnel.id) is \(state)."))
    }
}

struct IsTunnelConnectedIntent: AppIntent {
    static let title: LocalizedStringResource = "Is VPN Tunnel Connected"
    @Parameter(title: "Tunnel") var tunnel: TunnelEntity

    @MainActor
    func perform() async throws -> some IntentResult & ReturnsValue<Bool> & ProvidesDialog {
        let up = try findTunnel(tunnel.id).isUp
        return .result(value: up, dialog: IntentDialog(stringLiteral: "\(tunnel.id) is \(up ? "connected" : "not connected")."))
    }
}

struct ActivateProfileIntent: AppIntent {
    static let title: LocalizedStringResource = "Switch VPN Profile"
    @Parameter(title: "Profile") var profile: ProfileEntity

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let item = NSMenuItem()
        item.representedObject = profile.id
        try appDelegate().activateProfile(item)
        return .result(dialog: IntentDialog(stringLiteral: "Switching to \(profile.id)."))
    }
}

struct ConnectAllIntent: AppIntent {
    static let title: LocalizedStringResource = "Connect All VPN Tunnels"
    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        try appDelegate().allUp()
        return .result(dialog: "Connecting all tunnels.")
    }
}

struct DisconnectAllIntent: AppIntent {
    static let title: LocalizedStringResource = "Disconnect All VPN Tunnels"
    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        try appDelegate().allDown()
        return .result(dialog: "Disconnecting all tunnels.")
    }
}

/// Phrases Siri knows without setting up a shortcut first.
struct WGToggleShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: ConnectAllIntent(), phrases: ["Connect all tunnels with \(.applicationName)", "Connect \(.applicationName)"])
        AppShortcut(intent: DisconnectAllIntent(), phrases: ["Disconnect all tunnels with \(.applicationName)", "Disconnect \(.applicationName)"])
        AppShortcut(intent: ConnectTunnelIntent(), phrases: ["Connect a tunnel with \(.applicationName)"])
        AppShortcut(intent: DisconnectTunnelIntent(), phrases: ["Disconnect a tunnel with \(.applicationName)"])
    }
}
