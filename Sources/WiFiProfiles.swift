import CoreLocation
import CoreWLAN
import Foundation

// MARK: - Profiles by Wi-Fi network
//
// A profile can be tied to a Wi-Fi network (by name): joining it switches to that profile. One profile can
// also be set for "other networks" (any Wi-Fi without a rule, or no Wi-Fi). macOS only tells apps the Wi-Fi
// name with Location access, so the first rule asks for it. Switching happens on its own in passwordless mode;
// otherwise a notification says which profile the network wants (no surprise password prompts).

enum WiFiProfiles {
    static let key = "wifiProfiles"
    static let other = "*"   // rule key for networks without their own rule
    static let ethernet = "*ethernet"   // rule key for a wired network (wins over Wi-Fi: macOS prefers wired too)
    static let disconnect = "-"   // rule value: every tunnel down (e.g. on a trusted home network)

    /// Set from the app's path monitor: a wired Ethernet interface is connected.
    static let wired = LockedBox<Bool>()

    static func label(network n: String) -> String { n == other ? "other networks" : n == ethernet ? "Ethernet" : "“\(n)”" }
    static func label(profile p: String) -> String { p == disconnect ? "disconnect all" : p }

    /// Wi-Fi name → profile name.
    static var rules: [String: String] {
        get { (UserDefaults.standard.dictionary(forKey: key) as? [String: String]) ?? [:] }
        set { UserDefaults.standard.set(newValue, forKey: key) }
    }

    /// The profile for a network (pure, tested): the Ethernet rule when wired, else the Wi-Fi network's own
    /// rule, else the "other networks" rule. `disconnect` means every tunnel down.
    static func profile(for ssid: String?, wired: Bool = false, rules: [String: String], profiles: Set<String>) -> String? {
        let p = (wired ? rules[ethernet] : nil) ?? ssid.flatMap { rules[$0] } ?? rules[other]
        return p.flatMap { $0 == disconnect || profiles.contains($0) ? $0 : nil }
    }

    /// Current Wi-Fi name, nil when not on Wi-Fi or without Location access.
    static func currentSSID() -> String? { CWWiFiClient.shared().interface()?.ssid() }

    static var hasLocationAccess: Bool {
        let s = CLLocationManager().authorizationStatus
        return s == .authorizedAlways || s == .authorized
    }
}

/// Watches Wi-Fi changes and applies the rules. Lives on the main actor; CoreWLAN calls back on its own queue.
@MainActor
final class WiFiWatcher: NSObject, CLLocationManagerDelegate, CWEventDelegate {
    static let shared = WiFiWatcher()
    private let location = CLLocationManager()
    private var started = false
    private var lastNetwork: String??   // last network a rule was applied for (nil inside = no Wi-Fi)
    var onSwitch: ((String, String?) -> Void)?   // (profile, network)

    func start() {
        guard !WiFiProfiles.rules.isEmpty else { return }
        location.delegate = self
        if location.authorizationStatus == .notDetermined { location.requestWhenInUseAuthorization() }
        if !started {
            started = true
            CWWiFiClient.shared().delegate = self
            try? CWWiFiClient.shared().startMonitoringEvent(with: .ssidDidChange)
            try? CWWiFiClient.shared().startMonitoringEvent(with: .linkDidChange)
        }
        apply(reason: "start")
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        Task { @MainActor in self.apply(reason: "location access") }
    }
    nonisolated func ssidDidChangeForWiFiInterface(withName interfaceName: String) {
        Task { @MainActor in try? await Task.sleep(nanoseconds: 2_000_000_000); self.apply(reason: "Wi-Fi change") }
    }
    nonisolated func linkDidChangeForWiFiInterface(withName interfaceName: String) {
        Task { @MainActor in try? await Task.sleep(nanoseconds: 3_000_000_000); self.apply(reason: "Wi-Fi link") }
    }

    /// Applies the rule for the current network once per network change.
    func apply(reason: String, force: Bool = false) {
        let rules = WiFiProfiles.rules
        guard !rules.isEmpty else { return }
        let ssid = WiFiProfiles.currentSSID(), wired = WiFiProfiles.wired.get() ?? false
        if !(wired && rules[WiFiProfiles.ethernet] != nil),
           ssid == nil && CWWiFiClient.shared().interface()?.powerOn() == true && !WiFiProfiles.hasLocationAccess {
            Log.warn("Wi-Fi profiles: no Location access, so macOS doesn't tell WGToggle the Wi-Fi name")
            return
        }
        let net = wired && rules[WiFiProfiles.ethernet] != nil ? WiFiProfiles.ethernet : ssid
        if !force, let last = lastNetwork, last == net { return }
        lastNetwork = .some(net)
        guard let p = WiFiProfiles.profile(for: ssid, wired: wired, rules: rules, profiles: Set(Profiles.all.keys)) else { return }
        Log.info("network profiles (\(reason)): \(net.map { WiFiProfiles.label(network: $0) } ?? "no Wi-Fi") → \(WiFiProfiles.label(profile: p))")
        onSwitch?(p, net)
    }
}
