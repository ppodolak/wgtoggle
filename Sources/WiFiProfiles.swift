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

    /// Wi-Fi name → profile name.
    static var rules: [String: String] {
        get { (UserDefaults.standard.dictionary(forKey: key) as? [String: String]) ?? [:] }
        set { UserDefaults.standard.set(newValue, forKey: key) }
    }

    /// The profile for a network (pure, tested): its own rule, else the "other networks" rule.
    static func profile(for ssid: String?, rules: [String: String], profiles: Set<String>) -> String? {
        let p = ssid.flatMap { rules[$0] } ?? rules[other]
        return p.flatMap { profiles.contains($0) ? $0 : nil }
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
        let ssid = WiFiProfiles.currentSSID()
        if ssid == nil && CWWiFiClient.shared().interface()?.powerOn() == true && !WiFiProfiles.hasLocationAccess {
            Log.warn("Wi-Fi profiles: no Location access, so macOS doesn't tell WGToggle the Wi-Fi name")
            return
        }
        if !force, let last = lastNetwork, last == ssid { return }
        lastNetwork = .some(ssid)
        guard let p = WiFiProfiles.profile(for: ssid, rules: rules, profiles: Set(Profiles.all.keys)) else { return }
        Log.info("Wi-Fi profiles (\(reason)): \(ssid ?? "no Wi-Fi") → \(p)")
        onSwitch?(p, ssid)
    }
}
