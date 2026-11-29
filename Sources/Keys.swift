import Foundation
import Security

// MARK: - Private keys in the Keychain
//
// Optional (Settings → Keep Private Keys in Keychain): the WireGuard PrivateKey and the OpenVPN <key>/<pkcs12>
// block move out of the config files into the login Keychain. The file keeps a marker line where the key was.
// Connecting assembles a full copy in a private temp folder (0700, file 0600) for just that moment and deletes
// it right after; OpenVPN runs with --persist-key so reconnects don't need it again. In passwordless mode
// configs are root-owned (already out of reach), so keys go back into those files.

enum KeyVault {
    static let service = "WGToggle Keys"
    static let enabledKey = "keysInKeychain"
    static let wgMarker = "# WGToggle: PrivateKey is in the macOS Keychain"
    static func ovpnMarker(_ tag: String) -> String { "# WGToggle: <\(tag)> is in the macOS Keychain" }

    static var enabled: Bool {
        get { UserDefaults.standard.bool(forKey: enabledKey) }
        set { UserDefaults.standard.set(newValue, forKey: enabledKey) }
    }

    static func isStripped(_ conf: String) -> Bool { conf.contains("# WGToggle: ") && conf.contains("is in the macOS Keychain") }

    /// Config without its private key, and the key ("PrivateKey" value, or "tag\ncontent" for OpenVPN). nil = no key.
    static func strip(_ conf: String) -> (stripped: String, key: String)? {
        var lines = conf.components(separatedBy: "\n")
        if OpenVPN.isConfig(conf) {
            for tag in ["key", "pkcs12"] {
                guard let start = lines.firstIndex(where: { $0.trimmingCharacters(in: .whitespaces).lowercased() == "<\(tag)>" }),
                      let end = lines[start...].firstIndex(where: { $0.trimmingCharacters(in: .whitespaces).lowercased() == "</\(tag)>" })
                else { continue }
                let content = lines[(start + 1)..<end].joined(separator: "\n")
                lines.replaceSubrange(start...end, with: [ovpnMarker(tag)])
                return (lines.joined(separator: "\n"), "\(tag)\n\(content)")
            }
            return nil
        }
        guard let i = lines.firstIndex(where: { $0.range(of: #"^\s*PrivateKey\s*="#, options: [.regularExpression, .caseInsensitive]) != nil }) else { return nil }
        let key = lines[i].split(separator: "=", maxSplits: 1)[1].trimmingCharacters(in: .whitespaces)
        lines[i] = wgMarker
        return (lines.joined(separator: "\n"), key)
    }

    /// Puts the key back where the marker is.
    static func merge(_ stripped: String, key: String) -> String {
        if stripped.contains(wgMarker) { return stripped.replacingOccurrences(of: wgMarker, with: "PrivateKey = \(key)") }
        let parts = key.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2 else { return stripped }
        let tag = String(parts[0])
        return stripped.replacingOccurrences(of: ovpnMarker(tag), with: "<\(tag)>\n\(parts[1])\n</\(tag)>")
    }

    // MARK: Keychain items

    static func save(_ name: String, key: String) -> Bool {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: name]
        SecItemDelete(q as CFDictionary)
        var add = q
        add[kSecValueData as String] = Data(key.utf8)
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlocked
        add[kSecAttrLabel as String] = "WGToggle private key (\(name))"
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }

    static func load(_ name: String) -> String? {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: name,
                                kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return String(decoding: d, as: UTF8.self)
    }

    static func delete(_ name: String) {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: name] as CFDictionary)
    }

    // MARK: Using it

    /// Path to connect with: a full temporary copy when the key is in the Keychain, else the config itself.
    /// Call `cleanup` as soon as the tunnel has read it.
    static func connectPath(_ t: Tunnel) throws -> (path: String, cleanup: () -> Void) {
        guard let text = try? String(contentsOfFile: t.path, encoding: .utf8), isStripped(text) else { return (t.path, {}) }
        guard let key = load(t.name) else {
            throw NSError(domain: "WGToggle", code: 1, userInfo: [NSLocalizedDescriptionKey: "\(t.name): its private key isn't in the Keychain anymore"])
        }
        // mkdtemp fills in the template in place (0700, owned by us). Read the result from the buffer itself:
        // the pointer it returns is only valid inside the call.
        var template = Array((NSTemporaryDirectory() + "wgtoggle-key.XXXXXX").utf8CString)
        let made = template.withUnsafeMutableBufferPointer { mkdtemp($0.baseAddress) != nil }
        guard made else { throw NSError(domain: "WGToggle", code: 1, userInfo: [NSLocalizedDescriptionKey: "can't create a private temp folder"]) }
        let dir = String(cString: template)
        let path = "\(dir)/\((t.path as NSString).lastPathComponent)"
        guard FileManager.default.createFile(atPath: path, contents: Data(merge(text, key: key).utf8), attributes: [.posixPermissions: 0o600]) else {
            try? FileManager.default.removeItem(atPath: dir)
            throw NSError(domain: "WGToggle", code: 1, userInfo: [NSLocalizedDescriptionKey: "can't write the temporary config"])
        }
        return (path, { try? FileManager.default.removeItem(atPath: dir) })
    }

    /// Moves keys of the given (user-writable) configs into the Keychain, or back into the files.
    /// Keeps hook approvals valid across the rewrite. Returns problems, if any.
    @discardableResult
    /// Moves keys into the Keychain (or back into the files) for all `tunnels`, all or nothing: keys are saved
    /// (or read) first, then the files are rewritten; if any step fails, rewritten files get their original text
    /// back and Keychain entries this run created or changed are put back. Root-owned configs are skipped.
    static func migrate(_ tunnels: [Tunnel], intoKeychain: Bool) -> (moved: [String], problems: [String]) {
        var plan: [(t: Tunnel, original: Data, newText: String)] = [], problems: [String] = []
        var keychainBefore: [(name: String, old: String?)] = []
        for t in tunnels where !t.path.hasPrefix("/etc/") {
            guard let data = FileManager.default.contents(atPath: t.path) else { problems.append("\(t.name): can't read \(t.path)"); continue }
            let text = String(decoding: data, as: UTF8.self)
            if intoKeychain {
                guard !isStripped(text), let (stripped, key) = strip(text) else { continue }
                keychainBefore.append((t.name, load(t.name)))
                guard save(t.name, key: key) else { problems.append("\(t.name): couldn't save its key in the Keychain"); continue }
                plan.append((t, data, stripped))
            } else {
                guard isStripped(text) else { continue }
                guard let key = load(t.name) else { problems.append("\(t.name): key not found in the Keychain"); continue }
                plan.append((t, data, merge(text, key: key)))
            }
        }
        func write(_ path: String, _ data: Data, _ name: String) -> Bool {
            let tmp = (path as NSString).deletingLastPathComponent + "/.\(name).\(UUID().uuidString).tmp"
            guard FileManager.default.createFile(atPath: tmp, contents: data, attributes: [.posixPermissions: 0o600]), rename(tmp, path) == 0 else {
                try? FileManager.default.removeItem(atPath: tmp); return false
            }
            return true
        }
        func rollback(_ written: [(t: Tunnel, original: Data, newText: String)]) {
            for w in written where !write(w.t.path, w.original, w.t.name) { problems.append("\(w.t.name): couldn't restore \(w.t.path)") }
            for k in keychainBefore { if let old = k.old { _ = save(k.name, key: old) } else { delete(k.name) } }
        }
        guard problems.isEmpty else { rollback([]); return ([], problems) }
        var written: [(t: Tunnel, original: Data, newText: String)] = []
        for p in plan {
            guard write(p.t.path, Data(p.newText.utf8), p.t.name) else {
                problems.append("\(p.t.name): couldn't rewrite \(p.t.path); nothing was changed")
                rollback(written)
                return ([], problems)
            }
            written.append(p)
        }
        for p in plan {
            if HookApproval.isApproved(p.original) { HookApproval.approve(Data(p.newText.utf8)) }
            if !intoKeychain { delete(p.t.name) }
        }
        return (plan.map(\.t.name), [])
    }

    /// Where each config's private key lives, for `wgtoggle keys` and the menu.
    static func storage(_ t: Tunnel) -> String {
        if t.path.hasPrefix("/etc/") { return "root-owned config (only root can read it; the Keychain isn't used)" }
        guard let text = try? String(contentsOfFile: t.path, encoding: .utf8) else { return "unreadable" }
        if isStripped(text) { return load(t.name) == nil ? "Keychain (key MISSING)" : "Keychain" }
        return "config file"
    }
}
