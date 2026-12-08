import Foundation

// MARK: - Importing from other VPN apps
//
// Tunnelblick: NAME.tblk packages (config and certificate files in Contents/Resources, or loose in the package).
// Viscosity: numbered folders with config.conf (its name in a `#viscosity name …` line) and the files it uses;
// exported .visc folders look the same, .visz is a zip of them.
// WireGuard app: keeps tunnels in the Keychain, out of reach; its "Export Tunnels to Zip File" gives a zip of
// NAME.conf files.

enum Migrate {
    struct Found: Equatable { let name: String; let config: String; let source: String }

    static func tunnelblickDirs(home: String = NSHomeDirectory()) -> [String] {
        [home + "/Library/Application Support/Tunnelblick/Configurations", "/Library/Application Support/Tunnelblick/Shared"]
    }
    static func viscosityDir(home: String = NSHomeDirectory()) -> String { home + "/Library/Application Support/Viscosity/OpenVPN" }

    /// A name WGToggle accepts (max 15: letters, digits, _ = + . -).
    static func tunnelName(_ s: String) -> String {
        let allowed = Set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_=+.-")
        var n = ""
        for c in s { if allowed.contains(c) { n.append(c) } else if !n.isEmpty && !n.hasSuffix("-") { n.append("-") } }
        n = String(n.prefix(15))
        while n.hasSuffix("-") { n.removeLast() }
        return n.isEmpty ? "imported" : n
    }

    /// Configs in a file or folder the user picked: a .conf/.ovpn, a .tblk, a Viscosity folder, or a folder of
    /// those. Zips are unpacked first (`expand`).
    static func configs(at path: String, source: String = "") -> [Found] {
        let fm = FileManager.default, url = URL(fileURLWithPath: path)
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: path, isDirectory: &isDir) else { return [] }
        let ext = url.pathExtension.lowercased()
        if !isDir.boolValue {
            return ["conf", "ovpn"].contains(ext) ? [Found(name: tunnelName(url.deletingPathExtension().lastPathComponent), config: path, source: source)] : []
        }
        if ext == "tblk" {
            let name = tunnelName(url.deletingPathExtension().lastPathComponent)
            for dir in [path + "/Contents/Resources", path] {
                let files = ((try? fm.contentsOfDirectory(atPath: dir)) ?? []).sorted()
                if let f = files.first(where: { ["ovpn", "conf"].contains(URL(fileURLWithPath: $0).pathExtension.lowercased()) }) {
                    return [Found(name: name, config: dir + "/" + f, source: source.isEmpty ? "Tunnelblick" : source)]
                }
            }
            return []
        }
        if fm.fileExists(atPath: path + "/config.conf") {   // Viscosity
            let conf = path + "/config.conf"
            let text = (try? String(contentsOfFile: conf, encoding: .utf8)) ?? ""
            let label = text.split(separator: "\n").first { $0.hasPrefix("#viscosity name ") }.map { String($0.dropFirst(16)) }
            return [Found(name: tunnelName(label ?? url.deletingPathExtension().lastPathComponent), config: conf, source: source.isEmpty ? "Viscosity" : source)]
        }
        return ((try? fm.contentsOfDirectory(atPath: path)) ?? []).sorted().filter { !$0.hasPrefix(".") }.flatMap { configs(at: path + "/" + $0, source: source) }
    }

    /// A zip (.zip, .visz) unpacked into a new temp folder (the caller removes it); nil if it isn't one.
    static func expand(_ path: String) -> String? {
        guard ["zip", "visz"].contains(URL(fileURLWithPath: path).pathExtension.lowercased()) else { return nil }
        let dir = NSTemporaryDirectory() + "wgtoggle-import-\(UUID().uuidString)"
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
        p.arguments = ["-x", "-k", path, dir]
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return nil }
        p.waitUntilExit()
        return p.terminationStatus == 0 ? dir : nil
    }

    /// Everything Tunnelblick and Viscosity have for this user (ones that can't be read are left out).
    static func scan(home: String = NSHomeDirectory()) -> [Found] {
        var r: [Found] = []
        for d in tunnelblickDirs(home: home) {
            for f in ((try? FileManager.default.contentsOfDirectory(atPath: d)) ?? []).sorted() where f.hasSuffix(".tblk") {
                r += configs(at: d + "/" + f, source: "Tunnelblick")
            }
        }
        let v = viscosityDir(home: home)
        for f in ((try? FileManager.default.contentsOfDirectory(atPath: v)) ?? []).sorted() { r += configs(at: v + "/" + f, source: "Viscosity") }
        return r.filter { FileManager.default.isReadableFile(atPath: $0.config) }
    }
}
