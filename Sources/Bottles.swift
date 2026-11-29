import CryptoKit
import Foundation

// MARK: - Verified tool copies for the helper
//
// The passwordless helper runs wireguard-go and openvpn as root. Instead of copying them out of the local
// Homebrew folder (which anything running as the user can change), the installer takes them from Homebrew's
// official bottles: the bottle's SHA-256 comes from Homebrew's API over HTTPS, the bottle itself from Homebrew's
// package registry, and it must match. Libraries openvpn links come from their own formulas' bottles the same
// way. The result is recorded in PROVENANCE next to the copies (`wgtoggle version` shows it).

enum Bottles {
    /// Why verified copies couldn't be made. Only `.offline` may ever fall back (and only with approval);
    /// anything that looks wrong aborts the install.
    enum Failure: Error, LocalizedError {
        case offline(String), mismatch(String), badMetadata(String), unsupported(String)
        var errorDescription: String? {
            switch self {
            case .offline(let s): return "can't reach Homebrew to fetch verified tools: \(s)"
            case .mismatch(let s): return "VERIFICATION FAILED: \(s)"
            case .badMetadata(let s): return "Homebrew's package information looks wrong: \(s)"
            case .unsupported(let s): return "no verified build for this Mac: \(s)"
            }
        }
        /// installer exit codes: 3 offline (fallback possible with approval), 4 mismatch/bad metadata, 5 unsupported
        var exitCode: Int32 {
            switch self { case .offline: return 3; case .mismatch, .badMetadata: return 4; case .unsupported: return 5 }
        }
    }

    static func classify(_ e: Error) -> Failure {
        if let f = e as? Failure { return f }
        if let u = e as? URLError, [.notConnectedToInternet, .timedOut, .cannotFindHost, .cannotConnectToHost, .networkConnectionLost,
                                     .dnsLookupFailed, .internationalRoamingOff, .dataNotAllowed, .secureConnectionFailed].contains(u.code) {
            return .offline(u.localizedDescription)
        }
        return .badMetadata(e.localizedDescription)
    }

    struct Fetched { let formula: String, version: String, sha256: String, tag: String, root: URL }

    /// Bottle tags for this Mac, best first (Homebrew falls back to bottles built for older macOS too).
    static func osTags(major: Int = ProcessInfo.processInfo.operatingSystemVersion.majorVersion, arm: Bool = isARM) -> [String] {
        let names: [(Int, String)] = [(26, "tahoe"), (15, "sequoia"), (14, "sonoma"), (13, "ventura")]
        return names.filter { $0.0 <= major }.map { (arm ? "arm64_" : "") + $0.1 } + ["all"]
    }

    static var isARM: Bool {
        var v: Int32 = 0, size = MemoryLayout<Int32>.size
        return sysctlbyname("hw.optional.arm64", &v, &size, nil, 0) == 0 && v == 1
    }

    static func get(_ url: URL, headers: [String: String] = [:]) throws -> Data {
        var req = URLRequest(url: url, timeoutInterval: 60)
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        let box = LockedBox<Result<Data, Error>>(), done = DispatchSemaphore(value: 0)
        URLSession.shared.dataTask(with: req) { data, resp, err in
            if let err { box.set(.failure(err)) }
            else if let h = resp as? HTTPURLResponse, h.statusCode != 200 {
                box.set(.failure(h.statusCode >= 500 || h.statusCode == 429 ? Failure.offline("\(url.host ?? "") answered HTTP \(h.statusCode)")
                                                                       : Failure.badMetadata("\(url.host ?? "") answered HTTP \(h.statusCode)")))
            }
            else { box.set(.success(data ?? Data())) }
            done.signal()
        }.resume()
        guard done.wait(timeout: .now() + 120) == .success, let r = box.get() else { throw Failure.offline("download timed out: \(url)") }
        return try r.get()
    }

    /// The bottle for `formula`: the current version's, verified against the SHA-256 Homebrew's API publishes. When
    /// that version has no build for this Mac (Homebrew stops building some for Intel), the version installed here
    /// is taken from Homebrew's registry instead, by the SHA-256 its index lists (only the version number comes
    /// from this Mac). Unpacked under `work`.
    static func fetch(_ formula: String, into work: URL) throws -> Fetched {
        do { return try fetchCurrent(formula, into: work) }
        catch Failure.unsupported(let why) {
            guard let v = installedVersion(formula) else { throw Failure.unsupported(why) }
            return try fetchFromRegistry(formula, version: v, into: work, why: why)
        }
    }

    /// Version folder of the formula in the local Homebrew Cellar (newest), as a plain version string.
    static func installedVersion(_ formula: String) -> String? {
        for prefix in ["/opt/homebrew", "/usr/local"] {
            let dirs = ((try? FileManager.default.contentsOfDirectory(atPath: "\(prefix)/Cellar/\(formula)")) ?? [])
                .filter { $0.range(of: "^[0-9A-Za-z._+-]{1,40}$", options: .regularExpression) != nil }
            if let v = dirs.sorted(by: { $0.compare($1, options: .numeric) == .orderedAscending }).last { return v }
        }
        return nil
    }

    /// A specific version from Homebrew's registry: its index lists each platform's bottle with the bottle's SHA-256.
    static func fetchFromRegistry(_ formula: String, version: String, into work: URL, why: String) throws -> Fetched {
        let repo = formula.replacingOccurrences(of: "@", with: "/")
        guard let index = URL(string: "https://ghcr.io/v2/homebrew/core/\(repo)/manifests/\(version)") else { throw Failure.unsupported(why) }
        let data = try get(index, headers: ["Authorization": "Bearer QQ==", "Accept": "application/vnd.oci.image.index.v1+json"])
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any], let list = json["manifests"] as? [[String: Any]]
        else { throw Failure.badMetadata("\(formula) \(version): registry index unreadable") }
        var byTag: [String: String] = [:]
        for m in list {
            guard let a = m["annotations"] as? [String: String], let ref = a["org.opencontainers.image.ref.name"],
                  let digest = a["sh.brew.bottle.digest"], ref.hasPrefix(version + "."),
                  digest.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else { continue }
            byTag[String(ref.dropFirst(version.count + 1))] = digest
        }
        guard let tag = osTags().first(where: { byTag[$0] != nil }), let sha = byTag[tag] else {
            throw Failure.unsupported("\(why); \(formula) \(version) has no build for this Mac either")
        }
        guard let blob = URL(string: "https://ghcr.io/v2/homebrew/core/\(repo)/blobs/sha256:\(sha)") else { throw Failure.badMetadata(formula) }
        return try download(formula, blob, sha: sha, tag: tag, into: work)
    }

    static func fetchCurrent(_ formula: String, into work: URL) throws -> Fetched {
        guard formula.range(of: "^[a-z0-9@._+-]+$", options: .regularExpression) != nil,
              let api = URL(string: "https://formulae.brew.sh/api/formula/\(formula).json") else { throw Failure.badMetadata("bad formula name \(formula)") }
        guard let info = try? JSONSerialization.jsonObject(with: try get(api)) as? [String: Any],
              let files = ((info["bottle"] as? [String: Any])?["stable"] as? [String: Any])?["files"] as? [String: [String: Any]]
        else { throw Failure.badMetadata("no bottle list for \(formula)") }
        guard let tag = osTags().first(where: { files[$0] != nil }), let file = files[tag] else {
            throw Failure.unsupported("\(formula) has no bottle for \(osTags().first ?? "this macOS")")
        }
        guard let urlString = file["url"] as? String, let url = URL(string: urlString), url.scheme == "https", url.host == "ghcr.io",
              let sha = file["sha256"] as? String, sha.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil
        else { throw Failure.badMetadata("\(formula) bottle entry is malformed") }
        return try download(formula, url, sha: sha, tag: tag, into: work)
    }

    static func download(_ formula: String, _ url: URL, sha: String, tag: String, into work: URL) throws -> Fetched {
        let data = try get(url, headers: ["Authorization": "Bearer QQ=="])   // anonymous access to Homebrew's registry
        let got = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        guard got == sha else { throw Failure.mismatch("\(formula) bottle doesn't match its published SHA-256 (expected \(sha), got \(got))") }
        let dir = work.appendingPathComponent("b-\(formula)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let tar = dir.appendingPathComponent("bottle.tar.gz")
        try data.write(to: tar)
        let x = WGCore.exec(["/usr/bin/tar", "-xzf", tar.path, "-C", dir.path])
        guard x.status == 0 else { throw wgErr("can't unpack the \(formula) bottle: \(x.out)") }
        // <formula>/<version>[_<revision>]/…: the one folder inside
        let vers = (try? FileManager.default.contentsOfDirectory(atPath: dir.appendingPathComponent(formula).path))?.filter { !$0.hasPrefix(".") } ?? []
        guard vers.count == 1 else { throw wgErr("unexpected layout in the \(formula) bottle") }
        return Fetched(formula: formula, version: vers[0], sha256: sha, tag: tag, root: dir.appendingPathComponent(formula).appendingPathComponent(vers[0]))
    }

    /// Homebrew placeholders in a bottle's load commands: (formula, library file name).
    static func homebrewDependency(_ loadPath: String) -> (formula: String, lib: String)? {
        let parts = loadPath.split(separator: "/").map(String.init)
        guard let first = parts.first, let libIdx = parts.lastIndex(of: "lib"), libIdx + 1 < parts.count else { return nil }
        if first == "@@HOMEBREW_PREFIX@@", parts.count > 2, parts[1] == "opt" { return (parts[2], parts[libIdx + 1]) }
        if first == "@@HOMEBREW_CELLAR@@", parts.count > 1 { return (parts[1], parts[libIdx + 1]) }
        return nil
    }

    static func copyResolved(_ src: URL, to dest: String) throws {
        let real = src.resolvingSymlinksInPath()
        try? FileManager.default.removeItem(atPath: dest)
        try FileManager.default.copyItem(at: real, to: URL(fileURLWithPath: dest))
        chmod(dest, 0o755)
    }

    /// Puts verified wireguard-go (and openvpn with its libraries) into `dest`; returns the provenance record.
    static func install(into dest: String, openvpn: Bool) throws -> String {
        let work = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("wgtoggle-bottles-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: work) }
        var fetched: [String: Fetched] = [:]
        func bottle(_ f: String) throws -> Fetched {
            if let b = fetched[f] { return b }
            let b = try fetch(f, into: work); fetched[f] = b; return b
        }
        try copyResolved(try bottle("wireguard-go").root.appendingPathComponent("bin/wireguard-go"), to: "\(dest)/wireguard-go")
        if openvpn {
            try copyResolved(try bottle("openvpn").root.appendingPathComponent("sbin/openvpn"), to: "\(dest)/openvpn")
            try FileManager.default.createDirectory(atPath: "\(dest)/lib", withIntermediateDirectories: true)
            var changed = true
            while changed {
                changed = false
                let libs = ((try? FileManager.default.contentsOfDirectory(atPath: "\(dest)/lib")) ?? []).map { "\(dest)/lib/\($0)" }
                for f in ["\(dest)/openvpn"] + libs {
                    let deps = WGCore.exec(["/usr/bin/otool", "-L", f]).out.split(separator: "\n").dropFirst()
                        .compactMap { $0.trimmingCharacters(in: .whitespaces).split(separator: " ").first.map(String.init) }
                    for dep in deps {
                        guard let (formula, lib) = homebrewDependency(dep) else { continue }
                        let target = "\(dest)/lib/\(lib)"
                        if !FileManager.default.fileExists(atPath: target) {
                            try copyResolved(try bottle(formula).root.appendingPathComponent("lib/\(lib)"), to: target)
                            changed = true
                        }
                        let ref = f.hasPrefix("\(dest)/lib/") ? "@loader_path/\(lib)" : "@loader_path/lib/\(lib)"
                        _ = WGCore.exec(["/usr/bin/install_name_tool", "-change", dep, ref, f])
                    }
                }
            }
            for l in ((try? FileManager.default.contentsOfDirectory(atPath: "\(dest)/lib")) ?? []) {
                _ = WGCore.exec(["/usr/bin/install_name_tool", "-id", "@loader_path/\(l)", "\(dest)/lib/\(l)"])
            }
        }
        let record = ["source: Homebrew bottles, SHA-256 checked against formulae.brew.sh on \(ISO8601DateFormatter().string(from: Date()))"]
            + fetched.values.sorted { $0.formula < $1.formula }.map { "\($0.formula) \($0.version) \($0.tag) sha256:\($0.sha256)" }
        return record.joined(separator: "\n") + "\n"
    }

    /// `WGToggle bottles DEST [--openvpn]` (run by the root installer).
    static func main(_ args: [String]) -> Int32 {
        guard let dest = args.first else { fputs("usage: bottles DEST [--openvpn]\n", stderr); return 2 }
        do {
            let rec = try install(into: dest, openvpn: args.contains("--openvpn"))
            try rec.write(toFile: "\(dest)/PROVENANCE", atomically: true, encoding: .utf8)
            print(rec, terminator: "")
            return 0
        } catch {
            let f = classify(error)
            fputs("\(f.localizedDescription)\n", stderr)
            return f.exitCode
        }
    }
}
