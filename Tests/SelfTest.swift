// Logic tests. Run with Tests/run.sh (compiled together with the app sources, minus the app bootstrap).
import AppKit
import CoreImage

// Installer tests copy this very binary as "wgtoggle-root" and call it with tool arguments ("bottles", "wgcore",
// …). It must never run the suite again from there (that recursed without end): act as a tool that fails.
if CommandLine.arguments.count > 1 { exit(CommandLine.arguments[1] == "bottles" ? 3 : 1) }

var failures = 0
func check(_ cond: Bool, _ name: String) {
    print(cond ? "  ok   \(name)" : "  FAIL \(name)")
    if !cond { failures += 1 }
}

print("names / routes / hooks")
check(isValidName("wg-dev") && isValidName("a.b_c=d+e-f"), "valid names")
check(!isValidName("corporate-vpn-prd") && !isValidName("../x") && !isValidName("a b") && !isValidName(""), "invalid names rejected")
check(cidrOverlap("10.0.7.0/24", "10.0.0.0/16") && !cidrOverlap("10.1.0.0/16", "10.0.0.0/16"), "CIDR overlap")
check(!cidrOverlap("garbage", "10.0.0.0/8") && cidrOverlap("0.0.0.0/0", "172.16.0.0/16") && !cidrOverlap("10.0.0.0/99", "10.0.0.1/32"), "CIDR edge cases")
check(hookLines("  postup=x\nPreDown = y\n# PostUp = z\nPostUpX = w").count == 2, "hook detection")

let conf = """
[Interface]
PrivateKey = AAAA
Address = 10.10.3.10/32, fd00::10/128
DNS = 10.0.0.53,10.0.0.54, corp, lab.example
MTU = 1380

[Peer]
PublicKey = BBBB
AllowedIPs = 10.0.0.0/16, 10.100.0.0/16, fd00::/64
"""
check(allowedIPs(conf) == ["10.0.0.0/16", "10.100.0.0/16", "fd00::/64"], "AllowedIPs (IPv4 and IPv6)")
check(cidrOverlap("fd00::/64", "fd00::1/128") && !cidrOverlap("fd00::/64", "fd01::/64"), "IPv6 overlap")
check(cidrOverlap("::/0", "2001:db8::/32") && !cidrOverlap("::/0", "0.0.0.0/0"), "IPv6 default route, families never mix")
check(parseCIDR("10.0.0.0/33") == nil && parseCIDR("10.0.0.0/x") == nil && parseCIDR("fd00::/129") == nil && parseCIDR("10.0.0") == nil, "invalid CIDRs rejected")
check(parseCIDR("0.0.0.0/0")?.bits == 0 && parseCIDR("10.1.2.3")?.bits == 32, "prefix lengths")
check(resolverDomains("PostUp = printf 'x' > /etc/resolver/Corp\nPostDown = rm -f /etc/resolver/corp\nPostUp = echo /etc/resolver/lab.example") == ["corp", "lab.example"], "resolver domains from hooks")
let tmp = NSTemporaryDirectory() + "wgtest-\(UUID().uuidString).conf"
try! conf.write(toFile: tmp, atomically: true, encoding: .utf8)
check(tunnelAddress(tmp) == "10.10.3.10", "tunnel address")
try! "[Interface]\nAddress = fd00:0:0::0010/128\n".write(toFile: tmp, atomically: true, encoding: .utf8)
check(tunnelAddress(tmp) == "fd00::10", "IPv6-only tunnel address, canonical form")
try? FileManager.default.removeItem(atPath: tmp)

print("split DNS")
let plan = SplitDNS.plan(conf)!
check(plan.servers == ["10.0.0.53", "10.0.0.54"] && plan.domains == ["corp", "lab.example"], "plan servers/domains")
let converted = SplitDNS.convert(conf, plan: plan)
check(confValues(converted, key: "dns").isEmpty, "DNS line removed")
check(hookLines(converted).count == 8, "4 hook lines per domain")
check(converted.contains("printf 'nameserver 10.0.0.53\\nnameserver 10.0.0.54\\n' > '/var/db/wgtoggle-dns/corp.if.%i@%I' && cp '/var/db/wgtoggle-dns/corp.if.%i@%I' /etc/resolver/corp"), "resolver hook content")
check(converted.contains("[Peer]") && converted.contains("MTU = 1380"), "rest of config kept")
let ipOnly = "[Interface]\nPrivateKey = A\nDNS = 1.1.1.1\n[Peer]\nPublicKey = B\n"
let p2 = SplitDNS.plan(ipOnly)!
check(p2.domains.isEmpty && hookLines(SplitDNS.convert(ipOnly, plan: p2)).isEmpty && confValues(SplitDNS.convert(ipOnly, plan: p2), key: "dns").isEmpty, "IP-only DNS: line removed, no hooks")
check(SplitDNS.plan("[Interface]\nPrivateKey = A\n") == nil, "no DNS line -> no plan")
let evil = "[Interface]\nDNS = 10.0.0.1, x;rm -rf /, a$(id)\n"
check(SplitDNS.plan(evil)!.domains.isEmpty, "shell metacharacters never become domains")

print("conflicts")
let a = "[Interface]\nPostUp = printf x > /etc/resolver/corp\n[Peer]\nAllowedIPs = 10.0.0.0/16, ::/0, 10.0.0.0/40\n"
let b = "[Interface]\nPostUp = printf y > /etc/resolver/corp\n[Peer]\nAllowedIPs = 10.0.5.0/24\n"
let found = conflicts(name: "a", conf: a, others: [(name: "b", conf: b)])
check(found.contains { $0.contains("10.0.0.0/16 overlaps b: 10.0.5.0/24") }, "route overlap reported")
check(found.contains { $0.contains("::/0 sends ALL IPv6") }, "IPv6 default route reported")
check(found.contains { $0.contains("10.0.0.0/40 is not a valid network") }, "invalid entry reported")
check(found.contains { $0.contains("split DNS for corp") }, "shared resolver domain reported")
check(conflicts(name: "b", conf: b, others: []).isEmpty, "clean config has no conflicts")

print("per-peer health")
let st0 = Helper.parseStatus("""
office utun7 1764200000 900 5000
peer office AAAAkeyA= 1764200000 800 2500
peer office BBBBkeyB= 0 100 2500
home utun8 1764100000 10 20
garbage line
""")
check(Helper.parseStatus("a utun1 0 1 2\nend 1\n", strict: true)?["a"] != nil, "strict status with end marker parses")
check(Helper.parseStatus("a utun1 0 1 2\n", strict: true) == nil, "strict status without end marker = unknown")
check(Helper.parseStatus("a utun1 0 1 2\nGARBAGE here\nend 1\n", strict: true) == nil, "strict status with a garbled line = unknown")
check(Helper.parseStatus("a utun1 0 1 2\nend 2\n", strict: true) == nil, "strict: record count must match")
check(Helper.parseStatus("a utun1 0 1 2\na utun1 0 1 2\nend 2\n", strict: true) == nil, "strict: duplicate tunnel rejected")
check(Helper.parseStatus("a utun1 0 1 2\nend 1\nb utun2 0 1 2\n", strict: true) == nil, "strict: nothing after end")
check(Helper.parseStatus("peer zz K= 0 1 2\na utun1 0 1 2\nend 1\n", strict: true) == nil, "strict: peer of unlisted tunnel rejected")
check(Helper.parseStatus("end 0\n", strict: true)?.isEmpty == true, "strict: no tunnels up is a valid answer")
let st = st0!
check(st["office"]?.iface == "utun7" && st["office"]?.peers.count == 2 && st["home"]?.peers.isEmpty == true, "status parser: tunnels and peers")
check(st["office"]?.peers[1].handshake == nil && st["office"]?.peers[0].tx == 2500, "status parser: peer fields")
let t0 = Date()
check(peerIsStale(txDelta: 5_000, handshake: nil, now: t0), "peer with traffic and no handshake is stale")
check(peerIsStale(txDelta: 5_000, handshake: t0.addingTimeInterval(-300), now: t0), "peer with old handshake is stale")
check(!peerIsStale(txDelta: 5_000, handshake: t0.addingTimeInterval(-30), now: t0), "peer with fresh handshake is fine")
check(!peerIsStale(txDelta: 0, handshake: nil, now: t0), "idle peer isn't stale")
check(peerIsStale(txDelta: 148, handshake: nil, now: t0), "unreachable peer sending only handshake attempts is stale")

print("log redaction")
let key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
let red = Log.redact("PrivateKey = \(key)\npresharedkey=\(key)\npeer \(key) handshake")
check(!red.contains(key) && !red.contains("lXXJte14"), "keys never appear in the log")
check(red.contains("PrivateKey = <redacted>") && red.contains("presharedkey=<redacted>") && red.contains("peer yAnz… handshake"), "redacted form is readable")
check(Log.redact("wg-quick up wg-dev ok, 10.0.0.0/16") == "wg-quick up wg-dev ok, 10.0.0.0/16", "normal text untouched")

print("import from other apps")
do {
    let H = NSTemporaryDirectory() + "migrate-\(UUID().uuidString.prefix(6))", fm = FileManager.default
    let tb = H + "/Library/Application Support/Tunnelblick/Configurations/Office VPN (Berlin).tblk/Contents/Resources"
    let vi = H + "/Library/Application Support/Viscosity/OpenVPN/3"
    try! fm.createDirectory(atPath: tb, withIntermediateDirectories: true)
    try! fm.createDirectory(atPath: vi, withIntermediateDirectories: true)
    try! "client\nremote vpn.example 1194\nca ca.crt\n".write(toFile: tb + "/config.ovpn", atomically: true, encoding: .utf8)
    try! "#-- Config Auto Generated By Viscosity --#\n#viscosity name Home Lab\nclient\nremote h.example\n".write(toFile: vi + "/config.conf", atomically: true, encoding: .utf8)
    let found = Migrate.scan(home: H)
    check(found.map(\.name) == ["Office-VPN-Berl", "Home-Lab"] && found.map(\.source) == ["Tunnelblick", "Viscosity"]
          && found[0].config.hasSuffix("Resources/config.ovpn"), "Tunnelblick and Viscosity configs found, names made valid (\(found.map(\.name)))")
    check(found.allSatisfy { isValidName($0.name) }, "imported names are valid tunnel names")
    // the WireGuard app's export: a zip of NAME.conf
    let z = H + "/wg"; try! fm.createDirectory(atPath: z, withIntermediateDirectories: true)
    try! "[Interface]\nPrivateKey = A\n[Peer]\n".write(toFile: z + "/office.conf", atomically: true, encoding: .utf8)
    let zp = Process(); zp.executableURL = URL(fileURLWithPath: "/usr/bin/ditto"); zp.arguments = ["-c", "-k", z, H + "/export.zip"]
    try! zp.run(); zp.waitUntilExit()
    if let dir = Migrate.expand(H + "/export.zip") {
        check(Migrate.configs(at: dir).map(\.name) == ["office"], "the WireGuard app's exported zip")
        try? fm.removeItem(atPath: dir)
    } else { check(false, "the WireGuard app's exported zip") }
    check(Migrate.expand(H + "/wg/office.conf") == nil, "only zips are unpacked")
    try? fm.removeItem(atPath: H)
}

print("config editor check")
do {
    let k = WGKeys.generate(), pub = WGKeys.publicKey(k)!
    check(ConfigCheck.summary("[Interface]\nPrivateKey = \(k)\n[Peer]\nPublicKey = \(pub)\nAllowedIPs = 10.0.0.0/24\n").message.contains(pub), "a valid config shows its public key")
    let bad = ConfigCheck.summary("[Interface]\nPrivateKey = \(k)\nMTU = 9\n[Peer]\nPublicKey = \(pub)\n")
    check(!bad.ok && bad.message.contains("line 3"), "a mistake is shown with its line (\(bad.message))")
    check(!ConfigCheck.summary("client\nremote x 1\nmanagement 127.0.0.1 1\n").ok, "a refused OpenVPN option blocks saving")
    let fresh = ConfigCheck.withNewKey("[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = \(pub)\n")!
    check(ConfigCheck.summary(fresh).ok && fresh.contains("PrivateKey = "), "New Key Pair adds a key to a config without one")
    check(ConfigCheck.withNewKey("[Interface]\nPrivateKey = \(k)\n")?.contains(k) == false && ConfigCheck.withNewKey("client\nremote x\n") == nil,
          "New Key Pair replaces the old key; OpenVPN configs have none")
}

print("installer transaction (as user, paths redirected to a temp dir)")
if findBinary("wireguard-go") == nil {
    print("  skip (wireguard-go not installed)")
} else {
    let T = NSTemporaryDirectory() + "wginst-\(UUID().uuidString.prefix(8))"
    let fm = FileManager.default
    try! fm.createDirectory(atPath: T + "/src", withIntermediateDirectories: true)
    try! "[Interface]\nPrivateKey = A\n".write(toFile: T + "/src/a.conf", atomically: true, encoding: .utf8)
    try! "[Interface]\nPrivateKey = B\n".write(toFile: T + "/src/b.conf", atomically: true, encoding: .utf8)
    func script(breakCheck: Bool = false) -> String {
        // the test binary stands in for wgtoggle-root and "fails" its bottles download like an offline Mac (exit 3)
        var x = Helper.installer(user: NSUserName(), moveFrom: [T + "/src/a.conf", T + "/src/b.conf"], allowUnverified: true)
        for (a, b) in [("/Library/PrivilegedHelperTools/wgtoggle", T + "/H"), ("/etc/sudoers.d/wgtoggle", T + "/sudoers"),
                       ("/etc/wireguard", T + "/etcwg"), ("/etc/openvpn", T + "/etcovpn"), ("mkdir -p /Library/PrivilegedHelperTools", "mkdir -p " + T),
                       ("chown -R root:wheel", ": chown"), ("chown root:wheel", ": chown"),
                       ("/var/db/wgtoggle-install.journal", T + "/journal"),
                       ("install -o root -g wheel", "install")] { x = x.replacingOccurrences(of: a, with: b) }
        if breakCheck { x = x.replacingOccurrences(of: "== \(Helper.currentVersion) ]]", with: "== 999 ]]") }
        return x
    }
    func run(_ text: String) -> Int32 {
        let f = T + "/install.sh"
        try! text.write(toFile: f, atomically: true, encoding: .utf8)
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/bash"); p.arguments = [f]
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        try! p.run(); p.waitUntilExit(); return p.terminationStatus
    }
    let ex = { fm.fileExists(atPath: T + $0) }
    // 0. offline without the user's approval: nothing installed, and the app is told it may ask
    check(run(script().replacingOccurrences(of: "[[ 1 != 1 ]]", with: "[[ 0 != 1 ]]")) != 0 && !ex("/H") && !ex("/sudoers"),
          "unverified tools aren't installed without approval")
    // 1. first install fails at the final check: nothing may be left behind
    check(run(script(breakCheck: true)) != 0 && !ex("/H") && !ex("/sudoers") && !ex("/etcwg/a.conf"), "failed first install leaves nothing")
    // 2. first install succeeds
    check(run(script()) == 0 && ex("/H/wgtoggle-helper") && ex("/sudoers") && ex("/etcwg/a.conf") && !ex("/H.old") && !ex("/sudoers.old"), "install succeeds, no backups left")
    // 3. reinstall fails: previous helper, rule and configs restored exactly
    try! "marker".write(toFile: T + "/H/previous", atomically: true, encoding: .utf8)
    try! "old rule".write(toFile: T + "/sudoers", atomically: true, encoding: .utf8)
    try! "[Interface]\nPrivateKey = OLD\n".write(toFile: T + "/etcwg/a.conf", atomically: true, encoding: .utf8)
    try? fm.removeItem(atPath: T + "/etcwg/b.conf")
    check(run(script(breakCheck: true)) != 0, "broken reinstall fails")
    check(ex("/H/previous") && !ex("/H.old"), "previous helper restored")
    check((try? String(contentsOfFile: T + "/sudoers", encoding: .utf8)) == "old rule", "previous sudo rule restored")
    check((try? String(contentsOfFile: T + "/etcwg/a.conf", encoding: .utf8))?.contains("OLD") == true && !ex("/etcwg/b.conf"), "overwritten config restored, new config removed")
    // 4. killed half-way (journal without "committed"): the next run undoes it first. If that run fails too,
    //    the original state is what's left.
    try? fm.removeItem(atPath: T + "/H.wgtoggle-bak"); try! fm.moveItem(atPath: T + "/H", toPath: T + "/H.wgtoggle-bak")
    try! fm.createDirectory(atPath: T + "/H", withIntermediateDirectories: true)                 // half-installed
    try! "junk".write(toFile: T + "/etcwg/new.conf", atomically: true, encoding: .utf8)          // created before the kill
    try! "backup \(T)/H\nnew \(T)/etcwg/new.conf\n".write(toFile: T + "/journal", atomically: true, encoding: .utf8)
    check(run(script(breakCheck: true)) != 0, "install after an interrupted one fails as injected")
    check(ex("/H/previous") && !ex("/H.wgtoggle-bak") && !ex("/etcwg/new.conf") && !ex("/journal")
          && (try? String(contentsOfFile: T + "/sudoers", encoding: .utf8)) == "old rule"
          && (try? String(contentsOfFile: T + "/etcwg/a.conf", encoding: .utf8))?.contains("OLD") == true,
          "interrupted install recovered to the original state")
    // 5. killed during cleanup after "committed": the next run keeps the installed state, only drops backups
    try! fm.copyItem(atPath: T + "/H", toPath: T + "/H.wgtoggle-bak")
    try! "backup \(T)/H\ncommitted\n".write(toFile: T + "/journal", atomically: true, encoding: .utf8)
    _ = run(script(breakCheck: true))   // its own (injected) failure only undoes its own changes
    check(ex("/H/previous") && !ex("/H.wgtoggle-bak") && !ex("/journal"), "committed install isn't rolled back by the next run")
    // 6. power loss while the backup was being copied: original untouched, half backup discarded
    try! "keep me".write(toFile: T + "/H/previous", atomically: true, encoding: .utf8)
    try! fm.createDirectory(atPath: T + "/H.wgtoggle-bak.tmp", withIntermediateDirectories: true)   // partial copy
    try! "backup-start \(T)/H\n".write(toFile: T + "/journal", atomically: true, encoding: .utf8)
    _ = run(script(breakCheck: true))
    check((try? String(contentsOfFile: T + "/H/previous", encoding: .utf8)) == "keep me" && !ex("/H.wgtoggle-bak.tmp") && !ex("/journal"),
          "crash during backup copy: original kept, partial backup dropped")
    check(run(script()) == 0 && ex("/H/wgtoggle-helper") && !ex("/H/previous"), "next install then succeeds")
    try? fm.removeItem(atPath: T)
}

print("privileged commands")
let wq = wgCore("up", name: "dev", config: "/tmp/a b.conf")
check(wq.hasPrefix("'/") && wq.contains("' wgcore up '/tmp/a b.conf' 'dev' '") && wq.hasSuffix("wireguard-go'"), "WireGuard core runs by absolute path, wireguard-go by absolute path")
check(wgCore("down", name: "dev").hasSuffix("wgcore down 'dev'"), "core down command")

print("hang protection")
let started = Date()
let timedOut = (try? Helper.run(["status"], timeout: 1, command: ["/bin/sleep", "30"])) == nil
check(timedOut && Date().timeIntervalSince(started) < 5, "a hanging helper call gives up after its timeout (\(String(format: "%.1f", Date().timeIntervalSince(started)))s)")
check((try? Helper.run(["x"], timeout: 5, command: ["/bin/echo", "hi"])) == "hi\n", "normal call returns its output")

print("detached admin job")
do {
    func launch(_ cmd: String) -> (out: String, secs: Double) {
        let start = Date(), p = Process(), pipe = Pipe()
        p.executableURL = URL(fileURLWithPath: "/bin/bash")
        p.arguments = ["-c", detachedLauncher(cmd, lock: NSTemporaryDirectory() + "wgtest.lock")]; p.standardOutput = pipe
        try! p.run()
        let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        return (out.trimmingCharacters(in: .whitespacesAndNewlines), Date().timeIntervalSince(start))
    }
    let (out, secs) = launch("sleep 2; echo done; exit 3")
    let parts = out.split(separator: " ").map(String.init)
    check(secs < 1 && parts.count == 2 && parts[1].hasPrefix(parts[0] + "/o."), "launcher returns at once with its paths (\(String(format: "%.2f", secs))s)")
    check(!FileManager.default.fileExists(atPath: parts[0] + "/rc"), "job still running in the background")
    Thread.sleep(forTimeInterval: 2.5)
    check((try? String(contentsOfFile: parts[0] + "/rc", encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines) == "3"
          && (try? String(contentsOfFile: parts[1], encoding: .utf8)) == "done\n", "job's exit code and output are collected")
    let perms = (try? FileManager.default.attributesOfItem(atPath: parts[1]))?[.posixPermissions] as? Int
    check(perms == 0o600, "job output is private (0600)")
    let (out2, _) = launch("echo 'PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk='; echo ok")
    let p2 = out2.split(separator: " ").map(String.init)
    Thread.sleep(forTimeInterval: 0.6)
    let o2 = (try? String(contentsOfFile: p2[1], encoding: .utf8)) ?? ""
    check(o2.contains("PrivateKey = <redacted>") && !o2.contains("yAnz5TF"), "keys redacted before output reaches disk")
    try? FileManager.default.removeItem(atPath: p2[0])
    // stale-result sweep: an old dir of a job that finished goes, one still running (no rc) stays
    let oldDone = "/tmp/wgtoggle.testdone\(UUID().uuidString.prefix(4))", oldRunning = "/tmp/wgtoggle.testrun\(UUID().uuidString.prefix(4))"
    for d in [oldDone, oldRunning] { try! FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true) }
    FileManager.default.createFile(atPath: oldDone + "/rc", contents: Data("0\n".utf8))
    for d in [oldDone, oldRunning] {   // 3 hours old
        let t = Process(); t.executableURL = URL(fileURLWithPath: "/usr/bin/touch"); t.arguments = ["-t", "202001010000", d]; try! t.run(); t.waitUntilExit()
    }
    let sweep = detachedLauncher("true", lock: NSTemporaryDirectory() + "wgtest.lock").replacingOccurrences(of: "-user root", with: "-user \(NSUserName())")
    let sp = Process(); sp.executableURL = URL(fileURLWithPath: "/bin/bash"); sp.arguments = ["-c", sweep]; sp.standardOutput = FileHandle.nullDevice
    try! sp.run(); sp.waitUntilExit()
    check(!FileManager.default.fileExists(atPath: oldDone) && FileManager.default.fileExists(atPath: oldRunning), "sweep removes finished old results, never a job still running")
    try? FileManager.default.removeItem(atPath: oldRunning)
    // two jobs at once: the second waits for the lock, so it sees what the first wrote
    let marker = NSTemporaryDirectory() + "wgtest-order-\(UUID().uuidString.prefix(6))"
    let (a1, _) = launch("sleep 1.5; echo first > \(marker)")
    let (a2, _) = launch("cat \(marker)")
    Thread.sleep(forTimeInterval: 2.5)
    let o3 = (try? String(contentsOfFile: a2.split(separator: " ").map(String.init)[1], encoding: .utf8)) ?? ""
    check(o3 == "first\n", "privileged jobs never overlap (second waited for the first)")
    for d in [a1, a2] { try? FileManager.default.removeItem(atPath: String(d.split(separator: " ")[0])) }
    try? FileManager.default.removeItem(atPath: marker)
    try? FileManager.default.removeItem(atPath: parts[0])
}

print("shared config detection")
let n0 = Date()
check(!suspectSharedConfig(episodes: [n0], now: n0), "one stuck episode: just stuck")
check(suspectSharedConfig(episodes: [n0.addingTimeInterval(-300), n0], now: n0), "stuck again within 15 min: shared config suspected")
check(!suspectSharedConfig(episodes: [n0.addingTimeInterval(-3600), n0], now: n0), "episodes far apart aren't a pattern")

print("connectivity checks")
check(ConnectivityCheck.validate("10.0.0.1:22") != nil && ConnectivityCheck.validate("[fd00::1]:443") != nil && ConnectivityCheck.validate("https://x.corp/health") != nil, "valid targets accepted")
check(ConnectivityCheck.validate("10.0.0.1") == nil && ConnectivityCheck.validate("x;rm:22") == nil && ConnectivityCheck.validate("ftp://x") == nil && ConnectivityCheck.validate("h:0") == nil, "invalid targets rejected")
do {   // a real listener on 127.0.0.1 and a closed port
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    var addr = sockaddr_in(); addr.sin_family = sa_family_t(AF_INET); addr.sin_addr.s_addr = inet_addr("127.0.0.1"); addr.sin_port = 0
    _ = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
    listen(fd, 1)
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
    let port = UInt16(bigEndian: addr.sin_port)
    check(ConnectivityCheck.run("127.0.0.1:\(port)").ok, "TCP check succeeds against a listener")
    close(fd)
    let closed = ConnectivityCheck.run("127.0.0.1:\(port)", timeout: 2)
    check(!closed.ok, "TCP check fails on a closed port (\(closed.detail))")
}

print("kill switch")
do {
    let dir = NSTemporaryDirectory() + "kswtest-\(UUID().uuidString.prefix(6))"
    try! FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
    try! "[Interface]\nPrivateKey = A\n[Peer]\nAllowedIPs = 10.40.0.0/16, 0.0.0.0/0, 128.0.0.0/1, fd40::/48\n".write(toFile: dir + "/a.conf", atomically: true, encoding: .utf8)
    try! "client\nremote x 1\nroute 10.41.0.0 255.255.0.0\n".write(toFile: dir + "/b.ovpn", atomically: true, encoding: .utf8)
    let ta = Tunnel(name: "a", path: dir + "/a.conf"), tb = Tunnel(name: "b", path: dir + "/b.ovpn")
    let ra = configText(ta).map(tunnelRoutes) ?? [], rb = configText(tb).map(tunnelRoutes) ?? []
    check(KillSwitch.kind(ta) == "full tunnel" && KillSwitch.kind(tb) == "private networks", "protection kind from what a tunnel routes")
    let down = try! KillSwitch.tokens(for: [(ta, ra, nil), (tb, rb, nil)], servers: [("udp", 51820, "203.0.113.9")])
    check(down == ["srv:udp:51820:203.0.113.9", "net:fd40::/48", "net:10.40.0.0/16", "net:10.41.0.0/16", "full", "lan"], "tokens: servers first, most specific first, full tunnel last (\(down))")
    let strictT = try! KillSwitch.tokens(for: [(ta, ra, nil)], servers: [], exceptions: ["192.168.50.0/24"], resolvers: ["9.9.9.9"], strict: true)
    check(!strictT.contains("lan") && strictT.contains("allow:192.168.50.0/24") && strictT.contains("dns:9.9.9.9"), "strict mode: no LAN; exceptions and resolvers explicit (\(strictT))")
    let tc = Tunnel(name: "c", path: dir + "/a.conf")
    check((try? KillSwitch.tokens(for: [(ta, ra, nil), (tc, ra, nil)], servers: [])) == nil, "two protected full tunnels are refused")
    let up = try! KillSwitch.tokens(for: [(ta, ra, "utun7"), (tb, rb, nil)], servers: [])
    check(up.contains("net:10.40.0.0/16@utun7") && up.contains("net:10.41.0.0/16") && up.contains("full@utun7"), "an up tunnel's networks are bound to its own interface (\(up))")
    func ksPrint(_ tokens: [String]) -> (Int32, String) {
        let p = Process(), pipe = Pipe(); p.executableURL = URL(fileURLWithPath: "/bin/bash")
        p.arguments = ["-c", KillSwitch.script, "ks", "--print"] + tokens; p.standardOutput = pipe; p.standardError = FileHandle.nullDevice
        try! p.run(); let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self); p.waitUntilExit()
        return (p.terminationStatus, out)
    }
    // Another tunnel covering the same network (10.0.0.0/8 via utun5) must not carry a protected narrower one.
    let nested = ksPrint(["net:10.40.0.0/16", "net:10.0.0.0/8@utun5"]).1.split(separator: "\n").map(String.init)
    check(nested == ["pass out quick on lo0 all no state", "block return out quick inet from any to 10.40.0.0/16",
                     "pass out quick on utun5 inet from any to 10.0.0.0/8 no state", "block return out quick inet from any to 10.0.0.0/8"],
          "pf rules: a down tunnel's network is blocked everywhere, even inside a broader tunnel (\(nested))")
    let fullDown = ksPrint(["srv:udp:51820:203.0.113.9", "full", "lan", "dns:9.9.9.9"]).1
    check(fullDown.contains("pass out quick inet proto udp from any to 203.0.113.9 port 51820 no state") && fullDown.contains("to 9.9.9.9 port 53")
          && !fullDown.contains("to any port 53") && fullDown.contains("192.168.0.0/16") && fullDown.hasSuffix("block return out quick all\n")
          && !fullDown.contains(" on en"), "pf rules: full tunnel down: server, LAN and only the allowed resolver, on any interface")
    let fullStrict = ksPrint(["full"]).1
    check(!fullStrict.contains("192.168.0.0/16") && !fullStrict.contains("port 53 "), "pf rules: strict full tunnel: no LAN, no DNS")
    let fullUp = ksPrint(["full@utun9", "dns:9.9.9.9"]).1
    check(fullUp.contains("pass out quick on utun9 all no state") && !fullUp.contains("port 53"), "pf rules: full tunnel up allows only its interface (no DNS bypass)")
    check(ksPrint(["full"]).1.contains("icmp6-type { neighbrsol neighbradv routersol }") && !ksPrint(["full"]).1.contains("proto icmp6 all"),
          "ICMPv6 outside the tunnel: neighbour discovery only")
    check(ksPrint(["srv:udp:0:1.2.3.4"]).0 == 2 && ksPrint(["srv:icmp:1:1.2.3.4"]).0 == 2 && ksPrint(["srv:tcp:443:2001:db8::1"]).0 == 0,
          "server exceptions need a real protocol and port (IPv6 too)")
    let ov = Hops.endpoints("client\nproto tcp-client\nport 443\nremote a.example\nremote b.example 1195 udp\n")
    check(ov.map { "\($0.proto) \($0.port) \($0.host)" } == ["tcp 443 a.example", "udp 1195 b.example"]
          && Hops.endpoints("[Peer]\nEndpoint = [2001:db8::1]:51820\n").map(\.port) == [51820], "server endpoints with protocol and port")
    check(!ksPrint(["net:10.0.0.0/8@utun5", "full@utun9", "lan", "allow:1.2.3.4"]).1.split(separator: "\n").contains { $0.hasPrefix("pass") && !$0.hasSuffix("no state") },
          "every pass rule is stateless (nothing it allowed outlives a policy change)")
    check(ksPrint(["dns:1.2.3.4;id"]).0 == 2 && ksPrint(["allow:10.0.0.0/99x"]).0 == 2, "resolvers and exceptions validated")
    check(ksPrint(["net:10.0.0.0/8@en0"]).0 == 2 && ksPrint(["full@lo0"]).0 == 2 && ksPrint(["allow:1.2.3.4;id"]).0 == 2, "only utun interfaces and real addresses are accepted")
    let named = try! KillSwitch.tokens(for: [(tb, rb, nil)], servers: [], serverNames: [("udp", 1194, "vpn.example", ["198.51.100.7", "198.51.100.6"])])
    check(named.first == "host:udp:1194:vpn.example=198.51.100.6,198.51.100.7" && !named.contains { $0.hasPrefix("srv:") },
          "a server known by name carries its addresses (so startup can replace them) (\(named))")
    let hostRules = ksPrint(["host:udp:1194:vpn.example=198.51.100.6,2001:db8::7"]).1
    check(hostRules.contains("inet proto udp from any to 198.51.100.6 port 1194 no state") && hostRules.contains("inet6 proto udp from any to 2001:db8::7 port 1194"),
          "known addresses of a named server are allowed")
    check(ksPrint(["host:udp:1194:vpn.example=1.2.3.4;id"]).0 == 2 && ksPrint(["host:udp:1194:vpn.example="]).0 == 0, "named server addresses validated")
    check(KillSwitch.script.contains("state=incomplete") && KillSwitch.script.contains("state=overridden")
          && KillSwitch.parseEnforcement("state=incomplete") == .incomplete && KillSwitch.parseEnforcement("state=overridden") == .overridden,
          "status reports incomplete enforcement and rules checked before ours")
    check(bashN(KillSwitch.script) && KillSwitch.command(["net:10.40.0.0/16"]).contains("'net:10.40.0.0/16'"), "kill switch script parses, tokens quoted")
    let bad = Process(); bad.executableURL = URL(fileURLWithPath: "/bin/bash"); bad.arguments = ["-c", KillSwitch.script, "ks", "net:10.0.0.0/8;rm"]
    bad.standardError = FileHandle.nullDevice; bad.standardOutput = FileHandle.nullDevice; try! bad.run(); bad.waitUntilExit()
    check(bad.terminationStatus == 2, "kill switch script rejects anything that isn't a rule token")
    try? FileManager.default.removeItem(atPath: dir)
}

print("private keys in the Keychain")
do {
    let wg = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.9.0.2/32\n[Peer]\nAllowedIPs = 10.9.0.0/16\n"
    let (ws, wk) = KeyVault.strip(wg)!
    check(!ws.contains("yAnz5TF") && ws.contains(KeyVault.wgMarker) && wk == "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "WireGuard key stripped from the file")
    check(KeyVault.merge(ws, key: wk) == wg, "WireGuard round trip is exact")
    let ov = "client\nremote x 1\n<ca>\nCA\n</ca>\n<key>\n-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n</key>\n"
    let (os, ok) = KeyVault.strip(ov)!
    check(!os.contains("SECRET") && os.contains("<ca>") && KeyVault.merge(os, key: ok) == ov, "OpenVPN <key> stripped and restored exactly")
    let p12 = "client\nremote x 1\n<pkcs12>\nMIIBASE64\n</pkcs12>\n"
    check(KeyVault.strip(p12).map { KeyVault.merge($0.stripped, key: $0.key) } == p12, "OpenVPN <pkcs12> round trip")
    check(KeyVault.strip("client\nremote x 1\n") == nil, "config without a key is left alone")

    let dir = NSTemporaryDirectory() + "kv-\(UUID().uuidString.prefix(6))"
    try! FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
    let name = "kvtest\(Int.random(in: 1000...9999))"
    let path = dir + "/\(name).conf"
    try! wg.write(toFile: path, atomically: true, encoding: .utf8)
    HookApproval.approve(Data(wg.utf8))
    let t = Tunnel(name: name, path: path)
    check(KeyVault.migrate([t], intoKeychain: true).problems.isEmpty, "migrate into the Keychain")
    let onDisk = (try? String(contentsOfFile: path, encoding: .utf8)) ?? ""
    check(!onDisk.contains("yAnz5TF") && KeyVault.load(name) == wk, "file has no key, Keychain has it")
    check(HookApproval.isApproved(Data(onDisk.utf8)), "approval carried over to the rewritten file")
    let c = try! KeyVault.connectPath(t)
    let attrs = try? FileManager.default.attributesOfItem(atPath: c.path)
    let dirAttrs = try? FileManager.default.attributesOfItem(atPath: (c.path as NSString).deletingLastPathComponent)
    check((try? String(contentsOfFile: c.path, encoding: .utf8)) == wg && (attrs?[.posixPermissions] as? Int) == 0o600
          && (dirAttrs?[.posixPermissions] as? Int) == 0o700 && c.path.hasSuffix("/\(name).conf"), "connect copy: full config, 0600 in a 0700 folder, same file name")
    c.cleanup()
    check(!FileManager.default.fileExists(atPath: c.path), "connect copy removed afterwards")
    check(KeyVault.migrate([t], intoKeychain: false).problems.isEmpty && (try? String(contentsOfFile: path, encoding: .utf8)) == wg && KeyVault.load(name) == nil,
          "migrate back: key in the file again, Keychain item gone")
    // all or nothing: the second file can't be rewritten, so the first is put back and no Keychain item stays
    let n2 = name + "b", p2 = dir + "/\(n2).conf"
    try! wg.write(toFile: p2, atomically: true, encoding: .utf8)
    let lockedDir = dir + "/locked"; try! FileManager.default.createDirectory(atPath: lockedDir, withIntermediateDirectories: true)
    let p3 = lockedDir + "/\(name)c.conf"; try! wg.write(toFile: p3, atomically: true, encoding: .utf8)
    try! FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: lockedDir)   // can't create the temp file
    let r = KeyVault.migrate([Tunnel(name: n2, path: p2), Tunnel(name: name + "c", path: p3)], intoKeychain: true)
    try! FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: lockedDir)
    check(!r.problems.isEmpty && r.moved.isEmpty && (try? String(contentsOfFile: p2, encoding: .utf8)) == wg
          && KeyVault.load(n2) == nil && KeyVault.load(name + "c") == nil, "Keychain migration is all or nothing (\(r.problems))")
    check(KeyVault.storage(Tunnel(name: n2, path: p2)) == "config file" && KeyVault.storage(Tunnel(name: "x", path: "/etc/wireguard/x.conf")).hasPrefix("root-owned"),
          "per-config key storage is reported")
    try? FileManager.default.removeItem(atPath: dir)
    KeyVault.delete(name)
}

print("multi-hop")
check(Hops.endpointHosts("[Interface]\nPrivateKey = A\n[Peer]\nEndpoint = vpn.example.com:51820\n[Peer]\nEndpoint = [2001:db8::1]:51820\n[Peer]\nEndpoint = 203.0.113.5:443\n")
      == ["vpn.example.com", "2001:db8::1", "203.0.113.5"], "WireGuard endpoints (name, IPv6, IPv4)")
check(Hops.endpointHosts("client\nremote vpn.corp 1194\nremote 198.51.100.7 443 tcp\n") == ["vpn.corp", "198.51.100.7"], "OpenVPN remotes")
check(Hops.routeCommand(["203.0.113.5", "2001:db8::1"], iface: "utun7").contains("-inet6 -host '2001:db8::1' -interface 'utun7'")
      && Hops.routeCommand(["203.0.113.5"], iface: "utun7").contains("add -host '203.0.113.5' -interface 'utun7'"), "host routes through the hop interface")
check(Hops.isIP("203.0.113.5") && Hops.isIP("2001:db8::1") && !Hops.isIP("1.2.3.4; rm") && !Hops.isIP("vpn.corp"), "only literal addresses are routed")
do {
    let d = NSTemporaryDirectory() + "hop-\(UUID().uuidString.prefix(6))"
    try! FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true)
    try! "[Interface]\nPrivateKey = A\n[Peer]\nEndpoint = 127.0.0.1:51820\n[Peer]\nEndpoint = 192.0.2.10:51820\n".write(toFile: d + "/b.conf", atomically: true, encoding: .utf8)
    check(Hops.endpointIPs(Tunnel(name: "b", path: d + "/b.conf")) == ["192.0.2.10"], "loopback servers are never re-routed")
    try? FileManager.default.removeItem(atPath: d)
}

print("links (Shortcuts / Siri)")
let tn = ["dev", "prod"], pn = ["work"]
check(LinkAction.parse(action: "up", argument: "dev", tunnels: tn, profiles: pn) == .up("dev")
      && LinkAction.parse(action: "disconnect", argument: "prod", tunnels: tn, profiles: pn) == .down("prod")
      && LinkAction.parse(action: "profile", argument: "work", tunnels: tn, profiles: pn) == .profile("work")
      && LinkAction.parse(action: "down-all", argument: "", tunnels: tn, profiles: pn) == .downAll, "wgtoggle:// actions")
check(LinkAction.parse(action: "up", argument: "nope", tunnels: tn, profiles: pn) == nil
      && LinkAction.parse(action: "rm", argument: "dev", tunnels: tn, profiles: pn) == nil, "unknown tunnels and actions ignored")

print("WireGuard core (no wg-quick)")
do {
    let priv = WGKeys.generate(), pub = WGKeys.publicKey(priv)!
    check(Data(base64Encoded: priv)?.count == 32 && Data(base64Encoded: pub)?.count == 32 && WGKeys.publicKey(priv) == pub, "key generation (CryptoKit Curve25519)")
    check(WGKeys.publicKey("QEGUjyj8aPnYT0Q/CF7sk90B8U1A7KJLCP+wtsgh83M=") == "f4WQCv2ylBfljG6o7fQht/67hwiEx4fl4IjLT1ZKOkI=", "public key matches `wg pubkey` for a known pair")
    check(WGKeys.hex("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=") == String(repeating: "00", count: 32) && WGKeys.hex("short") == nil, "base64 → hex for UAPI")
    let conf = """
    [Interface]
    PrivateKey = \(priv)
    Address = 10.7.0.2/32, fd07::2/128
    DNS = 10.7.0.1, corp
    MTU = 1380
    ListenPort = 51900
    PostUp = echo up %i %I  # comment kept in hooks
    PreDown = echo down

    [Peer]
    PublicKey = \(pub)
    PresharedKey = \(priv)
    Endpoint = vpn.example.com:51820
    AllowedIPs = 10.7.0.0/16, 10.7.5.0/24
    PersistentKeepalive = 25

    [Peer]
    PublicKey = \(WGKeys.publicKey(WGKeys.generate())!)
    Endpoint = [2001:db8::9]:443
    AllowedIPs = 0.0.0.0/0
    """
    let c = try! WGConfig.parse(conf)
    check(c.addresses == ["10.7.0.2/32", "fd07::2/128"] && c.mtu == 1380 && c.listenPort == 51900 && c.dns == ["10.7.0.1"] && c.dnsSearch == ["corp"], "interface section")
    check(c.postUp == ["echo up %i %I  # comment kept in hooks"] && c.preDown == ["echo down"], "hooks kept verbatim")
    check(c.peers.count == 2 && c.peers[0].keepalive == 25 && c.peers[1].endpoint == "[2001:db8::9]:443", "peers")
    let u = try! c.uapi(resolve: { $0 == "vpn.example.com" ? "203.0.113.7" : $0 })
    check(u.hasPrefix("set=1\nprivate_key=\(WGKeys.hex(priv)!)\nreplace_peers=true\nlisten_port=51900\npublic_key=") && u.hasSuffix("\n\n"), "UAPI message header and terminator")
    check(u.contains("endpoint=203.0.113.7:51820") && u.contains("endpoint=[2001:db8::9]:443") && u.contains("preshared_key=") && u.contains("persistent_keepalive_interval=25"), "UAPI endpoints (resolved, IPv6 bracketed), PSK, keepalive")
    check(u.components(separatedBy: "replace_allowed_ips=true").count == 3 && u.contains("allowed_ip=10.7.5.0/24"), "UAPI allowed IPs per peer")
    check(!u.contains(priv) && !u.contains(pub), "UAPI uses hex keys, never base64")
    let r = c.routes
    check(r.full4 && !r.full6 && r.routes == ["10.7.5.0/24", "10.7.0.0/16", "0.0.0.0/1", "128.0.0.0/1"], "routes: longest prefix first, full tunnel as two halves (\(r.routes))")
    check((try? WGConfig.parse("[Interface]\nPrivateKey = nope\n")) == nil, "invalid key rejected")
    check((try? WGConfig.parse("[Interface]\nPrivateKey = \(priv)\nTable = 51820\n")) == nil, "unsupported Table rejected")
    var off = c; off.table = "off"
    check(off.routes.routes.isEmpty, "Table = off adds no routes")
    check(WGCore.splitEndpoint("[2001:db8::1]:51820")! == ("2001:db8::1", 51820) && WGCore.splitEndpoint("h.example:7")! == ("h.example", 7), "endpoint host/port")
}

print("WireGuard core: strict config validation")
do {
    let k = WGKeys.generate(), pub = WGKeys.publicKey(k)!
    func bad(_ body: String) -> Bool { (try? WGConfig.parse("[Interface]\nPrivateKey = \(k)\n" + body)) == nil }
    check(!bad("Address = 10.0.0.2/32, fd00::2\nMTU = 1420\nListenPort = 0\nSaveConfig = true\n[Peer]\nPublicKey = \(pub)\nEndpoint = h.example:51820\nAllowedIPs = 10.0.0.0/24, 10.1.0.1\nPersistentKeepalive = off\n"),
          "a normal config (bare IPs, SaveConfig, keepalive off) parses")
    for (body, what) in [("Adress = 10.0.0.2/32\n", "misspelled key"), ("MTU = 12\n", "MTU too small"), ("MTU = abc\n", "MTU not a number"),
                         ("ListenPort = 70000\n", "listen port out of range"), ("Address = 10.0.0.300/32\n", "bad address"),
                         ("DNS = 1.1.1.1; rm -rf /\n", "bad DNS value"), ("Table = 1234\n", "unsupported Table"), ("FwMark = 51820\n", "FwMark on macOS"),
                         ("[Peer]\nPublicKey = \(pub)\nEndpoint = host\n", "endpoint without port"),
                         ("[Peer]\nPublicKey = \(pub)\nEndpoint = host:0\n", "endpoint port 0"),
                         ("[Peer]\nPublicKey = \(pub)\nPersistentKeepalive = 99999\n", "keepalive out of range"),
                         ("[Peer]\nPublicKey = \(pub)\nAllowedIPs = 10.0.0.0/33\n", "bad AllowedIPs"),
                         ("[Peer]\nPublicKey = \(pub)\n[Peer]\nPublicKey = \(pub)\n", "duplicate peer"),
                         ("[Peer]\nAllowedIPs = 10.0.0.0/8\n", "peer without a key"), ("[Interfaces]\n", "unknown section"),
                         ("[Interface]\n", "two [Interface] sections")] {
        check(bad(body), "rejected: \(what)")
    }
    check((try? WGConfig.parse("Address = 10.0.0.2/32\n[Interface]\nPrivateKey = \(k)\n")) == nil, "keys outside a section rejected")
    let msg = { () -> String in do { _ = try WGConfig.parse("[Interface]\nPrivateKey = \(k)\n\nMTU = 5\n"); return "" } catch { return error.localizedDescription } }()
    check(msg.hasPrefix("line 4:"), "errors name the line (\(msg))")

    check(WGCore.maskedEqual([10, 7, 0, 0], [10, 7, 5, 1], 16) && !WGCore.maskedEqual([10, 7, 0, 0], [10, 8, 0, 0], 16)
          && WGCore.maskedEqual([128, 0, 0, 0], [255, 1, 2, 3], 1), "prefix comparison for route checks")
    let pk = String(repeating: "ab", count: 32)
    let peers = WGCore.parsePeers("private_key=\(pk)\nlisten_port=0\npublic_key=\(pk)\nlast_handshake_time_sec=42\nrx_bytes=10\ntx_bytes=20\nprotocol_version=1")
    check(peers?.count == 1 && peers?[0].hs == 42 && peers?[0].rx == 10 && peers?[0].tx == 20, "UAPI status parsed")
    check(WGCore.parsePeers("public_key=xyz\n") == nil && WGCore.parsePeers("public_key=\(pk)\nrx_bytes=lots\n") == nil, "malformed UAPI status rejected")

    // UAPI replies: only a complete one ending in errno=0 counts
    func uapiReply(_ reply: String) -> String? {
        let path = NSTemporaryDirectory() + "uapi-\(UUID().uuidString.prefix(6)).sock"
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var addr = sockaddr_un(); addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in path.utf8CString.withUnsafeBytes { buf.copyMemory(from: $0) } }
        _ = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        listen(fd, 1)
        let th = Thread {
            let c = accept(fd, nil, nil); guard c >= 0 else { return }
            var buf = [UInt8](repeating: 0, count: 4096); _ = read(c, &buf, buf.count)
            let b = Array(reply.utf8); _ = b.withUnsafeBytes { write(c, $0.baseAddress, b.count) }
            Thread.sleep(forTimeInterval: 1.5); close(c)
        }
        th.start()
        defer { close(fd); unlink(path) }
        return try? WGCore.uapi("utun99", "get=1\n\n", socket: path, timeout: 1)
    }
    check(uapiReply("listen_port=1\nerrno=0\n\n") == "listen_port=1", "complete UAPI reply accepted")
    check(uapiReply("listen_port=1\nerrno=0\n") == nil, "UAPI reply without its terminator rejected")
    check(uapiReply("listen_port=1\n") == nil, "UAPI reply without errno rejected")
    check(uapiReply("errno=22\n\n") == nil, "UAPI error reported")
}

print("global DNS: verified restore, damaged backups")
do {
    let base = NSTemporaryDirectory() + "gdns-\(UUID().uuidString.prefix(6))"
    try! FileManager.default.createDirectory(atPath: base + "/svc", withIntermediateDirectories: true)
    // fake networksetup: one service "Wi-Fi"; settings in files; FAIL file makes -set* fail
    let fake = base + "/networksetup"
    try! """
    #!/bin/bash
    D=\(base)/svc
    [ "${2:-}" = Broken ] && exit 1
    case "$1" in
      -listallnetworkservices) printf 'An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n' ;;
      -getdnsservers) [ -s $D/dns ] && cat $D/dns || echo "There aren't any DNS Servers set on $2." ;;
      -getsearchdomains) [ -s $D/search ] && cat $D/search || echo "There aren't any Search Domains set on $2." ;;
      -setdnsservers) [ -e \(base)/FAIL ] && exit 1; shift 2; if [ "$1" = Empty ]; then : > $D/dns; else printf '%s\n' "$@" > $D/dns; fi ;;
      -setsearchdomains) [ -e \(base)/FAIL ] && exit 1; shift 2; if [ "$1" = Empty ]; then : > $D/search; else printf '%s\n' "$@" > $D/search; fi ;;
    esac
    """.write(toFile: fake, atomically: true, encoding: .utf8)
    chmod(fake, 0o755)
    let (oldDir, oldTool) = (GlobalDNS.dir, GlobalDNS.networksetup)
    let oldList = GlobalDNS.listServices
    let oldErr = GlobalDNS.errorFile
    GlobalDNS.dir = base + "/db"; GlobalDNS.networksetup = fake; GlobalDNS.errorFile = base + "/dns.error"
    GlobalDNS.listServices = { [("SVC-1", "Wi-Fi", true)] }
    try! "9.9.9.9\n".write(toFile: base + "/svc/dns", atomically: true, encoding: .utf8)
    try! "home.test\n".write(toFile: base + "/svc/search", atomically: true, encoding: .utf8)
    check(GlobalDNS.set("Wi-Fi", .init(servers: ["10.0.0.53"], search: ["corp"])) && GlobalDNS.current("Wi-Fi") == .init(servers: ["10.0.0.53"], search: ["corp"]),
          "set is verified by reading back")
    var st = GlobalDNS.Store(original: ["SVC-1": .init(servers: ["9.9.9.9"], search: ["home.test"])], owners: [])
    FileManager.default.createFile(atPath: base + "/FAIL", contents: nil)
    check((try? GlobalDNS.settle(&st)) == nil && FileManager.default.fileExists(atPath: GlobalDNS.path), "a failed restore keeps the backup")
    try? FileManager.default.removeItem(atPath: base + "/FAIL")
    _ = GlobalDNS.repair()
    check(!FileManager.default.fileExists(atPath: GlobalDNS.path) && GlobalDNS.current("Wi-Fi") == .init(servers: ["9.9.9.9"], search: ["home.test"]),
          "repair retries: servers and search domains restored, then the backup is removed")
    try! FileManager.default.createDirectory(atPath: GlobalDNS.dir, withIntermediateDirectories: true)
    try! "{ not json".write(toFile: GlobalDNS.path, atomically: true, encoding: .utf8)
    let taken = (try? GlobalDNS.take(name: "x", iface: "utun99", servers: ["1.1.1.1"], search: [])) != nil
    check(!taken && GlobalDNS.current("Wi-Fi")?.servers == ["9.9.9.9"], "a damaged backup blocks DNS changes")
    check(GlobalDNS.repair().contains("damaged") && FileManager.default.fileExists(atPath: GlobalDNS.path)
          && GlobalDNS.repair(reset: true).contains("removed") && !FileManager.default.fileExists(atPath: GlobalDNS.path), "only --reset drops a damaged backup")
    // renamed service: still restored (by its ID); a 1.19 store keyed by name works too
    // service discovery failing must not count as "all services deleted"
    GlobalDNS.listServices = { nil }
    var stKeep = GlobalDNS.Store(original: ["SVC-1": .init(servers: ["9.9.9.9"], search: ["home.test"])], owners: [])
    check((try? GlobalDNS.settle(&stKeep)) == nil && stKeep.original["SVC-1"] != nil, "a failed service listing keeps the backup")
    GlobalDNS.listServices = { [("SVC-1", "Wi-Fi Renamed", true)] }
    try? FileManager.default.removeItem(atPath: GlobalDNS.path)
    _ = GlobalDNS.set("Wi-Fi", .init(servers: ["10.1.1.1"], search: ["x"]))
    var st2 = GlobalDNS.Store(original: ["SVC-1": .init(servers: ["9.9.9.9"], search: ["home.test"])], owners: [])
    check((try? GlobalDNS.settle(&st2)) != nil && GlobalDNS.current("Wi-Fi")?.servers == ["9.9.9.9"], "restore follows the service ID after a rename")
    check(GlobalDNS.name(for: "Wi-Fi", in: [("SVC-1", "Wi-Fi", true)]) == "Wi-Fi", "stores keyed by name (1.19) still map")
    try! FileManager.default.createDirectory(atPath: GlobalDNS.dir, withIntermediateDirectories: true)
    FileManager.default.createFile(atPath: GlobalDNS.path, contents: Data("{}".utf8), attributes: [.posixPermissions: 0])
    if geteuid() != 0, case .damaged = GlobalDNS.load() { check(true, "an unreadable backup counts as damaged, not missing") }
    else if geteuid() != 0 { check(false, "an unreadable backup counts as damaged, not missing") }
    chmod(GlobalDNS.path, 0o600)
    // a tunnel's DNS that can't be applied fails the connect
    FileManager.default.createFile(atPath: base + "/FAIL", contents: nil)
    var st3 = GlobalDNS.Store(original: ["SVC-1": .init(servers: ["9.9.9.9"], search: ["home.test"])],
                              owners: [.init(name: "x", iface: "utun99", servers: ["1.1.1.1"], search: [])])
    GlobalDNS.listServices = { [("SVC-1", "Wi-Fi", true)] }
    let oldLive = GlobalDNS.isLive
    GlobalDNS.isLive = { _ in true }
    check((try? GlobalDNS.settle(&st3)) == nil, "a tunnel's DNS that can't be applied fails (so the connect is undone)")
    try? FileManager.default.removeItem(atPath: base + "/FAIL")
    // a service whose settings can't be read stops the change (no service may keep outside DNS)
    GlobalDNS.listServices = { [("SVC-1", "Wi-Fi", true), ("SVC-2", "Broken", true)] }
    try? FileManager.default.removeItem(atPath: GlobalDNS.path)
    check((try? GlobalDNS.take(name: "x", iface: "utun99", servers: ["1.1.1.1"], search: [])) == nil
          && GlobalDNS.current("Wi-Fi")?.servers != ["1.1.1.1"], "an unreadable service blocks the DNS change everywhere")
    check(FileManager.default.fileExists(atPath: GlobalDNS.errorFile), "a DNS change that failed is left for the app to show")
    // a service disabled while connected: not given the tunnel's DNS, but its backup is kept and restored
    GlobalDNS.listServices = { [("SVC-1", "Wi-Fi", true)] }
    try? FileManager.default.removeItem(atPath: GlobalDNS.path)
    _ = GlobalDNS.set("Wi-Fi", .init(servers: ["9.9.9.9"], search: ["home.test"]))
    _ = try? GlobalDNS.take(name: "x", iface: "utun99", servers: ["1.1.1.1"], search: [])
    check(!FileManager.default.fileExists(atPath: GlobalDNS.errorFile), "a DNS change that worked clears the error")
    GlobalDNS.listServices = { [("SVC-1", "Wi-Fi", false)] }
    GlobalDNS.isLive = { _ in false }
    _ = try? GlobalDNS.release(name: "x")
    check(GlobalDNS.current("Wi-Fi")?.servers == ["9.9.9.9"] && !FileManager.default.fileExists(atPath: GlobalDNS.path),
          "a disabled service is restored, not treated as deleted")
    GlobalDNS.listServices = { [("SVC-1", "Wi-Fi", true)] }
    GlobalDNS.isLive = oldLive
    try? FileManager.default.removeItem(atPath: base + "/FAIL")
    GlobalDNS.listServices = oldList
    GlobalDNS.dir = oldDir; GlobalDNS.networksetup = oldTool; GlobalDNS.errorFile = oldErr
    try? FileManager.default.removeItem(atPath: base)
}

print("verified tool copies (Homebrew bottles)")
check(Bottles.osTags(major: 26, arm: true) == ["arm64_tahoe", "arm64_sequoia", "arm64_sonoma", "arm64_ventura", "all"]
      && Bottles.osTags(major: 15, arm: false) == ["sequoia", "sonoma", "ventura", "all"], "bottle tags for this Mac, newest first")
check(Bottles.homebrewDependency("@@HOMEBREW_PREFIX@@/opt/openssl@4/lib/libssl.4.dylib")! == ("openssl@4", "libssl.4.dylib")
      && Bottles.homebrewDependency("@@HOMEBREW_CELLAR@@/lzo/2.10/lib/liblzo2.2.dylib")! == ("lzo", "liblzo2.2.dylib")
      && Bottles.homebrewDependency("/usr/lib/libSystem.B.dylib") == nil, "Homebrew library references in bottles")
check(Helper.installer(user: "t", moveFrom: []).contains("bottles \"$NEW\"") && Helper.installer(user: "t", moveFrom: []).contains("NOT verified"),
      "installer uses verified bottles, falls back visibly")
check(Bottles.Failure.mismatch("x").exitCode == 4 && Bottles.Failure.offline("x").exitCode == 3 && Bottles.Failure.unsupported("x").exitCode == 5
      && Bottles.classify(URLError(.notConnectedToInternet)).exitCode == 3 && Bottles.classify(NSError(domain: "x", code: 1)).exitCode == 4,
      "verification failures are told apart (only offline may fall back)")
check(Helper.installer(user: "t", moveFrom: []).contains("[[ 0 != 1 ]]") && Helper.installer(user: "t", moveFrom: [], allowUnverified: true).contains("[[ 1 != 1 ]]")
      && Helper.installer(user: "t", moveFrom: []).contains("elif [[ $brc != 3 ]]; then"), "unverified copies only with approval; mismatches always abort")
check(Helper.script.contains("killswitch-boot)") && KillSwitch.bootPlistText.contains("<string>--boot</string>"), "boot-time kill switch wiring")

print("traffic history")
do {
    var s = TrafficStore()
    let now = Date()
    s.add("dev", rx: 5_000, tx: 1_000, at: now, countFromZero: false)
    check(s.total("dev", days: 1) == (0, 0), "a tunnel already up at launch: first sample is only a baseline")
    s.add("dev", rx: 8_000, tx: 1_500, at: now, countFromZero: false)
    check(s.total("dev", days: 1) == (3_000, 500), "deltas between samples are counted")
    s.add("dev", rx: 200, tx: 100, at: now, countFromZero: false)
    check(s.total("dev", days: 1) == (3_200, 600), "counters that restarted (reconnect) count from zero")
    s.wentDown("prod")
    s.add("prod", rx: 700, tx: 70, at: now, countFromZero: true)
    check(s.total("prod", days: 1) == (700, 70), "a tunnel that came up while watched counts from zero")
    let yesterday = Calendar.current.date(byAdding: .day, value: -1, to: now)!
    s.add("dev", rx: 1_200, tx: 600, at: yesterday, countFromZero: false)
    let series = s.series("dev", days: 3, now: now)
    check(series.count == 3 && series[1].rx == 1_000 && series[2].rx == 3_200 && series[0].rx == 0, "per-day series, oldest first, empty days as 0")
    let old = Calendar.current.date(byAdding: .day, value: -120, to: now)!
    s.days["dev"]?[TrafficStore.dayKey(old)] = .init(rx: 1, tx: 1)
    s.prune(now: now)
    check(s.days["dev"]?[TrafficStore.dayKey(old)] == nil && s.days["dev"]?[TrafficStore.dayKey(now)] != nil, "older than 90 days pruned")
    let d = try! JSONEncoder().encode(s)
    check((try? JSONDecoder().decode(TrafficStore.self, from: d)) == s, "history round-trips through JSON")
}

print("profiles by Wi-Fi")
do {
    let profiles: Set<String> = ["Work", "Home"]
    let rules = ["Office-5G": "Work", "Casa": "Home", WiFiProfiles.other: "Home", "Old": "Deleted"]
    check(WiFiProfiles.profile(for: "Office-5G", rules: rules, profiles: profiles) == "Work", "a network's own rule")
    check(WiFiProfiles.profile(for: "Cafe", rules: rules, profiles: profiles) == "Home"
          && WiFiProfiles.profile(for: nil, rules: rules, profiles: profiles) == "Home", "other networks (and no Wi-Fi) use the fallback rule")
    check(WiFiProfiles.profile(for: "Old", rules: ["Old": "Deleted"], profiles: profiles) == nil, "a rule for a deleted profile does nothing")
    check(WiFiProfiles.profile(for: "Cafe", rules: ["Casa": "Home"], profiles: profiles) == nil, "no fallback rule: unknown networks change nothing")
    let wr = ["Office-5G": "Work", WiFiProfiles.ethernet: "Home", "HomeNet": WiFiProfiles.disconnect]
    check(WiFiProfiles.profile(for: "Office-5G", wired: true, rules: wr, profiles: profiles) == "Home"
          && WiFiProfiles.profile(for: "Office-5G", wired: false, rules: wr, profiles: profiles) == "Work", "a wired network's rule wins over Wi-Fi")
    check(WiFiProfiles.profile(for: "HomeNet", rules: wr, profiles: profiles) == WiFiProfiles.disconnect, "a trusted network can turn every tunnel off")
}

print("restart backoff")
let now = Date()
check(restartDelay(previous: [], now: now) == 10, "first restart after 10s")
check(restartDelay(previous: [now.addingTimeInterval(-60), now.addingTimeInterval(-30)], now: now) == 40, "third restart after 40s")
check(restartDelay(previous: [now, now, now].map { $0.addingTimeInterval(-60) }, now: now) == nil, "gives up after 3 in 15 min")
check(restartDelay(previous: [now, now, now].map { $0.addingTimeInterval(-16 * 60) }, now: now) == 10, "resets after 15 min")

print("cli")
check(CLI.run(["bogus"]) == 2 && CLI.run(["up"]) == 2 && CLI.run(["up", "no-such-tunnel"]) == 2, "cli rejects bad input")

print("shared split DNS")
do {
    let base = NSTemporaryDirectory() + "wgdns-\(UUID().uuidString.prefix(8))"
    let R = base + "/resolver", M = base + "/markers", W = base + "/run"
    try! FileManager.default.createDirectory(atPath: W, withIntermediateDirectories: true)
    func hooks(_ ns: String) -> [String] { SplitDNS.hooks(domain: "corp", nameservers: "nameserver \(ns)\\n", resolverDir: R, markerDir: M, runDir: W) }
    var names: [String: String] = ["utun10": "dev", "utun11": "prod"]
    func run(_ hs: [String], _ prefix: String, _ iface: String) {
        for h in hs where h.hasPrefix(prefix) {   // wg-quick runs each hook line in its own subshell
            let cmd = h.split(separator: "=", maxSplits: 1)[1].trimmingCharacters(in: .whitespaces)
                .replacingOccurrences(of: "%i", with: iface).replacingOccurrences(of: "%I", with: names[iface]!)
            let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/bash"); p.arguments = ["-c", "(eval \"$1\")", "_", cmd]
            try! p.run(); p.waitUntilExit()
        }
    }
    var socks: [String: Int32] = [:]
    func sock(_ iface: String, alive: Bool) {   // stands in for wireguard-go's socket + wg-quick's name file
        let path = "\(W)/\(iface).sock"
        let nameFile = "\(W)/\(names[iface]!).name"
        if alive { try! "\(iface)\n".write(toFile: nameFile, atomically: true, encoding: .utf8) } else { unlink(nameFile) }
        if alive {
            let fd = socket(AF_UNIX, SOCK_STREAM, 0)
            var addr = sockaddr_un(); addr.sun_family = sa_family_t(AF_UNIX)
            withUnsafeMutableBytes(of: &addr.sun_path) { buf in _ = path.utf8CString.withUnsafeBytes { buf.copyMemory(from: $0) } }
            _ = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
            socks[iface] = fd
        } else {
            if let fd = socks[iface] { close(fd) }
            unlink(path)
        }
    }
    let resolver = R + "/corp"
    let fm = FileManager.default
    func content() -> String { (try? String(contentsOfFile: resolver, encoding: .utf8)) ?? "" }
    let dev = hooks("10.10.0.53"), prod = hooks("10.20.0.53")
    func up(_ h: [String], _ i: String) { run(h, "PostUp", i); sock(i, alive: true); Thread.sleep(forTimeInterval: 1.1) }  // ls -t has 1s resolution
    func down(_ h: [String], _ i: String) { sock(i, alive: false); run(h, "PostDown", i) }   // wg-quick removes the socket first

    up(dev, "utun10"); up(prod, "utun11")
    check(content().contains("10.20.0.53"), "newest tunnel's nameserver is used")
    down(prod, "utun11")
    check(content().contains("10.10.0.53") && !content().contains("10.20.0.53"), "after prod disconnects, dev's nameserver is back")
    down(dev, "utun10")
    check(!fm.fileExists(atPath: resolver), "last tunnel down: resolver removed")

    up(dev, "utun10"); run(prod, "PostUp", "utun11")   // utun11 starts, then crashes (no socket)
    down(dev, "utun10")
    check(!fm.fileExists(atPath: resolver), "stale marker of a crashed tunnel doesn't keep the resolver")

    try! "nameserver 192.0.2.1\n".write(toFile: resolver, atomically: true, encoding: .utf8)   // made by someone else
    up(dev, "utun10"); up(prod, "utun11")
    down(dev, "utun10"); down(prod, "utun11")
    check(content() == "nameserver 192.0.2.1\n", "pre-existing resolver file restored afterwards")
    // crash/reboot: resolver of a tunnel that's no longer running gets cleaned up by repair
    up(dev, "utun10"); sock("utun10", alive: false)   // utun10 dies without running PostDown
    // 1.9/1.10 markers have no "@tunnel": a running tunnel's legacy marker must survive repair
    try! fm.createDirectory(atPath: M, withIntermediateDirectories: true)
    try! "nameserver 10.30.0.53\\n".write(toFile: "\(M)/legacy.if.utun12", atomically: true, encoding: .utf8)
    names["utun12"] = "old"; sock("utun12", alive: true)
    func repair() { let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/bash")
        p.arguments = ["-c", SplitDNS.repairScript(resolverDir: R, markerDir: M, runDir: W)]
        p.standardOutput = FileHandle.nullDevice; try! p.run(); p.waitUntilExit() }
    repair()
    check(content() == "nameserver 192.0.2.1\n", "repair: dead tunnel's resolver replaced by the saved original")
    up(dev, "utun10"); up(prod, "utun11"); sock("utun11", alive: false)
    repair()
    check(content().contains("10.10.0.53"), "repair: resolver rebuilt from the tunnel still running")
    down(dev, "utun10")
    repair()
    check(fm.fileExists(atPath: "\(M)/legacy.if.utun12") && fm.fileExists(atPath: R + "/legacy"), "legacy marker of a running tunnel survives repair")
    sock("utun12", alive: false); repair()
    check(!fm.fileExists(atPath: "\(M)/legacy.if.utun12") && !fm.fileExists(atPath: R + "/legacy"), "legacy marker cleaned once its tunnel is gone")
    repair(); let once = content(); repair()
    check(content() == once, "repair twice changes nothing")

    // reboot: everything in /var/run is gone, the persistent prod marker for utun11 survives.
    // Then a different VPN ("lab") gets utun11. Its socket must not keep prod's resolver alive.
    try? fm.removeItem(atPath: resolver)
    up(prod, "utun11")
    sock("utun11", alive: false)                       // "reboot"
    names["utun11"] = "lab"; sock("utun11", alive: true)  // another tunnel reuses utun11
    repair()
    check(!fm.fileExists(atPath: resolver), "reused utun name doesn't keep a dead tunnel's resolver")
    sock("utun11", alive: false); names["utun11"] = "prod"
    let hooks = dev
    let x = "[Interface]\n" + hooks.joined(separator: "\n").replacingOccurrences(of: M, with: SplitDNS.markerDir)
    check(conflicts(name: "a", conf: x, others: [(name: "b", conf: x)]).isEmpty, "no shared-DNS warning when both coordinate")
    try? fm.removeItem(atPath: base)
}

print("operation lock")
let l1 = OpLock.acquire(wait: 0)
check(l1 != nil, "lock acquired")
check(OpLock.acquire(wait: 0.3) == nil, "second holder blocked")
OpLock.release(l1!)
let l2 = OpLock.acquire(wait: 0)
check(l2 != nil, "lock free again after release")
OpLock.release(l2!)

print("updates")
check(Updates.isNewer("1.3.0", than: "1.2") && Updates.isNewer("1.10", than: "1.9.9"), "newer")
check(!Updates.isNewer("1.2.0", than: "1.2") && !Updates.isNewer("1.2", than: "1.2.1"), "not newer")
check(Updates.isNewer("1.7.0", than: "1.7.0-beta.2") && !Updates.isNewer("1.7.0-beta.2", than: "1.7.0"), "release beats its prerelease")
check(Updates.isNewer("1.7.0-beta.10", than: "1.7.0-beta.9") && Updates.isNewer("1.7.0-beta.1", than: "1.6.9"), "prerelease ordering")

print("QR")
let qrText = conf
let filter = CIFilter(name: "CIQRCodeGenerator")!
filter.setValue(Data(qrText.utf8), forKey: "inputMessage")
let ci = filter.outputImage!.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
let rep = NSCIImageRep(ciImage: ci)
let img = NSImage(size: rep.size); img.addRepresentation(rep)
check(QRImport.decode(img) == qrText, "QR round trip")

print("stats")
let table = interfaceTable()
check(!table.isEmpty && table.keys.allSatisfy { $0.hasPrefix("utun") }, "utun interface table (\(table.count) entries)")
let counters = exactCounters()
check(counters["lo0"] != nil && counters.count > 3, "exact counters parse every interface (\(counters.count))")
check(formatBytes(1536).hasSuffix("KB") && formatBytes(3 * 1024 * 1024).hasSuffix("MB"), "byte formatting: \(formatBytes(1536)), \(formatBytes(3 * 1024 * 1024))")

print("helper scripts")
func bashN(_ text: String) -> Bool {
    let f = NSTemporaryDirectory() + "wgtest-\(UUID().uuidString).sh"
    try! text.write(toFile: f, atomically: true, encoding: .utf8)
    defer { try? FileManager.default.removeItem(atPath: f) }
    let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/bash"); p.arguments = ["-n", f]
    try! p.run(); p.waitUntilExit(); return p.terminationStatus == 0
}
func runHelper(_ args: [String]) -> Int32 {
    let f = NSTemporaryDirectory() + "wgtest-helper-\(UUID().uuidString).sh"
    try! Helper.script.write(toFile: f, atomically: true, encoding: .utf8)
    defer { try? FileManager.default.removeItem(atPath: f) }
    let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/bash"); p.arguments = [f] + args
    p.standardError = FileHandle.nullDevice; p.standardOutput = FileHandle.nullDevice
    try! p.run(); p.waitUntilExit(); return p.terminationStatus
}
check(bashN(Helper.script), "helper script syntax")
check(bashN(Helper.installer(user: "tester", moveFrom: ["/tmp/a b.conf"])), "installer script syntax")
let toolsOnly = Helper.installer(user: "tester", moveFrom: [], sudoers: false)
check(bashN(toolsOnly) && !toolsOnly.contains("visudo") && toolsOnly.contains("rm -f /etc/sudoers.d/wgtoggle"), "tools-only installer: no sudo rule")
check(Helper.installer(user: "tester", moveFrom: ["/tmp/a b.conf"]).contains("'/tmp/a b.conf'"), "installer quotes paths")
check(runHelper(["up", "../../tmp/x"]) == 2, "helper rejects path traversal")
check(runHelper(["up", "corporate-vpn-prd"]) == 2, "helper rejects long names")
check(runHelper(["up", "x;id"]) == 2, "helper rejects shell metacharacters")
check(runHelper(["up", "nosuchtunnel"]) == 2, "helper rejects missing config")
check(runHelper(["up", "a", "extra"]) == 2, "helper rejects extra args")
check(runHelper(["rm", "-rf"]) == 2, "helper rejects unknown command")
check(runHelper(["meta", "../../etc/passwd"]) == 2 && runHelper(["meta", "nosuchtunnel"]) == 2, "helper meta validates names")
check(runHelper(["version"]) == 0, "helper version command")
let metaGrep = Helper.script.split(separator: "\n").first { $0.contains("grep -iE") && $0.contains("AllowedIPs") } ?? ""
check(!metaGrep.isEmpty && !metaGrep.contains("Key"), "helper meta only selects key-free lines")
check(Helper.script.contains("exec \"$H/wgtoggle-root\" wgcore status"), "helper status comes from the WireGuard core (stale name files skipped there)")

runOpenVPNTests()

print(failures == 0 ? "\nALL PASSED" : "\n\(failures) FAILED")
exit(failures == 0 ? 0 : 1)
