// OpenVPN logic tests: config parsing, import inlining, management protocol (against a fake server)
// and the pushed-DNS script. Compiled together with SelfTest.swift by Tests/run.sh.
import Foundation

/// Minimal fake OpenVPN management server on a unix socket: plays `script` (lines to send, or "<expect>"
/// prefixes to wait for), records everything the client sent.
final class FakeManagement: @unchecked Sendable {
    let path: String
    private let fd: Int32
    private let lock = NSLock()
    private var _received: [String] = []
    var received: [String] { lock.lock(); defer { lock.unlock() }; return _received }

    init(script: [String]) {
        path = NSTemporaryDirectory() + "ovpn-\(UUID().uuidString.prefix(6)).sock"
        fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var addr = sockaddr_un(); addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8CString)
        withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: bytes.map { UInt8(bitPattern: $0) }) }
        _ = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        listen(fd, 1)
        let serverFD = fd
        Thread {
            let c = accept(serverFD, nil, nil)
            guard c >= 0 else { return }
            var buf = Data()
            func send(_ l: String) { let b = Array((l + "\n").utf8); _ = b.withUnsafeBytes { write(c, $0.baseAddress, b.count) } }
            func readLine() -> String? {
                while true {
                    if let nl = buf.firstIndex(of: 0x0A) { let l = String(decoding: buf[..<nl], as: UTF8.self); buf.removeSubrange(...nl); return l }
                    var chunk = [UInt8](repeating: 0, count: 1024)
                    var p = pollfd(fd: c, events: Int16(POLLIN), revents: 0)
                    guard poll(&p, 1, 5000) == 1 else { return nil }
                    let n = read(c, &chunk, chunk.count); guard n > 0 else { return nil }
                    buf.append(contentsOf: chunk[0..<n])
                }
            }
            send(">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info")
            for step in script {
                if step.hasPrefix("<") {   // wait until the client sent a line starting with this
                    let want = String(step.dropFirst())
                    while let l = readLine() {
                        self.lock.lock(); self._received.append(l); self.lock.unlock()
                        if l.hasPrefix(want) { break }
                    }
                } else { send(step) }
            }
            while let l = readLine() { self.lock.lock(); self._received.append(l); self.lock.unlock() }   // drain until the client closes
            close(c)
        }.start()
    }
    deinit { close(fd); unlink(path) }
}

func runOpenVPNTests() {
    print("openvpn: config parsing")
    let conf = """
    client
    dev tun
    proto udp
    remote vpn.example.com 1194
    route 10.50.0.0 255.255.0.0
    route 10.60.1.5
    route-ipv6 fd50::/64
    auth-user-pass
    static-challenge "Enter OTP" 1
    up /usr/local/bin/up.sh
    script-security 2
    <key>
    up-looking-line-inside-a-key-block
    </key>
    """
    check(OpenVPN.isConfig(conf) && !OpenVPN.isConfig("[Interface]\nPrivateKey = x\n[Peer]\n"), "OpenVPN vs WireGuard detection")
    check(OpenVPN.routes(conf) == ["10.50.0.0/16", "10.60.1.5/32", "fd50::/64"], "route directives → CIDRs (\(OpenVPN.routes(conf)))")
    check(OpenVPN.maskBits("255.255.255.0") == 24 && OpenVPN.maskBits("255.0.255.0") == nil, "netmask → prefix length")
    check(OpenVPN.scriptLines(conf) == ["up /usr/local/bin/up.sh", "script-security 2"], "script lines need approval; key blocks ignored")
    check(OpenVPN.staticChallenge(conf)?.text == "Enter OTP" && OpenVPN.staticChallenge(conf)?.echo == true, "static challenge parsed")
    check(OpenVPN.needsLogin(conf) && OpenVPN.hasOwnUpDown(conf), "login and own-scripts detection")
    check(tunnelRoutes(conf) == OpenVPN.routes(conf) && rootRunLines(conf) == OpenVPN.scriptLines(conf), "shared helpers dispatch by config kind")
    let wgConf = "[Interface]\nPrivateKey = A\n[Peer]\nAllowedIPs = 10.50.3.0/24\n"
    check(conflicts(name: "wg", conf: wgConf, others: [(name: "ovpn", conf: conf)]).contains { $0.contains("overlaps ovpn: 10.50.0.0/16") }, "conflicts across WireGuard and OpenVPN")

    print("openvpn: import inlines referenced files")
    let dir = NSTemporaryDirectory() + "ovpnimp-\(UUID().uuidString.prefix(6))"
    try! FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
    try! "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----".write(toFile: dir + "/ca.crt", atomically: true, encoding: .utf8)
    try! "TA KEY".write(toFile: dir + "/ta.key", atomically: true, encoding: .utf8)
    let refs = "client\nremote x 1194\nca ca.crt\ntls-auth ta.key 1\nauth-user-pass creds.txt\n"
    let r = OpenVPN.inlineFiles(refs, baseDir: dir)
    check(r.missing.isEmpty && r.conf.contains("<ca>\n-----BEGIN CERTIFICATE-----") && r.conf.contains("<tls-auth>\nTA KEY\n</tls-auth>\nkey-direction 1"), "ca and tls-auth inlined")
    check(r.conf.contains("\nauth-user-pass\n") && !r.conf.contains("creds.txt"), "auth-user-pass file dropped (logins come from Keychain/prompt)")
    check(OpenVPN.inlineFiles("client\nremote x 1\ncert nope.crt\n", baseDir: dir).missing == ["nope.crt"], "missing files reported")
    try? FileManager.default.removeItem(atPath: dir)

    print("openvpn: challenge parsing")
    let crv = OpenVPN.parseCRV1(">PASSWORD:Verification Failed: 'Auth' ['CRV1:R,E:Om01u7:YWxpY2U=:Enter PIN']")
    check(crv?.state == "Om01u7" && crv?.user == "alice" && crv?.text == "Enter PIN" && crv?.echo == true, "CRV1 dynamic challenge")
    check(OpenVPN.parseStaticChallenge(">PASSWORD:Need 'Auth' username/password SC:0,Enter OTP")! == ("Enter OTP", false), "static challenge marker")
    check(OpenVPN.quote("a\"b\\c") == "\"a\\\"b\\\\c\"", "management string quoting")

    print("openvpn: management protocol (fake server)")
    let connected = ">STATE:1700000000,CONNECTED,SUCCESS,10.77.0.2,127.0.0.1,1194,,"
    func run(_ script: [String], _ answers: @escaping @Sendable (OVPNPrompt) -> OVPNAnswer?) -> (OVPNResult, [String]) {
        let srv = FakeManagement(script: script)
        let name = "wgtest\(Int.random(in: 1000...9999))"
        let result = OpenVPN.connect(name, ask: answers, timeout: 10, socket: srv.path)
        Thread.sleep(forTimeInterval: 0.2)
        Credentials.forget(name); Credentials.forget(name + "-key")
        return (result, srv.received)
    }
    var (res, got) = run(["<hold release", ">PASSWORD:Need 'Auth' username/password", "<password", connected]) { _ in OVPNAnswer(username: "alice", password: "pw\"1") }
    check(res == .connected && got.contains("username \"Auth\" \"alice\"") && got.contains("password \"Auth\" \"pw\\\"1\""), "username/password login")
    (res, got) = run(["<hold release", ">PASSWORD:Need 'Auth' username/password SC:0,Enter OTP", "<password", connected]) { _ in OVPNAnswer(username: "alice", password: "pw", response: "123456") }
    check(res == .connected && got.contains("password \"Auth\" \"SCRV1:cHc=:MTIzNDU2\""), "static challenge (OTP) answered as SCRV1")
    (res, got) = run(["<hold release", ">PASSWORD:Need 'Auth' username/password", "<password",
                      ">PASSWORD:Verification Failed: 'Auth' ['CRV1:R:sid42:YWxpY2U=:Enter PIN']", ">PASSWORD:Need 'Auth' username/password", "<password", connected]) { p in
        if case .dynamicChallenge = p { return OVPNAnswer(response: "4321") }
        return OVPNAnswer(username: "alice", password: "pw")
    }
    check(res == .connected && got.contains("password \"Auth\" \"CRV1::sid42::4321\""), "dynamic challenge (CRV1) answered")
    (res, got) = run(["<hold release", ">PASSWORD:Need 'Private Key' password", "<password", connected]) { _ in OVPNAnswer(password: "keypass") }
    check(res == .connected && got.contains("password \"Private Key\" \"keypass\""), "private key passphrase")
    (res, got) = run(["<hold release"] + Array(repeating: [">PASSWORD:Need 'Auth' username/password", "<password", ">PASSWORD:Verification Failed: 'Auth'"], count: 3).flatMap { $0 }) { _ in OVPNAnswer(username: "a", password: "wrong") }
    check(res == .authFailed && got.contains("signal SIGTERM"), "three wrong passwords: auth failed, daemon stopped")
    (res, got) = run(["<hold release", ">PASSWORD:Need 'Auth' username/password"]) { _ in nil }
    check(res == .cancelled && got.contains("signal SIGTERM"), "cancelled login stops the daemon")

    print("openvpn: pushed DNS script")
    let base = NSTemporaryDirectory() + "ovpndns-\(UUID().uuidString.prefix(6))"
    let R = base + "/resolver", M = base + "/markers", W = base + "/wg", O = base + "/ovpn"
    for d in [R, M, W, O] { try! FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true) }
    let scriptPath = base + "/dns.sh"
    try! OpenVPN.dnsScript(resolverDir: R, markerDir: M, wgRunDir: W, ovpnRunDir: O).write(toFile: scriptPath, atomically: true, encoding: .utf8)
    func dns(_ type: String, env extra: [String: String] = [:]) {
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/bash"); p.arguments = [scriptPath]
        p.environment = ["script_type": type, "dev": "utun20", "WGT_NAME": "office", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"].merging(extra) { $1 }
        try! p.run(); p.waitUntilExit()
    }
    let pushed = ["foreign_option_1": "dhcp-option DNS 10.77.0.1", "foreign_option_2": "dhcp-option DOMAIN Ovpn.Test",
                  "foreign_option_3": "dhcp-option DOMAIN x;rm -rf /", "foreign_option_4": "dhcp-option DNS 1.2.3.4;id"]
    dns("up", env: pushed)
    let res1 = (try? String(contentsOfFile: R + "/ovpn.test", encoding: .utf8)) ?? ""
    check(res1 == "nameserver 10.77.0.1\n", "pushed DOMAIN + DNS become split DNS; junk values ignored")
    check(((try? FileManager.default.contentsOfDirectory(atPath: R)) ?? []) == ["ovpn.test"], "no resolver for an injected domain")
    dns("down")
    check(!FileManager.default.fileExists(atPath: R + "/ovpn.test"), "resolver removed on disconnect")
    try! "nameserver 9.9.9.9\n".write(toFile: R + "/ovpn.test", atomically: true, encoding: .utf8)
    dns("up", env: pushed); dns("down")
    check((try? String(contentsOfFile: R + "/ovpn.test", encoding: .utf8)) == "nameserver 9.9.9.9\n", "pre-existing resolver restored after disconnect")
    dns("up", env: ["foreign_option_1": "dhcp-option DNS 10.77.0.1"])
    check(((try? FileManager.default.contentsOfDirectory(atPath: M)) ?? []).filter { $0.contains(".if.") }.isEmpty, "DNS without a pushed domain changes nothing")
    try? FileManager.default.removeItem(atPath: base)

    print("openvpn: launch scripts")
    func syntaxOK(_ text: String) -> Bool {
        let f = NSTemporaryDirectory() + "ovpnsyn-\(UUID().uuidString.prefix(6)).sh"
        try! text.write(toFile: f, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(atPath: f) }
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/bash"); p.arguments = ["-n", f]
        try! p.run(); p.waitUntilExit(); return p.terminationStatus == 0
    }
    check(syntaxOK(OpenVPN.launchScript) && syntaxOK(OpenVPN.dnsScript())
          && syntaxOK(OpenVPN.launchCommand(name: "office", config: "/x y/o.ovpn", user: "me", openvpn: "/opt/homebrew/sbin/openvpn", ownScripts: false)), "launch and DNS scripts parse")
    let lp = Process(); lp.executableURL = URL(fileURLWithPath: "/bin/bash"); lp.arguments = ["-c", OpenVPN.launchScript, "launch", "../x", "me", "/c", "/bin/echo", ""]
    lp.standardError = FileHandle.nullDevice; try! lp.run(); lp.waitUntilExit()
    check(lp.terminationStatus == 2, "launch script rejects bad tunnel names")
}
