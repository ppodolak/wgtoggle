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
    signal(SIGPIPE, SIG_IGN)   // the fake server may write after a client hung up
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
        Credentials.forget("tunnel-" + name); Credentials.forget("tunnel-\(name)-key")
        OVPNSession.existing(srv.path)?.close()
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

    print("openvpn: timeouts, cancel, re-authentication")
    do {   // time in a login dialog doesn't count against the network timeout
        let srv = FakeManagement(script: ["<hold release", ">PASSWORD:Need 'Auth' username/password", "<password", connected])
        let r = OpenVPN.connect("wgslow", ask: { _ in Thread.sleep(forTimeInterval: 2); return OVPNAnswer(username: "a", password: "b") }, timeout: 1.5, socket: srv.path)
        check(r == .connected, "a slow user doesn't trip the network timeout (\(r))")
        OVPNSession.existing(srv.path)?.close()
    }
    do {
        let srv = FakeManagement(script: ["<hold release"])
        let box = LockedBox<OVPNResult>()
        let th = Thread { box.set(OpenVPN.connect("wgcancel", ask: { _ in nil }, timeout: 30, socket: srv.path)) }
        th.start()
        Thread.sleep(forTimeInterval: 0.5)
        OVPNSession.existing(srv.path)?.cancel()
        var waited = 0.0
        while box.get() == nil && waited < 5 { Thread.sleep(forTimeInterval: 0.1); waited += 0.1 }
        Thread.sleep(forTimeInterval: 0.2)
        check(box.get() == .cancelled && waited < 3 && srv.received.contains("signal SIGTERM"), "cancel stops a connect within a second")
    }
    do {   // re-authentication on a running tunnel: kept pending without an asker, answered off the status path
        let stats = "SUCCESS: nclients=0,bytesin=5,bytesout=7", stale = "SUCCESS: 'Auth' password entered, but not yet verified"
        let srv = FakeManagement(script: ["<hold release", connected, "<state off",
                                          "<state", ">PASSWORD:Need 'Auth' username/password", stale, "1700000000,CONNECTED,SUCCESS,10.77.0.2,,", "END",
                                          "<load-stats", stale, stats,
                                          "<state", "1700000000,CONNECTED,SUCCESS,10.77.0.2,,", "END", "<load-stats", stats,   // broker
                                          "<state", "1700000000,CONNECTED,SUCCESS,10.77.0.2,,", "END", "<load-stats", stats,   // during the dialog
                                          "<password"])
        let name = "wgreauth\(Int.random(in: 100...999))"
        check(OpenVPN.connect(name, ask: { _ in nil }, timeout: 5, socket: srv.path) == .connected, "connect before re-authentication")
        OVPNSession.reauthAsker.clear()   // nobody to ask yet
        OVPNSession.pidLookup = { _ in 4242 }
        let s = OVPNSession.existing(srv.path)!
        let held = OVPNSession.tryLock(name)
        check(held == nil, "the session holds the per-user lock (other WGToggle processes use the broker)")
        let q = s.status()
        check(q == OpenVPN.Status(state: "CONNECTED", localIP: "10.77.0.2", rx: 5, tx: 7, since: Date(timeIntervalSince1970: 1700000000)),
              "status skips late acknowledgements of earlier commands (\(String(describing: q)))")
        // the login question was consumed by the status query: it must be kept until someone can answer it
        check(OVPNSession.hasPending(name), "unanswered re-login request kept pending")
        // another process asks the holder over the broker
        let r = OVPNBroker.request(name, "query")
        check(r?.hasPrefix("OK {") == true && OVPNBroker.request(name, "ping") == "OK", "broker answers other processes (\(r ?? "nil"))")
        // an asker appears: the pending request is answered in the background; status isn't blocked by the dialog
        let asked = LockedBox<Date>()
        OVPNSession.reauthAsker.set { _ in asked.set(Date()); Thread.sleep(forTimeInterval: 1.5); return OVPNAnswer(username: "bob", password: "again") }
        s.startAuthTask(OVPNSession.reauthAsker.get()!)
        Thread.sleep(forTimeInterval: 0.3)
        let t0 = Date()
        _ = s.status()
        check(asked.get() != nil && Date().timeIntervalSince(t0) < 1, "status isn't held up by an open login dialog")
        Thread.sleep(forTimeInterval: 1.8)
        check(srv.received.contains("password \"Auth\" \"again\"") && !OVPNSession.hasPending(name),
              "pending re-authentication answered once someone could ask")
        s.close()
        check(OVPNSession.tryLock(name).map { fd -> Bool in flock(fd, LOCK_UN); close(fd); return true } == true, "closing releases the lock")
        OVPNSession.reauthAsker.clear()
    }
    do {   // close, status and stop at the same time (ThreadSanitizer run in CI)
        let srv = FakeManagement(script: ["<hold release", connected] + Array(repeating: ["<state", "1,CONNECTED,SUCCESS,10.77.0.2,,", "END"], count: 20).flatMap { $0 })
        _ = OpenVPN.connect("wgrace", ask: { _ in nil }, timeout: 5, socket: srv.path)
        let s = OVPNSession.existing(srv.path)
        let g = DispatchGroup()
        for i in 0..<12 {
            DispatchQueue.global().async(group: g) {
                switch i % 3 { case 0: _ = s?.status(); case 1: s?.requestStop(); default: if i > 6 { s?.close() } }
            }
        }
        check(g.wait(timeout: .now() + 20) == .success, "concurrent status/stop/close finish without deadlock")
        s?.close()
    }

    print("openvpn: credentials")
    do {
        let base = "client\nremote vpn.example 1194\nproto udp\n<ca>\nCA-ONE\n</ca>\n"
        let acc = Credentials.account(forConfig: base)
        check(acc == Credentials.account(forConfig: "# renamed\n" + base.replacingOccurrences(of: "remote vpn.example", with: "remote VPN.example")), "same server and trust: same login")
        check(acc != Credentials.account(forConfig: base.replacingOccurrences(of: "CA-ONE", with: "CA-TWO")), "another CA: another login")
        check(acc != Credentials.account(forConfig: base + "<cert>\nME\n</cert>\n") && acc != Credentials.account(forConfig: base + "remote-cert-tls server\n"),
              "client certificate and verification policy are part of the identity")
        check(acc != Credentials.account(forConfig: base + "# wgtoggle-login: work\n"), "a login label keeps two accounts on one server apart")
        let n = "wgcred\(Int.random(in: 1000...9999))", newAcc = "login-" + String(repeating: "a", count: 28) + "\(Int.random(in: 1000...9999))"
        check(Credentials.save(n, username: "u", password: "p") && Credentials.save(n, username: "u2", password: "p2")
              && Credentials.load(n)! == ("u2", "p2"), "save updates in place and is verified")
        Credentials.migrate(from: [n], to: newAcc)
        check(Credentials.load(newAcc)! == ("u2", "p2") && Credentials.load(n) == nil, "migration moves the login, then removes the old one")
        Credentials.forget(newAcc); Credentials.forget(n)
    }

    print("openvpn: daemon identity rule")
    let w = Date(), cellar = "/opt/homebrew/Cellar/openvpn/2.6.12/sbin/openvpn"
    check(OpenVPN.isOurDaemon(comm: "openvpn", path: cellar, started: w.addingTimeInterval(-0.2), pidWritten: w, pidFileByRoot: true), "our daemon")
    check(!OpenVPN.isOurDaemon(comm: "openvpn", path: cellar, started: w.addingTimeInterval(1.5), pidWritten: w, pidFileByRoot: true),
          "a process started after the PID file was written (reused PID, or a fast restart's stale file) isn't ours")
    check(!OpenVPN.isOurDaemon(comm: "openvpn", path: "/tmp/openvpn", started: w, pidWritten: w, pidFileByRoot: true), "an openvpn from an unexpected path isn't ours")
    check(!OpenVPN.isOurDaemon(comm: "openvpn", path: cellar, started: w, pidWritten: w, pidFileByRoot: false), "a PID file root didn't write proves nothing")
    check(OpenVPN.isExpectedBinary("/usr/local/bin/openvpn") || !FileManager.default.fileExists(atPath: "/usr/local/bin/openvpn"), "bin/ installs accepted")

    print("openvpn: pending questions, connect lock, cancellation")
    do {
        let n = "wgpend\(Int.random(in: 1000...9999))"
        OVPNSession.appendPending(n, pid: 111, ">PASSWORD:Need 'Auth' username/password")
        check(OVPNSession.takePending(n, pid: 222) == nil && !OVPNSession.hasPending(n), "a question from an earlier daemon is dropped, not replayed")
        OVPNSession.appendPending(n, pid: 222, "first"); OVPNSession.appendPending(n, pid: 222, "second")
        check(OVPNSession.takePending(n, pid: 222) == "first" && OVPNSession.takePending(n, pid: 222) == "second" && OVPNSession.takePending(n, pid: 222) == nil,
              "pending questions come out in order")
        let g = DispatchGroup()
        for i in 0..<20 { DispatchQueue.global().async(group: g) { OVPNSession.appendPending(n, pid: 222, "q\(i)") } }
        g.wait()
        var got = 0
        while OVPNSession.takePending(n, pid: 222) != nil { got += 1 }
        check(got == 20, "concurrent appends aren't lost (\(got)/20)")
        let fd = OVPNSession.takeConnectLock(n)
        check(fd != nil && OVPNSession.connectInProgress(n) && OpenVPN.query(n, socket: "/") == nil, "while a connect runs, status polls keep off the session")
        fd.map(OVPNSession.releaseConnectLock)
        check(!OVPNSession.connectInProgress(n), "connect lock released")
        var login = OVPNLogin(name: n, account: "tunnel-" + n)
        let askedFlag = LockedBox<Bool>()
        let r = login.handle(">PASSWORD:Need 'Auth' username/password", send: { _ in true }, ask: { _ in askedFlag.set(true); return OVPNAnswer() }, isCancelled: { true })
        check(r == .cancelled && askedFlag.get() == nil, "no login dialog once the connect is being stopped")
        try? FileManager.default.removeItem(atPath: OVPNSession.pendingPath(n))
        try? FileManager.default.removeItem(atPath: OVPNSession.connectLockPath(n))
    }
    check(Credentials.account(forConfig: "client\nremote v 1\n<pkcs12>\nAAAA\n</pkcs12>\n") != Credentials.account(forConfig: "client\nremote v 1\n<pkcs12>\nBBBB\n</pkcs12>\n"),
          "pkcs12 client identity is part of the login identity")

    print("openvpn: pushed DNS script")
    let base = NSTemporaryDirectory() + "ovpndns-\(UUID().uuidString.prefix(6))"
    let R = base + "/resolver", M = base + "/markers", W = base + "/wg", O = base + "/ovpn"
    for d in [R, M, W, O] { try! FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true) }
    let scriptPath = base + "/dns.sh"
    try! OpenVPN.dnsScript(resolverDir: R, markerDir: M, wgRunDir: W, ovpnRunDir: O, lock: base + "/lock").write(toFile: scriptPath, atomically: true, encoding: .utf8)
    func dns(_ type: String, env extra: [String: String] = [:]) {
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/bash"); p.arguments = [scriptPath]
        p.arguments = ["-c", "umask 077; exec /bin/bash \"$0\"", scriptPath]
        p.environment = ["script_type": type, "dev": "utun20", "WGT_NAME": "office", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"].merging(extra) { $1 }
        try! p.run(); p.waitUntilExit()
    }
    let pushed = ["foreign_option_1": "dhcp-option DNS 10.77.0.1", "foreign_option_2": "dhcp-option DOMAIN Ovpn.Test",
                  "foreign_option_3": "dhcp-option DOMAIN x;rm -rf /", "foreign_option_4": "dhcp-option DNS 1.2.3.4;id"]
    dns("up", env: pushed)
    let res1 = (try? String(contentsOfFile: R + "/ovpn.test", encoding: .utf8)) ?? ""
    check(res1 == "nameserver 10.77.0.1\n", "pushed DOMAIN + DNS become split DNS; junk values ignored")
    check(((try? FileManager.default.attributesOfItem(atPath: R + "/ovpn.test"))?[.posixPermissions] as? Int) == 0o644, "resolver file is world-readable even under umask 077")
    check(((try? FileManager.default.contentsOfDirectory(atPath: R)) ?? []) == ["ovpn.test"], "no resolver for an injected domain")
    dns("down")
    check(!FileManager.default.fileExists(atPath: R + "/ovpn.test"), "resolver removed on disconnect")
    try! "nameserver 9.9.9.9\n".write(toFile: R + "/ovpn.test", atomically: true, encoding: .utf8)
    dns("up", env: pushed); dns("down")
    check((try? String(contentsOfFile: R + "/ovpn.test", encoding: .utf8)) == "nameserver 9.9.9.9\n", "pre-existing resolver restored after disconnect")
    dns("up", env: ["foreign_option_1": "dhcp-option DNS 10.77.0.1"])
    check(((try? FileManager.default.contentsOfDirectory(atPath: M)) ?? []).filter { $0.contains(".if.") }.isEmpty, "DNS without a pushed domain changes nothing")
    try? FileManager.default.removeItem(atPath: base)

    print("openvpn: config syntax and policy")
    check(OpenVPN.tokenize(#"remote "a b" 'c\\d' e\ f "g\"h" i#j # tail"#) == ["remote", "a b", #"c\\d"#, "e f", "g\"h", "i#j"], "tokenizer: quotes, escapes, comments (\(OpenVPN.tokenize(#"remote "a b" 'c\\d' e\ f "g\"h" i#j # tail"#)))")
    check(OpenVPN.tokenize("ca /Users/zoë/Zertifikate/ça.crt") == ["ca", "/Users/zoë/Zertifikate/ça.crt"] && OpenVPN.tokenize("  ; comment").isEmpty, "tokenizer: Unicode paths, ; comments")
    let tricky = """
    client
    --remote vpn.example.com 1194
    <connection>
    remote backup.example.com 443 tcp
    UP /tmp/evil.sh
    </connection>
    <ca>
    status /etc/sudoers
    </ca>
    'status' "/tmp/x"
    """
    let pol = OpenVPN.policy(tricky)
    check(OpenVPN.directives(tricky).map { $0[0] } == ["client", "remote", "remote", "up", "status"], "directives: -- prefix, <connection> read, key blocks skipped, quoted names")
    check(pol.scripts == ["up /tmp/evil.sh"] && pol.ownUpDown && pol.refused.count == 1 && pol.refused[0].hasPrefix("status"), "policy: scripts inside <connection> need approval; quoted status refused (\(pol))")
    for bad in ["management 127.0.0.1 7505", "management-client-auth", "config /tmp/other.ovpn", "log /etc/x", "writepid /etc/x",
                "auth-user-pass /var/root/secret", "askpass /etc/master.passwd", "ca /etc/ssl/cert.pem", "cd /", "tmp-dir /etc", "dev-node /dev/disk0"] {
        check(!OpenVPN.policy("client\nremote x 1\n\(bad)\n").refused.isEmpty, "refused: \(bad)")
    }
    let fine = OpenVPN.policy("client\ndev tun\nremote x 1\nauth-user-pass\nca [inline]\ndh none\n<ca>\n-----BEGIN\n</ca>\n")
    check(fine.refused.isEmpty && fine.scripts.isEmpty && !fine.ownUpDown, "an ordinary inline config passes")
    for k in ["plugin /x.so", "engine dynamic", "providers legacy", "iproute /bin/sh"] {
        check(OpenVPN.policy("client\nremote x 1\n\(k)\n").scripts.count == 1, "needs approval: \(k)")
    }
    let cf = NSTemporaryDirectory() + "ovpncheck-\(UUID().uuidString.prefix(6)).ovpn"
    try! "client\nremote x 1\nstatus /tmp/s\n".write(toFile: cf, atomically: true, encoding: .utf8)
    check(OpenVPN.checkMain([cf]) == 2, "ovpncheck refuses")
    try! "client\nremote x 1\nup /x\n".write(toFile: cf, atomically: true, encoding: .utf8)
    check(OpenVPN.checkMain([cf]) == 3, "ovpncheck: allowed, own up/down")
    try? FileManager.default.removeItem(atPath: cf)
    check(Credentials.account(forConfig: "client\nremote A.example 1194\nproto udp\n") == Credentials.account(forConfig: "proto udp\n# renamed\nremote a.example 1194\nclient\n")
          && Credentials.account(forConfig: "remote a.example 1194\n") != Credentials.account(forConfig: "remote b.example 1194\n"),
          "logins keyed by server identity, not by name or layout")

    print("openvpn: process identity")
    let fakeRun = NSTemporaryDirectory() + "ovpnpid-\(UUID().uuidString.prefix(6))"
    try! FileManager.default.createDirectory(atPath: fakeRun, withIntermediateDirectories: true)
    let sleeper = Process(); sleeper.executableURL = URL(fileURLWithPath: "/bin/sleep"); sleeper.arguments = ["30"]
    try! sleeper.run()
    let pidFile = fakeRun + "/x.pid"
    try! "\(sleeper.processIdentifier)\n".write(toFile: pidFile, atomically: true, encoding: .utf8)
    let probe = Process(); probe.executableURL = URL(fileURLWithPath: "/bin/bash")
    probe.arguments = ["-c", OpenVPN.pidCheck + "\novpn_pid \"$1\"", "probe", pidFile]
    probe.standardOutput = FileHandle.nullDevice; try! probe.run(); probe.waitUntilExit()
    check(probe.terminationStatus != 0, "root scripts won't signal a live process that isn't this tunnel's openvpn")
    sleeper.terminate()
    try? FileManager.default.removeItem(atPath: fakeRun)
    check(!OpenVPN.isRunning("wgnope\(Int.random(in: 100...999))"), "no pid file: not running")

    print("openvpn: launch scripts")
    func syntaxOK(_ text: String) -> Bool {
        let f = NSTemporaryDirectory() + "ovpnsyn-\(UUID().uuidString.prefix(6)).sh"
        try! text.write(toFile: f, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(atPath: f) }
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/bash"); p.arguments = ["-n", f]
        try! p.run(); p.waitUntilExit(); return p.terminationStatus == 0
    }
    check(syntaxOK(OpenVPN.launchScript) && syntaxOK(OpenVPN.dnsScript()) && syntaxOK(OpenVPN.stopScript) && syntaxOK(OpenVPN.stopCommand(name: "x", signal: "KILL"))
          && syntaxOK(OpenVPN.launchCommand(name: "office", config: "/x y/o.ovpn", user: "me", openvpn: "/opt/homebrew/sbin/openvpn", ownScripts: false)), "launch and DNS scripts parse")
    let lp = Process(); lp.executableURL = URL(fileURLWithPath: "/bin/bash"); lp.arguments = ["-c", OpenVPN.launchScript, "launch", "../x", "me", "/c", "/bin/echo", ""]
    lp.standardError = FileHandle.nullDevice; try! lp.run(); lp.waitUntilExit()
    check(lp.terminationStatus == 2, "launch script rejects bad tunnel names")
    check(OpenVPN.launchScript.contains("umask 077") && OpenVPN.launchScript.contains("chmod 600 \"$LOG\""), "daemon log is private")
    let sp = Process(); sp.executableURL = URL(fileURLWithPath: "/bin/bash"); sp.arguments = ["-c", OpenVPN.stopScript, "stop", "x", "HUP"]
    sp.standardError = FileHandle.nullDevice; try! sp.run(); sp.waitUntilExit()
    check(sp.terminationStatus == 2, "stop script only sends TERM or KILL")
}
