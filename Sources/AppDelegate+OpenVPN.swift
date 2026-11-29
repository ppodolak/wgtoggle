import AppKit

/// Login dialogs for OpenVPN: username/password (+ OTP for static challenges), private-key passphrase,
/// and server-driven challenges. Shown on the main thread while the connect runs in the background.
extension AppDelegate {
    /// Stops an OpenVPN login that's waiting on the server (the connect gives up within a second).
    @objc func cancelOVPNLogin(_ sender: NSMenuItem) {
        guard let path = sender.representedObject as? String else { return }
        OVPNSession.existing(path)?.cancel()
    }

    func ovpnAsker() -> OVPNAsker {
        { prompt in
            var answer: OVPNAnswer?
            DispatchQueue.main.sync { MainActor.assumeIsolated { answer = self.ovpnPrompt(prompt) } }
            return answer
        }
    }

    func ovpnPrompt(_ prompt: OVPNPrompt) -> OVPNAnswer? {
        let a = NSAlert()
        let box = NSStackView()
        box.orientation = .vertical
        box.alignment = .leading
        box.spacing = 6
        func field(_ placeholder: String, secure: Bool, value: String = "") -> NSTextField {
            let f: NSTextField = secure ? NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 280, height: 24))
                                        : NSTextField(frame: NSRect(x: 0, y: 0, width: 280, height: 24))
            f.placeholderString = placeholder
            f.stringValue = value
            f.widthAnchor.constraint(equalToConstant: 280).isActive = true
            box.addArrangedSubview(f)
            return f
        }
        var user: NSTextField?, pass: NSTextField?, otp: NSTextField?, remember: NSButton?
        switch prompt {
        case let .login(tunnel, challenge, echo, retry):
            a.messageText = retry ? "\(tunnel): login failed, try again" : "Log in to \(tunnel)"
            a.informativeText = challenge.map { "\($0)" } ?? "OpenVPN username and password."
            let stored = (Credentials.known.get()?[tunnel]).flatMap(Credentials.load)
            user = field("Username", secure: false, value: stored?.username ?? "")
            pass = field("Password", secure: true, value: retry ? "" : (stored?.password ?? ""))
            if let challenge { otp = field(challenge.isEmpty ? "One-time code" : challenge, secure: !echo) }
            remember = NSButton(checkboxWithTitle: challenge == nil ? "Remember in Keychain" : "Remember username and password in Keychain",
                                target: nil, action: nil)
            remember?.state = stored == nil ? .off : .on
            box.addArrangedSubview(remember!)
        case let .keyPassphrase(tunnel, retry):
            a.messageText = retry ? "\(tunnel): wrong passphrase, try again" : "Private key passphrase for \(tunnel)"
            a.informativeText = "The client key in this config is encrypted."
            pass = field("Passphrase", secure: true)
            remember = NSButton(checkboxWithTitle: "Remember in Keychain", target: nil, action: nil)
            box.addArrangedSubview(remember!)
        case let .dynamicChallenge(tunnel, text, echo):
            a.messageText = "\(tunnel) asks for a second factor"
            a.informativeText = text
            otp = field("Response", secure: !echo)
        }
        box.frame = NSRect(x: 0, y: 0, width: 280, height: CGFloat(box.arrangedSubviews.count) * 30)
        a.accessoryView = box
        a.addButton(withTitle: "Connect")
        a.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        a.window.initialFirstResponder = (user?.stringValue.isEmpty == false ? (pass?.stringValue.isEmpty == false ? otp : pass) : user) ?? pass ?? otp
        guard a.runModal() == .alertFirstButtonReturn else { return nil }
        return OVPNAnswer(username: user?.stringValue ?? "", password: pass?.stringValue ?? "",
                          response: otp?.stringValue ?? "", remember: remember?.state == .on)
    }
}
