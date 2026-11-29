import AppKit

// WireGuard core, run as root by the app/helper: `WGToggle wgcore up|down|status|monitor`.
if CommandLine.arguments.count > 1 && CommandLine.arguments[1] == "wgcore" {
    exit(WGCore.main(Array(CommandLine.arguments.dropFirst(2))))
}
// OpenVPN option policy check, run by the helper on root-owned configs: `WGToggle ovpncheck CONFIG`.
if CommandLine.arguments.count > 1 && CommandLine.arguments[1] == "ovpncheck" {
    exit(OpenVPN.checkMain(Array(CommandLine.arguments.dropFirst(2))))
}
if CommandLine.arguments.count > 1 && CommandLine.arguments[1] == "bottles" {
    exit(Bottles.main(Array(CommandLine.arguments.dropFirst(2))))
}
if CommandLine.arguments.count > 1 && CommandLine.arguments[1] == "ovpnidentity" {
    exit(Credentials.identityMain(Array(CommandLine.arguments.dropFirst(2))))
}
// Command line: `WGToggle cli <command>` (the `wgtoggle` wrapper) or `WGToggle --diagnose`.
if let i = CommandLine.arguments.firstIndex(of: "cli") {
    exit(CLI.run(Array(CommandLine.arguments[(i + 1)...])))
}
if CommandLine.arguments.contains("--diagnose") {
    if CommandLine.arguments.contains("--print-installer") {   // only the script, nothing else
        // same as the app: only configs not already in the root-owned dir are moved
        print(Helper.installer(user: NSUserName(), moveFrom: listTunnels().map(\.path).filter { !$0.hasPrefix(Helper.configDir + "/") && !$0.hasPrefix(OpenVPN.rootConfigDir + "/") }))
        exit(0)
    }
    exit(CLI.run(["diagnose"]))
}

MainActor.assumeIsolated {   // top-level code runs on the main thread
    let app = NSApplication.shared
    let delegate = AppDelegate()
    app.delegate = delegate
    app.setActivationPolicy(.accessory)
    app.run()
}
