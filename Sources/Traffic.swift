import Charts
import Foundation
import SwiftUI

// MARK: - Traffic history per tunnel
//
// Daily totals per tunnel, built from the counters the app already samples every few seconds (nothing extra is
// asked of the tunnels). Counters restart at 0 when a tunnel reconnects: a sample lower than the previous one
// counts from zero. A tunnel that was already up when the app started is only measured from then on.
// Kept for 90 days in ~/Library/Application Support/WGToggle/traffic.json (0600).

struct TrafficStore: Codable, Equatable {
    struct Day: Codable, Equatable { var rx: UInt64 = 0; var tx: UInt64 = 0 }
    var days: [String: [String: Day]] = [:]   // tunnel → "yyyy-MM-dd" (local) → totals
    var last: [String: [UInt64]] = [:]         // tunnel → last counters seen (rx, tx)

    static func dayKey(_ d: Date) -> String {
        let c = Calendar.current.dateComponents([.year, .month, .day], from: d)
        return String(format: "%04d-%02d-%02d", c.year ?? 0, c.month ?? 0, c.day ?? 0)
    }

    /// One sample. `countFromZero`: the tunnel came up while we were watching, so its counters started at 0
    /// (otherwise the first sample is only a baseline).
    mutating func add(_ name: String, rx: UInt64, tx: UInt64, at date: Date, countFromZero: Bool) {
        let prev = last[name]
        last[name] = [rx, tx]
        let base: (UInt64, UInt64)
        if let p = prev, p.count == 2 { base = (rx >= p[0] ? p[0] : 0, tx >= p[1] ? p[1] : 0) }
        else if countFromZero { base = (0, 0) }
        else { return }
        let (drx, dtx) = (rx - base.0, tx - base.1)
        guard drx > 0 || dtx > 0 else { return }
        var d = days[name] ?? [:]
        var day = d[Self.dayKey(date)] ?? Day()
        day.rx += drx; day.tx += dtx
        d[Self.dayKey(date)] = day
        days[name] = d
    }

    /// The tunnel went down: its next counters start at 0.
    mutating func wentDown(_ name: String) { last[name] = [0, 0] }

    mutating func prune(keepDays: Int = 90, now: Date = Date()) {
        guard let cutoff = Calendar.current.date(byAdding: .day, value: -keepDays, to: now).map(Self.dayKey) else { return }
        for (t, d) in days { days[t] = d.filter { $0.key >= cutoff } }
        days = days.filter { !$0.value.isEmpty }
    }

    /// Last `n` days (oldest first, days without traffic included as 0).
    func series(_ name: String, days n: Int, now: Date = Date()) -> [(day: String, date: Date, rx: UInt64, tx: UInt64)] {
        (0..<n).reversed().compactMap { back in
            Calendar.current.date(byAdding: .day, value: -back, to: Calendar.current.startOfDay(for: now))
        }.map { d in let k = Self.dayKey(d), v = days[name]?[k] ?? Day(); return (k, d, v.rx, v.tx) }
    }

    func total(_ name: String, days n: Int, now: Date = Date()) -> (rx: UInt64, tx: UInt64) {
        series(name, days: n, now: now).reduce((0, 0)) { ($0.0 + $1.rx, $0.1 + $1.tx) }
    }
}

final class TrafficHistory: @unchecked Sendable {
    static let shared = TrafficHistory()
    static var file: URL {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("WGToggle")
        return dir.appendingPathComponent(demoMode ? "traffic-demo.json" : "traffic.json")
    }

    private let lock = NSLock()
    private var store: TrafficStore
    private var seenDown = Set<String>()   // tunnels seen down since launch: their counters start at 0
    private var dirty = false, lastSave = Date.distantPast

    private init() { store = Self.load() }

    static func load() -> TrafficStore {
        (try? Data(contentsOf: file)).flatMap { try? JSONDecoder().decode(TrafficStore.self, from: $0) } ?? TrafficStore()
    }

    var snapshot: TrafficStore { lock.lock(); defer { lock.unlock() }; return store }

    /// Called with every stats sample (off the main thread).
    func record(up: [String: (rx: UInt64, tx: UInt64)], down: [String], at date: Date = Date()) {
        lock.lock()
        for n in down where store.last[n] != [0, 0] || !seenDown.contains(n) { store.wentDown(n); seenDown.insert(n); dirty = true }
        for (n, c) in up {
            store.add(n, rx: c.rx, tx: c.tx, at: date, countFromZero: seenDown.contains(n))
            dirty = true
        }
        let save = dirty && date.timeIntervalSince(lastSave) > 60
        if save { store.prune(); dirty = false; lastSave = date }
        let copy = store
        lock.unlock()
        if save { Self.write(copy) }
    }

    func flush() {
        lock.lock(); let copy = store; dirty = false; lock.unlock()
        Self.write(copy)
    }

    static func write(_ s: TrafficStore) {
        let dir = file.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        guard let d = try? JSONEncoder().encode(s) else { return }
        let tmp = dir.appendingPathComponent(".traffic.\(UUID().uuidString).tmp")
        guard FileManager.default.createFile(atPath: tmp.path, contents: d, attributes: [.posixPermissions: 0o600]) else { return }
        if rename(tmp.path, file.path) != 0 { try? FileManager.default.removeItem(at: tmp) }
    }

    /// Demo screenshots: a month of plausible traffic.
    static func demoStore(tunnels: [String]) -> TrafficStore {
        var s = TrafficStore()
        for (i, t) in tunnels.enumerated() {
            for back in 0..<30 {
                guard let d = Calendar.current.date(byAdding: .day, value: -back, to: Date()) else { continue }
                let weekday = Calendar.current.component(.weekday, from: d)
                let work = weekday != 1 && weekday != 7
                let rx = UInt64((work ? 900 : 120) + (back * 37 + i * 211) % 400) * 1_000_000 / UInt64(i + 1)
                s.days[t, default: [:]][TrafficStore.dayKey(d)] = .init(rx: rx, tx: rx / 6)
            }
        }
        return s
    }
}

// MARK: Window

struct TrafficView: View {
    let store: TrafficStore
    @State private var tunnel: String = ""
    @State private var range = 30

    var names: [String] { store.days.keys.sorted() }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if names.isEmpty {
                Text("No traffic recorded yet. Totals appear here while tunnels are up.").foregroundStyle(.secondary)
                Spacer()
            } else {
                HStack {
                    Picker("Tunnel", selection: $tunnel) { ForEach(names, id: \.self) { Text($0).tag($0) } }.frame(maxWidth: 260)
                    Picker("", selection: $range) { Text("7 days").tag(7); Text("30 days").tag(30); Text("90 days").tag(90) }
                        .pickerStyle(.segmented).frame(maxWidth: 240)
                }
                let today = store.total(tunnel, days: 1), period = store.total(tunnel, days: range)
                HStack(spacing: 24) {
                    stat("Today", today)
                    stat("Last \(range) days", period)
                }
                Chart {
                    ForEach(store.series(tunnel, days: range), id: \.day) { d in
                        BarMark(x: .value("Day", d.date, unit: .day), y: .value("MB", Double(d.rx) / 1_000_000)).foregroundStyle(by: .value("Direction", "Received"))
                        BarMark(x: .value("Day", d.date, unit: .day), y: .value("MB", Double(d.tx) / 1_000_000)).foregroundStyle(by: .value("Direction", "Sent"))
                    }
                }
                .chartXAxis {
                    AxisMarks(values: .stride(by: .day, count: max(1, range / 6))) { _ in
                        AxisGridLine(); AxisValueLabel(format: .dateTime.month(.abbreviated).day())
                    }
                }
                .chartYAxisLabel("MB")
            }
        }
        .padding(16)
        .frame(minWidth: 560, minHeight: 360)
        .onAppear { if tunnel.isEmpty { tunnel = names.first ?? "" } }
    }

    func stat(_ title: String, _ v: (rx: UInt64, tx: UInt64)) -> some View {
        VStack(alignment: .leading) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text("↓ \(formatBytes(v.rx))   ↑ \(formatBytes(v.tx))").font(.title3.monospacedDigit())
        }
    }
}

@MainActor
enum TrafficWindow {
    private static var window: NSWindow?
    static func show() {
        let store = demoMode ? TrafficHistory.demoStore(tunnels: ["dev", "prod", "office"]) : TrafficHistory.shared.snapshot
        window?.close()
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 640, height: 420),
                         styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        w.title = "Traffic History"
        w.contentViewController = NSHostingController(rootView: TrafficView(store: store))
        w.isReleasedWhenClosed = false
        w.setFrameAutosaveName("TrafficHistory")
        if !w.setFrameUsingName("TrafficHistory") { w.center() }
        window = w
        NSApp.activate(ignoringOtherApps: true)
        w.makeKeyAndOrderFront(nil)
    }
}
