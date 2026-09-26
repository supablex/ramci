import Carbon
import Cocoa
import IOKit.pwr_mgt
import ServiceManagement
import UniformTypeIdentifiers
import UserNotifications

let selfBundleID = "com.gurayyilmaz.ramci"
let MB: UInt64 = 1_048_576

func formatBytes(_ bytes: UInt64) -> String {
    let value = Double(bytes)
    let text = value >= 1_073_741_824 ? String(format: "%.1f GB", value / 1_073_741_824)
                                      : String(format: "%.0f MB", value / Double(MB))
    return text.replacingOccurrences(of: ".", with: ",")
}

func formatAgo(_ seconds: TimeInterval) -> String {
    let minutes = Int(seconds / 60)
    if minutes < 1 { return "az önce" }
    if minutes < 60 { return "\(minutes) dk önce" }
    let hours = minutes / 60, rest = minutes % 60
    return rest == 0 || hours >= 5 ? "\(hours) sa önce" : "\(hours) sa \(rest) dk önce"
}

// MARK: - Ayarlar

enum Prefs {
    private static let defaults = UserDefaults.standard
    static let alwaysProtected: Set<String> = ["com.apple.finder", selfBundleID, "com.apple.loginwindow", "com.apple.dock"]
    static let defaultWhitelist = [
        "com.microsoft.VSCode", "com.brave.Browser", "com.apple.Terminal", "com.microsoft.Outlook",
        "net.whatsapp.WhatsApp", "com.apple.MobileSMS", "com.openai.codex", "local.belgebul.desktop",
        "local.notchai.personal", "com.gurayyilmaz.tercuman", "com.gurayyilmaz.oversetter",
        "com.gurayyilmaz.bulucu", "com.gurayyilmaz.gezgin",
    ]
    static let idleChoices = [15, 30, 60, 120]
    static let minMBChoices = [100, 300, 500, 1024]

    static func register() {
        defaults.register(defaults: ["notify": true, "autoQuit": false, "idleMinutes": 30, "minMB": 300,
                                     "whitelist": defaultWhitelist])
    }

    static var notify: Bool {
        get { defaults.bool(forKey: "notify") }
        set { defaults.set(newValue, forKey: "notify") }
    }
    static var autoQuit: Bool {
        get { defaults.bool(forKey: "autoQuit") }
        set { defaults.set(newValue, forKey: "autoQuit") }
    }
    static var idleMinutes: Int {
        get { defaults.integer(forKey: "idleMinutes") }
        set { defaults.set(newValue, forKey: "idleMinutes") }
    }
    static var minMB: Int {
        get { defaults.integer(forKey: "minMB") }
        set { defaults.set(newValue, forKey: "minMB") }
    }
    static var whitelist: [String] {
        get { defaults.stringArray(forKey: "whitelist") ?? [] }
        set { defaults.set(newValue, forKey: "whitelist") }
    }

    static func isWhitelisted(_ id: String?) -> Bool { id.map(whitelist.contains) ?? false }
    static func isProtected(_ id: String?) -> Bool { id.map(alwaysProtected.contains) ?? false }
}

// MARK: - Sistem belleği

enum Pressure: Int32 {
    case normal = 1, warning = 2, critical = 4

    var title: String {
        switch self {
        case .normal: "Normal"
        case .warning: "Yüksek"
        case .critical: "Kritik"
        }
    }

    var color: NSColor {
        switch self {
        case .normal: .systemGreen
        case .warning: .systemYellow
        case .critical: .systemRed
        }
    }
}

/// Activity Monitor ile aynı formüller.
struct SystemMemory {
    var total = ProcessInfo.processInfo.physicalMemory
    var app: UInt64 = 0
    var wired: UInt64 = 0
    var compressed: UInt64 = 0
    var cached: UInt64 = 0
    var swapUsed: UInt64 = 0
    var pressure = Pressure.normal
    var used: UInt64 { app + wired + compressed }

    private static let host = mach_host_self()

    static func read() -> SystemMemory {
        var memory = SystemMemory()
        var info = vm_statistics64()
        var count = mach_msg_type_number_t(MemoryLayout<vm_statistics64_data_t>.stride / MemoryLayout<integer_t>.stride)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { host_statistics64(host, HOST_VM_INFO64, $0, &count) }
        }
        if result == KERN_SUCCESS {
            let page = UInt64(vm_kernel_page_size)
            let anonymous = UInt64(info.internal_page_count), purgeable = UInt64(info.purgeable_count)
            memory.app = (anonymous - min(anonymous, purgeable)) * page
            memory.wired = UInt64(info.wire_count) * page
            memory.compressed = UInt64(info.compressor_page_count) * page
            memory.cached = (UInt64(info.external_page_count) + purgeable) * page
        }
        var swap = xsw_usage()
        var swapSize = MemoryLayout<xsw_usage>.size
        if sysctlbyname("vm.swapusage", &swap, &swapSize, nil, 0) == 0 { memory.swapUsed = swap.xsu_used }
        var level: Int32 = 1
        var levelSize = MemoryLayout<Int32>.size
        if sysctlbyname("kern.memorystatus_vm_pressure_level", &level, &levelSize, nil, 0) == 0 {
            memory.pressure = Pressure(rawValue: level) ?? .normal
        }
        return memory
    }
}

// MARK: - Uygulama başına bellek

struct AppUsage {
    let pid: pid_t
    var name: String
    var footprint: UInt64
    var processCount: Int
    var app: NSRunningApplication?
}

enum Processes {
    private typealias ResponsibleFn = @convention(c) (pid_t) -> pid_t
    // Yardımcı işlemleri (Brave Helper, WebContent...) sahibi uygulamaya bağlar; Activity Monitor da bunu kullanır.
    private static let responsible: ResponsibleFn? =
        dlsym(UnsafeMutableRawPointer(bitPattern: -2), "responsibility_get_pid_responsible_for_pid")
            .map { unsafeBitCast($0, to: ResponsibleFn.self) }

    static func responsiblePID(_ pid: pid_t) -> pid_t {
        guard let responsible else { return pid }
        let owner = responsible(pid)
        return owner > 0 ? owner : pid
    }

    /// Activity Monitor'daki "Bellek" sütunu.
    static func footprint(_ pid: pid_t) -> UInt64? {
        var info = rusage_info_v4()
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) { proc_pid_rusage(pid, RUSAGE_INFO_V4, $0) }
        }
        return result == 0 ? info.ri_phys_footprint : nil
    }

    static func name(_ pid: pid_t) -> String {
        var buffer = [CChar](repeating: 0, count: 256)
        proc_name(pid, &buffer, UInt32(buffer.count))
        let name = String(cString: buffer)
        return name.isEmpty ? "pid \(pid)" : name
    }

    static func allPIDs() -> [pid_t] {
        let count = proc_listallpids(nil, 0)
        guard count > 0 else { return [] }
        var pids = [pid_t](repeating: 0, count: Int(count) + 32)
        let got = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size))
        return pids.prefix(Int(max(got, 0))).filter { $0 > 0 }
    }

    static func scan() -> [AppUsage] {
        let running = Dictionary(NSWorkspace.shared.runningApplications.map { ($0.processIdentifier, $0) },
                                 uniquingKeysWith: { first, _ in first })
        var groups: [pid_t: AppUsage] = [:]
        for pid in allPIDs() {
            guard let bytes = footprint(pid) else { continue }
            let owner = responsiblePID(pid)
            if groups[owner] == nil {
                let app = running[owner]
                groups[owner] = AppUsage(pid: owner, name: app?.localizedName ?? name(owner), footprint: 0, processCount: 0, app: app)
            }
            groups[owner]!.footprint += bytes
            groups[owner]!.processCount += 1
        }
        return groups.values.sorted { $0.footprint > $1.footprint }
    }
}

/// Ses/video çalan, indiren, arama yapan uygulamalar uykuyu engelleyen bir "assertion" tutar.
enum Busy {
    private static let types: Set<String> = [
        "PreventUserIdleSystemSleep", "PreventUserIdleDisplaySleep", "NoIdleSleepAssertion",
        "NoDisplaySleepAssertion", "PreventSystemSleep",
    ]

    static func pids() -> Set<pid_t> {
        var dict: Unmanaged<CFDictionary>?
        guard IOPMCopyAssertionsByProcess(&dict) == kIOReturnSuccess,
              let map = dict?.takeRetainedValue() as? [NSNumber: [[String: Any]]] else { return [] }
        var result = Set<pid_t>()
        for (pid, assertions) in map {
            for assertion in assertions where types.contains(assertion["AssertType"] as? String ?? "") {
                let target = (assertion["AssertionOnBehalfOfPID"] as? NSNumber)?.int32Value ?? pid.int32Value
                result.insert(Processes.responsiblePID(target))
            }
        }
        return result
    }
}

// MARK: - İzleyici

final class Monitor {
    private(set) var system = SystemMemory.read()
    private(set) var apps: [AppUsage] = []
    private(set) var busy: Set<pid_t> = []
    private(set) var leaks: [pid_t: String] = [:]
    var onUpdate: (() -> Void)?

    private let started = Date()
    private var lastUsed: [pid_t: Date] = [:]
    private var history: [pid_t: [(date: Date, bytes: UInt64)]] = [:]
    private var lastScan = Date.distantPast
    private var lastHistory = Date.distantPast
    private var elevatedSince: Date?
    private var lastSuggestion = Date.distantPast
    private var suggested: [pid_t: Date] = [:]
    private var leakNotified: [pid_t: Date] = [:]
    private var autoQuits: [Date] = []
    private var autoTried: Set<pid_t> = []
    private var detailed = false
    private var timer: Timer?
    private var pressureSource: DispatchSourceMemoryPressure?

    func start() {
        let center = NSWorkspace.shared.notificationCenter
        for name in [NSWorkspace.didActivateApplicationNotification, NSWorkspace.didDeactivateApplicationNotification] {
            center.addObserver(forName: name, object: nil, queue: .main) { [weak self] note in
                if let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication {
                    self?.lastUsed[app.processIdentifier] = Date()
                }
            }
        }
        center.addObserver(forName: NSWorkspace.didTerminateApplicationNotification, object: nil, queue: .main) { [weak self] note in
            guard let self, let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication else { return }
            let pid = app.processIdentifier
            lastUsed[pid] = nil; history[pid] = nil; suggested[pid] = nil; leaks[pid] = nil; autoTried.remove(pid)
        }
        if let front = NSWorkspace.shared.frontmostApplication { lastUsed[front.processIdentifier] = Date() }

        let source = DispatchSource.makeMemoryPressureSource(eventMask: [.normal, .warning, .critical], queue: .main)
        source.setEventHandler { [weak self] in self?.tick() }
        source.resume()
        pressureSource = source
        schedule(every: 5)
        tick(forceScan: true)
    }

    /// Panel açıkken daha sık ve her seferinde işlem taraması yapar.
    func setDetailed(_ on: Bool) {
        detailed = on
        schedule(every: on ? 2 : 5)
        if on { tick(forceScan: true) }
    }

    private func schedule(every interval: TimeInterval) {
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: interval, repeats: true) { [weak self] _ in self?.tick() }
        timer?.tolerance = interval * 0.3
    }

    func tick(forceScan: Bool = false) {
        system = SystemMemory.read()
        let now = Date()
        let elevated = system.pressure != .normal
        if elevated { elevatedSince = elevatedSince ?? now } else { elevatedSince = nil }
        let scanAge = now.timeIntervalSince(lastScan)
        if forceScan || detailed || scanAge >= 60 || (elevated && scanAge >= 15) { scan(now) }
        if elevated { react(now) }
        onUpdate?()
    }

    private func scan(_ now: Date) {
        lastScan = now
        apps = Processes.scan()
        busy = Busy.pids()
        if now.timeIntervalSince(lastHistory) >= 55 {
            lastHistory = now
            recordHistory(now)
        }
    }

    // MARK: Boşta kalma

    func idleSeconds(_ usage: AppUsage, now: Date = Date()) -> TimeInterval? {
        guard let app = usage.app else { return nil }
        if app.isActive { return 0 }
        return now.timeIntervalSince(lastUsed[usage.pid] ?? max(started, app.launchDate ?? started))
    }

    /// RAMcı açılmadan önce başlamış ve o zamandan beri öne gelmemiş.
    func idleIsLowerBound(_ usage: AppUsage) -> Bool {
        lastUsed[usage.pid] == nil && (usage.app?.launchDate ?? .distantPast) <= started
    }

    func lastUsedText(_ usage: AppUsage) -> String? {
        guard let idle = idleSeconds(usage) else { return nil }
        guard idleIsLowerBound(usage) else { return formatAgo(idle) }
        return idle < 60 ? "yeni izleniyor" : "en az " + formatAgo(idle)
    }

    func candidates(ignoringIdle: Bool = false) -> [AppUsage] {
        let minBytes = UInt64(Prefs.minMB) * MB
        let idleLimit = TimeInterval(Prefs.idleMinutes * 60)
        return apps.filter { usage in
            guard let app = usage.app, app.activationPolicy == .regular, !app.isTerminated, !app.isActive,
                  !Prefs.isProtected(app.bundleIdentifier), !Prefs.isWhitelisted(app.bundleIdentifier),
                  !busy.contains(usage.pid), usage.footprint >= minBytes else { return false }
            return ignoringIdle || (idleSeconds(usage) ?? 0) >= idleLimit
        }
    }

    // MARK: Baskı yükselince

    private func react(_ now: Date) {
        guard let since = elevatedSince else { return }
        let elapsed = now.timeIntervalSince(since)
        if Prefs.autoQuit {
            autoQuits.removeAll { now.timeIntervalSince($0) > 600 }
            guard elapsed >= 60, autoQuits.count < 3,
                  now.timeIntervalSince(autoQuits.last ?? .distantPast) >= 30,
                  let target = candidates().first(where: { !autoTried.contains($0.pid) }),
                  let app = target.app else { return }
            autoQuits.append(now)
            autoTried.insert(target.pid)
            app.terminate()
            DispatchQueue.main.asyncAfter(deadline: .now() + 8) {
                if app.isTerminated {
                    Notifier.shared.post(title: "\(target.name) kapatıldı",
                                         body: "Bellek baskısı \(self.system.pressure.title.lowercased()) idi; \(formatBytes(target.footprint)) boşaldı.")
                } else {
                    Notifier.shared.post(title: "\(target.name) kapanmadı",
                                         body: "Kaydedilmemiş belge olabilir; uygulama onay bekliyor olabilir.")
                }
                self.tick(forceScan: true)
            }
        } else if Prefs.notify, elapsed >= 30, now.timeIntervalSince(lastSuggestion) >= 600 {
            guard let target = candidates().first(where: { now.timeIntervalSince(suggested[$0.pid] ?? .distantPast) >= 3600 }),
                  let app = target.app else { return }
            lastSuggestion = now
            suggested[target.pid] = now
            let idle = lastUsedText(target) ?? ""
            Notifier.shared.post(title: "Bellek baskısı \(system.pressure.title.lowercased())",
                                 body: "\(target.name) \(formatBytes(target.footprint)) kullanıyor, son kullanım \(idle). Kapatılsın mı?",
                                 app: app, category: Notifier.suggestCategory)
        }
    }

    // MARK: Sızıntı tespiti

    private func recordHistory(_ now: Date) {
        let alive = Set(apps.map(\.pid))
        history = history.filter { alive.contains($0.key) }
        leaks = leaks.filter { alive.contains($0.key) }
        for usage in apps where usage.footprint >= 100 * MB || history[usage.pid] != nil {
            var samples = history[usage.pid, default: []]
            samples.append((now, usage.footprint))
            samples.removeAll { now.timeIntervalSince($0.date) > 3600 }
            history[usage.pid] = samples
            checkLeak(usage, samples, now)
        }
    }

    private func checkLeak(_ usage: AppUsage, _ samples: [(date: Date, bytes: UInt64)], _ now: Date) {
        guard samples.count >= 20, let first = samples.first, now.timeIntervalSince(first.date) >= 1800 else {
            leaks[usage.pid] = nil
            return
        }
        let half = samples.count / 2
        let early = samples[..<half].map(\.bytes).min()!
        let lateMin = samples[half...].map(\.bytes).min()!
        let peak = samples.map(\.bytes).max()!
        let latest = samples.last!.bytes
        let growing = latest >= early * 2 && latest - early >= 1024 * MB
            && Double(latest) >= Double(peak) * 0.95 && Double(lateMin) >= Double(early) * 1.3
        guard growing else {
            leaks[usage.pid] = nil
            return
        }
        let minutes = Int(now.timeIntervalSince(first.date) / 60)
        leaks[usage.pid] = "sürekli büyüyor: \(formatBytes(early)) → \(formatBytes(latest)) (\(minutes) dk)"
        guard Prefs.notify, let app = usage.app,
              now.timeIntervalSince(leakNotified[usage.pid] ?? .distantPast) >= 6 * 3600 else { return }
        leakNotified[usage.pid] = now
        Notifier.shared.post(title: "\(usage.name) belleği sürekli büyütüyor",
                             body: "\(minutes) dakikada \(formatBytes(early)) → \(formatBytes(latest)). Yeniden başlatmak iyi olabilir.",
                             app: app, category: Notifier.leakCategory)
    }
}

// MARK: - Bildirimler

final class Notifier: NSObject, UNUserNotificationCenterDelegate {
    static let shared = Notifier()
    static let suggestCategory = "suggest"
    static let leakCategory = "leak"
    var openPanel: (() -> Void)?

    func setup() {
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        let quit = UNNotificationAction(identifier: "quit", title: "Kapat")
        let never = UNNotificationAction(identifier: "never", title: "Hiç önerme")
        center.setNotificationCategories([
            UNNotificationCategory(identifier: Self.suggestCategory, actions: [quit, never], intentIdentifiers: []),
            UNNotificationCategory(identifier: Self.leakCategory, actions: [quit], intentIdentifiers: []),
        ])
        center.requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    func post(title: String, body: String, app: NSRunningApplication? = nil, category: String? = nil) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        if let app {
            content.userInfo = ["pid": Int(app.processIdentifier), "bundle": app.bundleIdentifier ?? ""]
        }
        if let category { content.categoryIdentifier = category }
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .list])
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        let info = response.notification.request.content.userInfo
        let pid = pid_t(info["pid"] as? Int ?? 0)
        let bundle = info["bundle"] as? String ?? ""
        let action = response.actionIdentifier
        DispatchQueue.main.async {
            switch action {
            case "quit":
                // pid yeniden kullanılmış olabilir; aynı uygulama olduğundan emin ol.
                if let app = NSRunningApplication(processIdentifier: pid), app.bundleIdentifier == bundle { app.terminate() }
            case "never":
                if !bundle.isEmpty, !Prefs.whitelist.contains(bundle) { Prefs.whitelist.append(bundle) }
            case UNNotificationDefaultActionIdentifier:
                self.openPanel?()
            default:
                break
            }
        }
        completionHandler()
    }
}

// MARK: - Global kısayol (Carbon)

final class HotKey {
    private var ref: EventHotKeyRef?
    private var handler: EventHandlerRef?
    private let action: () -> Void

    init(keyCode: UInt32, modifiers: UInt32, action: @escaping () -> Void) {
        self.action = action
        var spec = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        InstallEventHandler(GetApplicationEventTarget(), { _, _, userData in
            guard let userData else { return noErr }
            Unmanaged<HotKey>.fromOpaque(userData).takeUnretainedValue().action()
            return noErr
        }, 1, &spec, Unmanaged.passUnretained(self).toOpaque(), &handler)
        let id = EventHotKeyID(signature: OSType(0x5241_4D43), id: 1)
        let status = RegisterEventHotKey(keyCode, modifiers, id, GetApplicationEventTarget(), 0, &ref)
        if status != noErr { NSLog("RAMcı: kısayol kaydedilemedi (\(status))") }
    }
}

// MARK: - Arayüz yardımcıları

final class ActionButton: NSButton {
    var handler: ((NSButton) -> Void)?

    convenience init(title: String, symbol: String? = nil, handler: @escaping (NSButton) -> Void) {
        self.init(title: title, target: nil, action: nil)
        self.handler = handler
        target = self
        action = #selector(fire)
        bezelStyle = .rounded
        controlSize = .small
        font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        if let symbol {
            image = NSImage(systemSymbolName: symbol, accessibilityDescription: title)
            imagePosition = .imageOnly
            isBordered = false
        }
        setContentCompressionResistancePriority(.required, for: .horizontal)
        setContentHuggingPriority(.required, for: .horizontal)
    }

    @objc private func fire() { handler?(self) }
}

final class ClosureMenuItem: NSMenuItem {
    var handler: (() -> Void)?

    convenience init(_ title: String, handler: @escaping () -> Void) {
        self.init(title: title, action: #selector(fire), keyEquivalent: "")
        self.handler = handler
        target = self
    }

    @objc private func fire() { handler?() }
}

func makeLabel(_ text: String, size: CGFloat = 12, weight: NSFont.Weight = .regular,
               color: NSColor = .labelColor, mono: Bool = false) -> NSTextField {
    let label = NSTextField(labelWithString: text)
    label.font = mono ? .monospacedDigitSystemFont(ofSize: size, weight: weight) : .systemFont(ofSize: size, weight: weight)
    label.textColor = color
    label.lineBreakMode = .byTruncatingTail
    label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
    return label
}

func makeWrappingLabel(_ text: String, width: CGFloat, size: CGFloat = 11) -> NSTextField {
    let label = NSTextField(wrappingLabelWithString: text)
    label.font = .systemFont(ofSize: size)
    label.textColor = .secondaryLabelColor
    label.preferredMaxLayoutWidth = width
    return label
}

func dot(_ color: NSColor, _ text: String, size: CGFloat = 11) -> NSTextField {
    let label = makeLabel("", size: size)
    let string = NSMutableAttributedString(string: "● ", attributes: [.foregroundColor: color, .font: NSFont.systemFont(ofSize: size)])
    string.append(NSAttributedString(string: text, attributes: [.foregroundColor: NSColor.labelColor,
                                                                .font: NSFont.monospacedDigitSystemFont(ofSize: size, weight: .regular)]))
    label.attributedStringValue = string
    return label
}

func appInfo(bundleID: String) -> (name: String, icon: NSImage?) {
    if let running = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).first {
        return (running.localizedName ?? bundleID, running.icon)
    }
    guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID) else { return (bundleID, nil) }
    let info = Bundle(url: url)?.infoDictionary
    let name = info?["CFBundleDisplayName"] as? String ?? info?["CFBundleName"] as? String
        ?? url.deletingPathExtension().lastPathComponent
    return (name, NSWorkspace.shared.icon(forFile: url.path))
}

final class MemoryBar: NSView {
    var segments: [(fraction: Double, color: NSColor)] = [] { didSet { needsDisplay = true } }

    override var intrinsicContentSize: NSSize { NSSize(width: NSView.noIntrinsicMetric, height: 10) }

    override func draw(_ dirtyRect: NSRect) {
        let path = NSBezierPath(roundedRect: bounds, xRadius: 5, yRadius: 5)
        NSColor.quaternaryLabelColor.setFill()
        path.fill()
        path.addClip()
        var x = bounds.minX
        for segment in segments {
            let width = bounds.width * min(max(segment.fraction, 0), 1)
            segment.color.setFill()
            NSRect(x: x, y: 0, width: width, height: bounds.height).fill()
            x += width
        }
    }
}

// MARK: - Panel

final class PanelController: NSViewController {
    private let monitor: Monitor
    private let stack = NSStackView()
    private let width: CGFloat = 380
    private let inset: CGFloat = 14
    var openSettings: (() -> Void)?

    init(monitor: Monitor) {
        self.monitor = monitor
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { fatalError() }

    override func loadView() {
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 8
        stack.edgeInsets = NSEdgeInsets(top: inset, left: inset, bottom: 12, right: inset)
        stack.translatesAutoresizingMaskIntoConstraints = false
        let root = NSView()
        root.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            stack.topAnchor.constraint(equalTo: root.topAnchor),
            stack.bottomAnchor.constraint(equalTo: root.bottomAnchor),
            root.widthAnchor.constraint(equalToConstant: width),
        ])
        view = root
    }

    private var contentWidth: CGFloat { width - 2 * inset }

    private func add(_ view: NSView, spacingAfter: CGFloat? = nil) {
        stack.addArrangedSubview(view)
        view.widthAnchor.constraint(equalToConstant: contentWidth).isActive = true
        if let spacingAfter { stack.setCustomSpacing(spacingAfter, after: view) }
    }

    private func hstack(_ views: [NSView], spacing: CGFloat = 8) -> NSStackView {
        let row = NSStackView(views: views)
        row.orientation = .horizontal
        row.alignment = .centerY
        row.spacing = spacing
        row.distribution = .fill
        return row
    }

    func reload() {
        _ = view
        stack.arrangedSubviews.forEach { $0.removeFromSuperview() }
        let system = monitor.system

        let pressure = dot(system.pressure.color, "Bellek baskısı: \(system.pressure.title)", size: 12)
        pressure.setContentCompressionResistancePriority(.required, for: .horizontal)
        let title = makeLabel("RAMcı", size: 15, weight: .semibold)
        add(hstack([title, NSView(), pressure]), spacingAfter: 10)

        let total = Double(system.total)
        let bar = MemoryBar()
        bar.segments = [(Double(system.app) / total, .systemBlue), (Double(system.wired) / total, .systemOrange),
                        (Double(system.compressed) / total, .systemPurple), (Double(system.cached) / total, .systemGray)]
        add(bar)
        let grid = NSGridView(views: [
            [dot(.systemBlue, "Uygulama \(formatBytes(system.app))"), dot(.systemOrange, "Kablolu \(formatBytes(system.wired))")],
            [dot(.systemPurple, "Sıkıştırılmış \(formatBytes(system.compressed))"), dot(.systemGray, "Önbellek \(formatBytes(system.cached))")],
        ])
        grid.rowSpacing = 3
        grid.columnSpacing = 16
        add(grid)
        add(makeLabel("Kullanılan \(formatBytes(system.used)) / \(formatBytes(system.total)) · Swap \(formatBytes(system.swapUsed))",
                      size: 11, color: .secondaryLabelColor, mono: true), spacingAfter: 12)

        add(separator(), spacingAfter: 10)
        let candidates = monitor.candidates()
        add(makeLabel("Öneriler", size: 12, weight: .semibold), spacingAfter: 2)
        let limit = Prefs.minMB >= 1024 ? "1 GB" : "\(Prefs.minMB) MB"
        var caption = "\(Prefs.idleMinutes) dk'dır kullanılmayan, \(limit) üstü uygulamalar."
        if !candidates.isEmpty, system.pressure == .normal { caption += " Baskı normal; kapatmak zorunlu değil." }
        add(makeWrappingLabel(caption, width: contentWidth))
        if candidates.isEmpty {
            add(makeLabel("Şu an kapatılması gereken bir uygulama yok.", size: 12, color: .secondaryLabelColor))
        } else {
            for usage in candidates.prefix(5) { add(row(usage, suggestion: true)) }
        }

        add(separator(), spacingAfter: 10)
        add(makeLabel("En çok bellek kullananlar", size: 12, weight: .semibold))
        for usage in monitor.apps.prefix(8) { add(row(usage, suggestion: false)) }

        add(separator(), spacingAfter: 8)
        let settings = ActionButton(title: "Ayarlar…") { [weak self] _ in self?.openSettings?() }
        let activity = ActionButton(title: "Etkinlik İzleyicisi") { _ in
            NSWorkspace.shared.openApplication(at: URL(fileURLWithPath: "/System/Applications/Utilities/Activity Monitor.app"),
                                               configuration: NSWorkspace.OpenConfiguration())
        }
        let quit = ActionButton(title: "Çık") { _ in NSApp.terminate(nil) }
        add(hstack([settings, activity, NSView(), quit]))

        view.layoutSubtreeIfNeeded()
        preferredContentSize = view.fittingSize
    }

    private func separator() -> NSBox {
        let box = NSBox()
        box.boxType = .separator
        return box
    }

    private func row(_ usage: AppUsage, suggestion: Bool) -> NSView {
        let icon = NSImageView(image: usage.app?.icon ?? NSImage(systemSymbolName: "gearshape", accessibilityDescription: nil)!)
        icon.imageScaling = .scaleProportionallyUpOrDown
        icon.widthAnchor.constraint(equalToConstant: 22).isActive = true
        icon.heightAnchor.constraint(equalToConstant: 22).isActive = true

        let detail = detailText(usage)
        let name = makeLabel(usage.name, size: 13, weight: .medium)
        let detailLabel = makeLabel(detail, size: 11, color: monitor.leaks[usage.pid] != nil ? .systemOrange : .secondaryLabelColor)
        detailLabel.toolTip = detail
        let texts = NSStackView(views: [name, detailLabel])
        texts.orientation = .vertical
        texts.alignment = .leading
        texts.spacing = 1
        texts.setContentHuggingPriority(.defaultLow, for: .horizontal)
        texts.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let memory = makeLabel(formatBytes(usage.footprint), size: 12, mono: true)
        memory.alignment = .right
        memory.setContentCompressionResistancePriority(.required, for: .horizontal)
        memory.setContentHuggingPriority(.required, for: .horizontal)

        let action: ActionButton
        if suggestion {
            action = ActionButton(title: "Kapat") { [weak self] _ in self?.quit(usage) }
        } else {
            action = ActionButton(title: "Seçenekler", symbol: "ellipsis.circle") { [weak self] button in
                self?.showMenu(for: usage, from: button)
            }
            action.isEnabled = usage.app != nil
        }
        return hstack([icon, texts, memory, action])
    }

    private func detailText(_ usage: AppUsage) -> String {
        var parts: [String] = []
        if let app = usage.app {
            if app.isActive {
                parts.append("şu an kullanılıyor")
            } else if let text = monitor.lastUsedText(usage) {
                parts.append(text)
            }
        } else {
            parts.append("arka plan işlemi")
        }
        if usage.processCount > 1 { parts.append("\(usage.processCount) işlem") }
        if monitor.busy.contains(usage.pid) { parts.append("♪ meşgul") }
        if Prefs.isWhitelisted(usage.app?.bundleIdentifier) { parts.append("★ beyaz liste") }
        if let leak = monitor.leaks[usage.pid] { parts.append("⚠ " + leak) }
        return parts.joined(separator: " · ")
    }

    private func showMenu(for usage: AppUsage, from button: NSButton) {
        guard let app = usage.app else { return }
        let menu = NSMenu()
        let quit = ClosureMenuItem("Kapat") { [weak self] in self?.quit(usage) }
        quit.isEnabled = !Prefs.isProtected(app.bundleIdentifier)
        menu.addItem(quit)
        if let id = app.bundleIdentifier, !Prefs.isProtected(id) {
            if Prefs.isWhitelisted(id) {
                menu.addItem(ClosureMenuItem("Beyaz listeden çıkar") { [weak self] in
                    Prefs.whitelist.removeAll { $0 == id }
                    self?.reload()
                })
            } else {
                menu.addItem(ClosureMenuItem("Beyaz listeye ekle") { [weak self] in
                    Prefs.whitelist.append(id)
                    self?.reload()
                })
            }
        }
        menu.popUp(positioning: nil, at: NSPoint(x: 0, y: button.bounds.height + 4), in: button)
    }

    private func quit(_ usage: AppUsage) {
        guard let app = usage.app, !Prefs.isProtected(app.bundleIdentifier) else { return }
        if monitor.busy.contains(usage.pid) {
            let alert = NSAlert()
            alert.messageText = "\(usage.name) şu an meşgul"
            alert.informativeText = "Ses/video çalıyor, indirme yapıyor ya da uykuyu engelliyor olabilir. Yine de kapatılsın mı?"
            alert.addButton(withTitle: "Kapat")
            alert.addButton(withTitle: "Vazgeç")
            guard alert.runModal() == .alertFirstButtonReturn else { return }
        }
        app.terminate()
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in self?.monitor.tick(forceScan: true) }
    }
}

// MARK: - Ayarlar penceresi

final class SettingsController: NSWindowController, NSTableViewDataSource, NSTableViewDelegate {
    private let notifyBox = NSButton(checkboxWithTitle: "Bellek baskısı yükselince bildirimle öner", target: nil, action: nil)
    private let autoBox = NSButton(checkboxWithTitle: "Otomatik kapat", target: nil, action: nil)
    private let loginBox = NSButton(checkboxWithTitle: "Girişte başlat", target: nil, action: nil)
    private let idlePopup = NSPopUpButton()
    private let minPopup = NSPopUpButton()
    private let table = NSTableView()
    private var ids: [String] = []
    var onChange: (() -> Void)?

    init() {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 460, height: 560),
                              styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.title = "RAMcı Ayarları"
        window.isReleasedWhenClosed = false
        super.init(window: window)
        build()
    }

    required init?(coder: NSCoder) { fatalError() }

    private func build() {
        let width: CGFloat = 420
        for box in [notifyBox, autoBox, loginBox] {
            box.target = self
            box.action = #selector(changed)
        }
        loginBox.action = #selector(toggleLogin)
        for minutes in Prefs.idleChoices {
            idlePopup.addItem(withTitle: minutes < 60 ? "\(minutes) dk" : "\(minutes / 60) saat")
            idlePopup.lastItem?.tag = minutes
        }
        for mb in Prefs.minMBChoices {
            minPopup.addItem(withTitle: mb >= 1024 ? "1 GB" : "\(mb) MB")
            minPopup.lastItem?.tag = mb
        }
        for popup in [idlePopup, minPopup] {
            popup.target = self
            popup.action = #selector(changed)
        }

        let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("app"))
        column.width = width - 20
        table.addTableColumn(column)
        table.headerView = nil
        table.rowHeight = 26
        table.allowsMultipleSelection = true
        table.dataSource = self
        table.delegate = self
        let scroll = NSScrollView()
        scroll.documentView = table
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        scroll.heightAnchor.constraint(equalToConstant: 200).isActive = true

        let addButton = ActionButton(title: "Ekle", symbol: "plus") { [weak self] button in self?.showAddMenu(from: button) }
        addButton.isBordered = true
        let removeButton = ActionButton(title: "Çıkar", symbol: "minus") { [weak self] _ in self?.removeSelected() }
        removeButton.isBordered = true
        let resetButton = ActionButton(title: "Varsayılanlara dön") { [weak self] _ in
            Prefs.whitelist = Prefs.defaultWhitelist
            self?.reloadList()
        }

        func row(_ title: String, _ control: NSView) -> NSStackView {
            let row = NSStackView(views: [makeLabel(title, size: 13), control])
            row.orientation = .horizontal
            row.spacing = 8
            return row
        }
        func heading(_ text: String) -> NSTextField { makeLabel(text, size: 13, weight: .semibold) }

        let buttons = NSStackView(views: [addButton, removeButton, NSView(), resetButton])
        buttons.orientation = .horizontal

        let stack = NSStackView(views: [
            heading("Davranış"),
            notifyBox,
            autoBox,
            makeWrappingLabel("Otomatik kapatma yalnızca bellek baskısı 1 dakikadan uzun süre yüksek kalırsa çalışır ve boştaki en büyük uygulamaya normal \"Çık\" komutu gönderir (10 dakikada en fazla 3). Kaydedilmemiş belge varsa uygulama kendisi sorar; zorla kapatma yapılmaz.", width: width),
            row("Boşta sayılma süresi:", idlePopup),
            row("En az bellek kullanımı:", minPopup),
            loginBox,
            heading("Beyaz liste"),
            makeWrappingLabel("Bu uygulamalar hiç önerilmez ve otomatik kapatılmaz. Finder ve RAMcı her zaman korunur; menü çubuğu/arka plan uygulamalarına zaten dokunulmaz.", width: width),
            scroll,
            buttons,
        ])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.edgeInsets = NSEdgeInsets(top: 20, left: 20, bottom: 20, right: 20)
        stack.setCustomSpacing(18, after: loginBox)
        for view in [scroll, buttons] { view.widthAnchor.constraint(equalToConstant: width).isActive = true }
        window?.contentView = stack
    }

    override func showWindow(_ sender: Any?) {
        notifyBox.state = Prefs.notify ? .on : .off
        autoBox.state = Prefs.autoQuit ? .on : .off
        loginBox.state = SMAppService.mainApp.status == .enabled ? .on : .off
        idlePopup.selectItem(withTag: Prefs.idleMinutes)
        minPopup.selectItem(withTag: Prefs.minMB)
        reloadList()
        if window?.isVisible == false { window?.center() }
        NSApp.activate()
        super.showWindow(sender)
        window?.makeKeyAndOrderFront(sender)
    }

    @objc private func changed() {
        Prefs.notify = notifyBox.state == .on
        Prefs.autoQuit = autoBox.state == .on
        Prefs.idleMinutes = idlePopup.selectedTag()
        Prefs.minMB = minPopup.selectedTag()
        onChange?()
    }

    @objc private func toggleLogin() {
        do {
            if loginBox.state == .on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            loginBox.state = SMAppService.mainApp.status == .enabled ? .on : .off
            NSAlert(error: error).runModal()
        }
    }

    private func reloadList() {
        ids = Prefs.whitelist.sorted { appInfo(bundleID: $0).name.localizedCaseInsensitiveCompare(appInfo(bundleID: $1).name) == .orderedAscending }
        table.reloadData()
        onChange?()
    }

    private func add(_ id: String) {
        guard !Prefs.whitelist.contains(id), !Prefs.isProtected(id) else { return }
        Prefs.whitelist.append(id)
        reloadList()
    }

    private func removeSelected() {
        let selected = Set(table.selectedRowIndexes.map { ids[$0] })
        guard !selected.isEmpty else { return }
        Prefs.whitelist.removeAll { selected.contains($0) }
        reloadList()
    }

    private func showAddMenu(from button: NSButton) {
        let menu = NSMenu()
        let running = NSWorkspace.shared.runningApplications
            .filter { $0.activationPolicy == .regular }
            .compactMap { app -> (String, NSRunningApplication)? in app.bundleIdentifier.map { ($0, app) } }
            .filter { !Prefs.whitelist.contains($0.0) && !Prefs.isProtected($0.0) }
            .sorted { ($0.1.localizedName ?? "").localizedCaseInsensitiveCompare($1.1.localizedName ?? "") == .orderedAscending }
        for (id, app) in running {
            let item = ClosureMenuItem(app.localizedName ?? id) { [weak self] in self?.add(id) }
            item.image = app.icon
            item.image?.size = NSSize(width: 16, height: 16)
            menu.addItem(item)
        }
        if !running.isEmpty { menu.addItem(.separator()) }
        menu.addItem(ClosureMenuItem("Başka bir uygulama seç…") { [weak self] in self?.chooseApp() })
        menu.popUp(positioning: nil, at: NSPoint(x: 0, y: button.bounds.height + 4), in: button)
    }

    private func chooseApp() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.application]
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.allowsMultipleSelection = true
        guard panel.runModal() == .OK else { return }
        for url in panel.urls {
            if let id = Bundle(url: url)?.bundleIdentifier { add(id) }
        }
    }

    func numberOfRows(in tableView: NSTableView) -> Int { ids.count }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        let id = ids[row]
        let info = appInfo(bundleID: id)
        let icon = NSImageView(image: info.icon ?? NSImage(systemSymbolName: "app", accessibilityDescription: nil)!)
        icon.widthAnchor.constraint(equalToConstant: 18).isActive = true
        icon.heightAnchor.constraint(equalToConstant: 18).isActive = true
        let name = makeLabel(info.name, size: 13)
        let bundle = makeLabel(id, size: 11, color: .tertiaryLabelColor)
        let cell = NSStackView(views: [icon, name, bundle])
        cell.orientation = .horizontal
        cell.spacing = 6
        cell.edgeInsets = NSEdgeInsets(top: 0, left: 4, bottom: 0, right: 4)
        return cell
    }
}

// MARK: - Menü çubuğu

final class StatusController: NSObject, NSPopoverDelegate {
    private let monitor: Monitor
    private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let popover = NSPopover()
    private let panel: PanelController
    private lazy var settings: SettingsController = {
        let controller = SettingsController()
        controller.onChange = { [weak self] in self?.update() }
        return controller
    }()
    private var shownPressure: Pressure?

    init(monitor: Monitor) {
        self.monitor = monitor
        panel = PanelController(monitor: monitor)
        super.init()
        item.button?.target = self
        item.button?.action = #selector(toggle)
        popover.behavior = .transient
        popover.contentViewController = panel
        popover.delegate = self
        panel.openSettings = { [weak self] in
            self?.popover.performClose(nil)
            self?.settings.showWindow(nil)
        }
        monitor.onUpdate = { [weak self] in self?.update() }
        update()
    }

    private func update() {
        let system = monitor.system
        if shownPressure != system.pressure {
            shownPressure = system.pressure
            var image = NSImage(systemSymbolName: "memorychip", accessibilityDescription: "RAMcı")!
            if system.pressure != .normal,
               let colored = image.withSymbolConfiguration(.init(paletteColors: [system.pressure.color])) {
                image = colored
                image.isTemplate = false
            } else {
                image.isTemplate = true
            }
            item.button?.image = image
        }
        item.button?.toolTip = "RAMcı — Bellek baskısı: \(system.pressure.title)\nKullanılan \(formatBytes(system.used)) / \(formatBytes(system.total)) · Swap \(formatBytes(system.swapUsed))"
        if popover.isShown { panel.reload() }
    }

    @objc func toggle() {
        popover.isShown ? popover.performClose(nil) : show()
    }

    func show() {
        guard let button = item.button, !popover.isShown else { return }
        NSApp.activate()
        panel.reload()
        if let window = button.window, let screen = window.screen, screen.frame.contains(window.frame),
           window.occlusionState.contains(.visible) {
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        } else {
            // Kalabalık menü çubuğunda simge çentiğin arkasında kalınca sağ üst köşeden aç.
            let mouse = NSEvent.mouseLocation
            let screen = NSScreen.screens.first { NSMouseInRect(mouse, $0.frame, false) } ?? NSScreen.main ?? NSScreen.screens[0]
            let visible = screen.visibleFrame
            anchor.setFrame(NSRect(x: visible.maxX - 220, y: visible.maxY - 2, width: 1, height: 1), display: false)
            anchor.orderFrontRegardless()
            popover.show(relativeTo: anchor.contentView!.bounds, of: anchor.contentView!, preferredEdge: .minY)
        }
        monitor.setDetailed(true)
    }

    private lazy var anchor: NSPanel = {
        let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 1, height: 1), styleMask: [.borderless, .nonactivatingPanel],
                            backing: .buffered, defer: true)
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.level = .statusBar
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
        panel.ignoresMouseEvents = true
        return panel
    }()

    func popoverDidClose(_ notification: Notification) {
        anchor.orderOut(nil)
        monitor.setDetailed(false)
    }
}

// MARK: - Uygulama

final class AppDelegate: NSObject, NSApplicationDelegate {
    private let monitor = Monitor()
    private var status: StatusController!
    private var hotKey: HotKey?

    func applicationDidFinishLaunching(_ notification: Notification) {
        Prefs.register()
        Notifier.shared.setup()
        status = StatusController(monitor: monitor)
        Notifier.shared.openPanel = { [weak self] in self?.status.show() }
        monitor.start()
        hotKey = HotKey(keyCode: UInt32(kVK_ANSI_4), modifiers: UInt32(optionKey)) { [weak self] in self?.status.toggle() }

        let defaults = UserDefaults.standard
        if !defaults.bool(forKey: "loginConfigured"), Bundle.main.bundlePath.hasPrefix("/Applications/") {
            defaults.set(true, forKey: "loginConfigured")
            try? SMAppService.mainApp.register()
        }
    }
}

/// `RAMci --dump`: arayüz olmadan ölçümleri yazdırır (doğrulama için).
func dump() {
    Prefs.register()
    let system = SystemMemory.read()
    print("Baskı \(system.pressure.title) | Kullanılan \(formatBytes(system.used)) / \(formatBytes(system.total)) | Uygulama \(formatBytes(system.app)) | Kablolu \(formatBytes(system.wired)) | Sıkıştırılmış \(formatBytes(system.compressed)) | Önbellek \(formatBytes(system.cached)) | Swap \(formatBytes(system.swapUsed))")
    let start = Date()
    let monitor = Monitor()
    monitor.tick(forceScan: true)
    print(String(format: "Tarama %.1f ms, %d grup", Date().timeIntervalSince(start) * 1000, monitor.apps.count))
    for usage in monitor.apps.prefix(20) {
        let flags = [monitor.busy.contains(usage.pid) ? "MEŞGUL" : nil,
                     Prefs.isWhitelisted(usage.app?.bundleIdentifier) ? "BEYAZ" : nil,
                     usage.app?.activationPolicy == .regular ? nil : "arka-plan"].compactMap { $0 }
        print(formatBytes(usage.footprint).padding(toLength: 9, withPad: " ", startingAt: 0),
              usage.name, "(pid \(usage.pid), \(usage.processCount) işlem, \(usage.app?.bundleIdentifier ?? "-"))", flags.joined(separator: " "))
    }
    print("Aday (boşta süresi hariç):", monitor.candidates(ignoringIdle: true).map { "\($0.name) \(formatBytes($0.footprint))" })
}

if CommandLine.arguments.contains("--dump") {
    dump()
    exit(0)
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
