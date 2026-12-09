import BackgroundTasks
import Intents
import Network
import Tauri
import TauriPluginDialog
import TauriPluginNotification
import UIKit
import UniformTypeIdentifiers
import WebKit

// Defined by `tauri::mobile_entry_point` in the Rust library. It runs
// UIApplicationMain and never returns.
@_silgen_name("start_app")
func start_app()

// Defined in the Rust library (background.rs): the number of running
// transfers and their combined bytes.
@_silgen_name("fileshare_background_progress")
func fileshare_background_progress(_ done: UnsafeMutablePointer<UInt64>?, _ total: UnsafeMutablePointer<UInt64>?) -> UInt32

// Defined in the Rust library (background.rs): 1 metered, 0 not, -1 unknown.
@_silgen_name("fileshare_set_network_metered")
func fileshare_set_network_metered(_ state: Int32)

// Defined in the Rust library (in_place.rs): hands Rust the picker below.
typealias PickDone = @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?) -> Void
typealias PickFiles = @convention(c) (Bool, UnsafeMutableRawPointer?, PickDone?) -> Void
@_silgen_name("fileshare_set_document_picker")
func fileshare_set_document_picker(_ picker: PickFiles)

/// Picks files to send where they are, without copying them into the app:
/// a 30 GB video is sent straight from Files. For each pick it starts the
/// security-scoped access iOS requires (kept until the app quits) and
/// returns a bookmark, which Rust keeps to take access again after a
/// restart (see `in_place.rs`).
enum DocumentPicker {
    /// What Rust waits on; answered exactly once.
    struct Reply: @unchecked Sendable {
        let ctx: UnsafeMutableRawPointer?
        let done: PickDone?

        func send(_ json: String?) {
            guard let done else { return }
            if let json {
                json.withCString { done(ctx, $0) }
            } else {
                done(ctx, nil)
            }
        }
    }

    static func install() {
        // Names are spelled out: a C function pointer may not capture `Self`.
        fileshare_set_document_picker { folder, ctx, done in
            let reply = DocumentPicker.Reply(ctx: ctx, done: done)
            DispatchQueue.main.async {
                MainActor.assumeIsolated { DocumentPicker.present(folder: folder, reply: reply) }
            }
        }
    }

    @MainActor
    static func present(folder: Bool, reply: Reply) {
        let scene = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first
        let window = scene?.windows.first(where: \.isKeyWindow) ?? scene?.windows.first
        guard var top = window?.rootViewController else {
            reply.send(nil)
            return
        }
        while let presented = top.presentedViewController { top = presented }
        let picker = UIDocumentPickerViewController(
            forOpeningContentTypes: folder ? [.folder] : [.item],
            asCopy: false
        )
        picker.allowsMultipleSelection = !folder
        let delegate = Delegate(reply: reply)
        picker.delegate = delegate
        picker.presentationController?.delegate = delegate
        Delegate.live.insert(delegate)
        top.present(picker, animated: true)
    }

    @MainActor
    final class Delegate: NSObject, UIDocumentPickerDelegate, UIAdaptivePresentationControllerDelegate {
        static var live = Set<Delegate>()
        let reply: Reply
        var answered = false

        init(reply: Reply) { self.reply = reply }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            finish(urls)
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            finish(nil)
        }

        func presentationControllerDidDismiss(_ presentationController: UIPresentationController) {
            finish(nil)
        }

        func finish(_ urls: [URL]?) {
            guard !answered else { return }
            answered = true
            Delegate.live.remove(self)
            guard let urls else {
                reply.send(nil)
                return
            }
            var picked: [[String: String]] = []
            for url in urls {
                // Kept for the life of the app; files inside the app's own
                // container need none and report false.
                _ = url.startAccessingSecurityScopedResource()
                let bookmark = (try? url.bookmarkData())?.base64EncodedString() ?? ""
                picked.append(["path": url.path, "bookmark": bookmark])
            }
            let data = (try? JSONSerialization.data(withJSONObject: picked)) ?? Data("[]".utf8)
            reply.send(String(decoding: data, as: UTF8.self))
        }
    }
}

/// Tells the daemon whether the network is metered (cellular, a personal
/// hotspot, Low Data Mode), so transfers can wait for Wi-Fi.
enum NetworkCost {
    static let monitor = NWPathMonitor()

    static func install() {
        monitor.pathUpdateHandler = { path in
            let state: Int32
            if path.status != .satisfied {
                state = -1
            } else {
                state = (path.isExpensive || path.isConstrained) ? 1 : 0
            }
            fileshare_set_network_metered(state)
        }
        monitor.start(queue: DispatchQueue(label: "io.fileshare.network-cost"))
    }
}

/// The App Group the share extension writes into. Read from Info.plist:
/// signing for a personal team registers the group under another id
/// (`group.XTL-<team>.io.fileshare.mobile`) and rewrites it there.
let appGroup = Bundle.main.object(forInfoDictionaryKey: "FileShareAppGroup") as? String
    ?? "group.io.fileshare.mobile"

func groupContainer() -> URL? {
    FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
}

/// Where the share extension stages shared files. The Rust side reads
/// `FILESHARE_SHARE_INBOX` and writes `share-targets.json` next to it.
enum ShareInbox {
    static func install() {
        guard let inbox = groupContainer()?.appendingPathComponent("Inbox", isDirectory: true) else { return }
        try? FileManager.default.createDirectory(at: inbox, withIntermediateDirectories: true)
        setenv("FILESHARE_SHARE_INBOX", inbox.path, 1)
    }
}

/// Offers recent contacts as direct-share suggestions in the share sheet by
/// donating a send-message interaction for each one.
enum ShareSuggestions {
    private struct Target: Decodable {
        let key: String
        let name: String
    }

    nonisolated(unsafe) static var donated: Data?

    static func donate() {
        guard let file = groupContainer()?.appendingPathComponent("share-targets.json"),
              let data = try? Data(contentsOf: file), data != donated,
              let targets = try? JSONDecoder().decode([Target].self, from: data)
        else { return }
        donated = data
        for t in targets {
            let person = INPerson(
                personHandle: INPersonHandle(value: t.key, type: .unknown),
                nameComponents: nil,
                displayName: t.name,
                image: nil,
                contactIdentifier: nil,
                customIdentifier: t.key
            )
            let intent = INSendMessageIntent(
                recipients: [person],
                outgoingMessageType: .outgoingMessageText,
                content: nil,
                speakableGroupName: INSpeakableString(spokenPhrase: t.name),
                conversationIdentifier: t.key,
                serviceName: nil,
                sender: nil,
                attachments: nil
            )
            let interaction = INInteraction(intent: intent, response: nil)
            interaction.direction = .outgoing
            interaction.donate(completion: nil)
        }
    }
}

/// iOS suspends an app soon after it leaves the screen, which would freeze a
/// transfer mid-way. While transfers run:
/// - on iOS 26 and later, a continued-processing task keeps them going with
///   their progress shown by the system, for as long as iOS allows;
/// - before that, the grace period iOS grants on leaving the app (about 30
///   seconds); transfers that need longer pause and resume on return.
enum BackgroundTime {
    /// iOS only runs task ids that start with the bundle id, which signing
    /// for a personal team changes (`XTL-<team>.io.fileshare.mobile`).
    static let taskPrefix = "\(Bundle.main.bundleIdentifier ?? "io.fileshare.mobile").transfer"

    // All state is touched on the main queue only.
    nonisolated(unsafe) static var grace: UIBackgroundTaskIdentifier = .invalid
    nonisolated(unsafe) static var continued: AnyObject?
    nonisolated(unsafe) static var requested = false
    nonisolated(unsafe) static var timer: Timer?
    nonisolated(unsafe) static var rate = Rate()

    /// Bytes per second, smoothed over the last few seconds so the speed and
    /// time left shown by the system don't jump around with every tick.
    struct Rate {
        var lastDone: UInt64 = 0
        var lastAt: Date?
        var bytesPerSecond: Double = 0

        mutating func sample(_ done: UInt64, at now: Date = Date()) {
            defer { lastDone = done; lastAt = now }
            // A transfer that finished or started changes the sum: start over.
            guard let then = lastAt, done >= lastDone else {
                bytesPerSecond = 0
                return
            }
            let dt = now.timeIntervalSince(then)
            guard dt > 0 else { return }
            let current = Double(done - lastDone) / dt
            bytesPerSecond = bytesPerSecond == 0 ? current : bytesPerSecond * 0.7 + current * 0.3
        }

        mutating func reset() { self = Rate() }
    }

    static func progress() -> (count: UInt32, done: UInt64, total: UInt64) {
        var done: UInt64 = 0
        var total: UInt64 = 0
        let n = fileshare_background_progress(&done, &total)
        return (n, done, total)
    }

    static func install() {
        let center = NotificationCenter.default
        center.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated {
                ShareSuggestions.donate()
                if progress().count > 0 && continued == nil { beginGrace() }
            }
        }
        center.addObserver(forName: UIApplication.willEnterForegroundNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { endGrace() }
        }
        center.addObserver(forName: UIApplication.didFinishLaunchingNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { startPolling() }
        }
    }

    @MainActor
    static func startPolling() {
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in
            MainActor.assumeIsolated { tick() }
        }
    }

    @MainActor
    static func tick() {
        let p = progress()
        if p.count == 0 {
            requested = false
            rate.reset()
            endGrace()
            finishContinued(success: true)
            return
        }
        // Transfers start from a tap (send or accept) with the app on screen,
        // which is when iOS lets us ask for continued processing.
        if !requested && UIApplication.shared.applicationState == .active {
            requested = true
            submitContinued()
        }
        rate.sample(p.done)
        updateContinued(p)
    }

    /// "2 transfers · 41.3 MB/s · 3 min left"
    static func summary(_ p: (count: UInt32, done: UInt64, total: UInt64)) -> String {
        var parts = [p.count == 1 ? "1 transfer" : "\(p.count) transfers"]
        let speed = rate.bytesPerSecond
        if speed >= 1 {
            parts.append(ByteCountFormatter.string(fromByteCount: Int64(speed), countStyle: .file) + "/s")
            let left = Double(p.total &- min(p.done, p.total)) / speed
            let format = DateComponentsFormatter()
            format.unitsStyle = .abbreviated
            format.maximumUnitCount = left >= 3600 ? 2 : 1
            format.allowedUnits = [.hour, .minute, .second]
            if left < 1 {
                parts.append("almost done")
            } else if let text = format.string(from: left) {
                parts.append("\(text) left")
            }
        }
        return parts.joined(separator: " · ")
    }

    @MainActor
    static func beginGrace() {
        endGrace()
        grace = UIApplication.shared.beginBackgroundTask(withName: "FileShare transfers") {
            MainActor.assumeIsolated { endGrace() }
        }
    }

    @MainActor
    static func endGrace() {
        guard grace != .invalid else { return }
        UIApplication.shared.endBackgroundTask(grace)
        grace = .invalid
    }

    // MARK: Continued processing (iOS 26+)

    /// Asks iOS to keep the transfers going after the app leaves the screen.
    /// A continued-processing task is registered when it is requested, under
    /// its own id (`<bundle id>.transfer.<UUID>`, matching the wildcard in
    /// Info.plist): iOS rejects registering the wildcard itself at launch
    /// ("not advertised in Info.plist"). Submitting without a registered
    /// handler is an assertion failure that kills the app, so a rejected
    /// registration submits nothing; the grace period still applies.
    @MainActor
    static func submitContinued() {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            let id = "\(taskPrefix).\(UUID().uuidString)"
            let accepted = BGTaskScheduler.shared.register(forTaskWithIdentifier: id, using: .main) { task in
                guard let cast = task as? BGContinuedProcessingTask else {
                    task.setTaskCompleted(success: false)
                    return
                }
                // Delivered on the main queue (`using: .main`) and only ever
                // touched there, so it never actually crosses threads.
                nonisolated(unsafe) let task = cast
                MainActor.assumeIsolated {
                    continued = task
                    task.expirationHandler = {
                        // iOS needs the time back: transfers pause and resume later.
                        DispatchQueue.main.async { continued = nil }
                    }
                    updateContinued(progress())
                }
            }
            guard accepted else { return }
            let request = BGContinuedProcessingTaskRequest(
                identifier: id,
                title: "Transferring files",
                subtitle: "FileShare keeps going in the background"
            )
            request.strategy = .fail
            // A refusal is not retried until these transfers end: iOS would
            // refuse every second the same way. The grace period still applies.
            try? BGTaskScheduler.shared.submit(request)
        }
        #endif
    }

    @MainActor
    static func updateContinued(_ p: (count: UInt32, done: UInt64, total: UInt64)) {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *), let task = continued as? BGContinuedProcessingTask {
            // Progress counts kilobytes so large transfers fit comfortably.
            task.progress.totalUnitCount = Int64(max(p.total / 1024, 1))
            task.progress.completedUnitCount = Int64(min(p.done, p.total) / 1024)
            task.updateTitle("Transferring files", subtitle: summary(p))
        }
        #endif
    }

    @MainActor
    static func finishContinued(success: Bool) {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *), let task = continued as? BGContinuedProcessingTask {
            task.setTaskCompleted(success: success)
        }
        #endif
        continued = nil
    }
}

/// WebKit draws the page in a separate process, which iOS may kill or freeze
/// while FileShare runs in the background (it keeps going for transfers).
/// Coming back then shows a black screen until the app is quit. So each time
/// the app returns to the foreground the page is asked whether it is still
/// drawn, and reloaded if it doesn't answer or has lost its content; the
/// transfers live in Rust and carry on regardless.
enum PageCheck {
    nonisolated(unsafe) static var returning = false

    static func install() {
        let center = NotificationCenter.default
        center.addObserver(forName: UIApplication.willEnterForegroundNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { returning = true }
        }
        // Only after a return from the background: at launch the page is
        // still loading and would look empty.
        center.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated {
                guard returning else { return }
                returning = false
                webViews().forEach(check)
            }
        }
    }

    @MainActor
    static func webViews() -> [WKWebView] {
        func find(_ view: UIView) -> [WKWebView] {
            if let web = view as? WKWebView { return [web] }
            return view.subviews.flatMap(find)
        }
        return UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .flatMap(find)
    }

    @MainActor
    static func check(_ web: WKWebView) {
        guard !web.isLoading else { return }
        var answered = false
        web.evaluateJavaScript("document.getElementById('app')?.childElementCount ?? 0") { result, error in
            MainActor.assumeIsolated {
                answered = true
                if let error {
                    reload(web, because: "the page didn't run: \(error.localizedDescription)")
                } else if (result as? NSNumber)?.intValue ?? 0 == 0 {
                    reload(web, because: "the page is empty")
                }
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
            MainActor.assumeIsolated {
                if !answered { reload(web, because: "the page didn't answer") }
            }
        }
    }

    @MainActor
    static func reload(_ web: WKWebView, because reason: String) {
        NSLog("FileShare: reloading the page, %@", reason)
        if web.url == nil, let url = URL(string: "tauri://localhost") {
            web.load(URLRequest(url: url))
        } else {
            web.reload()
        }
    }
}

@main
enum FileShareMain {
    static func main() {
        ShareInbox.install()
        DocumentPicker.install()
        NetworkCost.install()
        BackgroundTime.install()
        PageCheck.install()
        start_app()
    }
}
