import BackgroundTasks
import Intents
import Network
import Tauri
import TauriPluginDialog
import TauriPluginNotification
import UIKit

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

/// The App Group the share extension writes into.
let appGroup = "group.io.fileshare.mobile"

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
    static let taskPrefix = "io.fileshare.mobile.transfer"

    // All state is touched on the main queue only.
    nonisolated(unsafe) static var grace: UIBackgroundTaskIdentifier = .invalid
    nonisolated(unsafe) static var continued: AnyObject?
    nonisolated(unsafe) static var requested = false
    nonisolated(unsafe) static var timer: Timer?

    static func progress() -> (count: UInt32, done: UInt64, total: UInt64) {
        var done: UInt64 = 0
        var total: UInt64 = 0
        let n = fileshare_background_progress(&done, &total)
        return (n, done, total)
    }

    static func install() {
        registerContinued()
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
        updateContinued(p)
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

    static func registerContinued() {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            BGTaskScheduler.shared.register(forTaskWithIdentifier: "\(taskPrefix).*", using: .main) { task in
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
        }
        #endif
    }

    @MainActor
    static func submitContinued() {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            let request = BGContinuedProcessingTaskRequest(
                identifier: "\(taskPrefix).\(UUID().uuidString)",
                title: "Transferring files",
                subtitle: "FileShare keeps going in the background"
            )
            request.strategy = .fail
            do {
                try BGTaskScheduler.shared.submit(request)
            } catch {
                requested = false
            }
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
            let what = p.count == 1 ? "1 transfer" : "\(p.count) transfers"
            task.updateTitle("Transferring files", subtitle: what)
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

@main
enum FileShareMain {
    static func main() {
        ShareInbox.install()
        NetworkCost.install()
        BackgroundTime.install()
        start_app()
    }
}
