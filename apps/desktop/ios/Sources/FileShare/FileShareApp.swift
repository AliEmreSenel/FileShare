import Tauri
import TauriPluginDialog
import TauriPluginNotification
import UIKit

// Defined by `tauri::mobile_entry_point` in the Rust library. It runs
// UIApplicationMain and never returns.
@_silgen_name("start_app")
func start_app()

/// iOS suspends an app a few seconds after it leaves the screen, which
/// would freeze a transfer mid-way. Ask for the extra time iOS grants to
/// finish work (typically about 30 seconds) every time we go to the
/// background; transfers that need longer pause and resume on return.
enum BackgroundTime {
    // Only touched on the main queue (notifications are delivered there).
    nonisolated(unsafe) static var task: UIBackgroundTaskIdentifier = .invalid

    static func install() {
        let center = NotificationCenter.default
        center.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { begin() }
        }
        center.addObserver(forName: UIApplication.willEnterForegroundNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { end() }
        }
    }

    @MainActor
    static func begin() {
        end()
        task = UIApplication.shared.beginBackgroundTask(withName: "FileShare transfers") {
            MainActor.assumeIsolated { end() }
        }
    }

    @MainActor
    static func end() {
        guard task != .invalid else { return }
        UIApplication.shared.endBackgroundTask(task)
        task = .invalid
    }
}

@main
enum FileShareMain {
    static func main() {
        BackgroundTime.install()
        start_app()
    }
}
