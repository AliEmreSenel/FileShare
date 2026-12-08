import Tauri
import TauriPluginDialog
import TauriPluginNotification

// Defined by `tauri::mobile_entry_point` in the Rust library. It runs
// UIApplicationMain and never returns.
@_silgen_name("start_app")
func start_app()

@main
enum FileShareMain {
    static func main() {
        start_app()
    }
}
