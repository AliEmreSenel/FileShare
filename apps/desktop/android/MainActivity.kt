package io.fileshare.desktop

import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.OpenableColumns
import android.system.Os
import android.view.DragEvent
import android.webkit.WebView
import androidx.core.content.pm.ShortcutManagerCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID
import kotlin.concurrent.thread

/**
 * Replaces the activity `tauri android init` generates (see
 * scripts/android-patch.py). Adds the Android share sheet: files shared with
 * FileShare are copied into the share inbox the Rust side drains
 * (src-tauri/src/share.rs), one directory per share, marked `.ready` last.
 * A direct-share pick (a contact shortcut) goes along as `{"to": key}`, and
 * how many couldn't be read as `{"failed": 2}`.
 *
 * Also takes files dragged onto the app from another app (split screen):
 * the page gets `fileshare-native-drag` events with the position and, on a
 * drop, copies of the files in `cache/fileshare-dropped/<drop>/` (Android
 * hands over content links, not paths). See `listenDragDrop` in the page.
 *
 * Starts [TransferService] so transfers go on off screen, holds the Wi-Fi
 * multicast lock nearby discovery needs ([NetworkBridge.holdMulticast]), and
 * lets [BleBridge] ask for the Bluetooth permissions from it.
 */
class MainActivity : TauriActivity() {
    companion object {
        /** Shares that are being copied, also while the activity is made anew. */
        private val copying: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()
        private const val LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK"
    }

    private var page: WebView? = null

    private fun shareInbox(): File = File(cacheDir, "share-inbox")

    // While on screen, start the transfer service as soon as something
    // moves: Android doesn't let the app start it once it's off screen.
    private val handler = Handler(Looper.getMainLooper())
    private val watchTransfers = object : Runnable {
        override fun run() {
            TransferService.startIfNeeded(this@MainActivity)
            handler.postDelayed(this, 1000)
        }
    }

    override fun onResume() {
        super.onResume()
        handler.post(watchTransfers)
    }

    override fun onStart() {
        super.onStart()
        TransferService.shown(this)
    }

    override fun onStop() {
        TransferService.left(this, closed = false)
        super.onStop()
        ShareShortcuts.publish(this, File(cacheDir, "share-targets.json"))
    }

    override fun onDestroy() {
        // The process ends with its last window.
        if (!isChangingConfigurations) TransferService.left(this, closed = true)
        super.onDestroy()
    }

    override fun onPause() {
        // Still visible here, so starting it is allowed.
        TransferService.startIfNeeded(this)
        handler.removeCallbacks(watchTransfers)
        super.onPause()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        shareInbox().mkdirs()
        try {
            Os.setenv("FILESHARE_SHARE_INBOX", shareInbox().absolutePath, true)
        } catch (_: Throwable) {
        }
        shareInbox().listFiles()?.forEach { if (it.name !in copying) cutOff(it) }
        // Android gives the first intent again when it makes the activity anew, and
        // when the app is opened from the recent ones.
        val new = savedInstanceState == null && intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY == 0
        if (new) stageShare(intent)
        super.onCreate(savedInstanceState)
        if (new) answer(intent)
        NetworkBridge.holdMulticast(this)
        BleBridge.activity = java.lang.ref.WeakReference(this)
        // Android 17: nobody nearby is found or reached without. It asks twice at
        // most, whatever apps do.
        if (Build.VERSION.SDK_INT >= 37 && checkSelfPermission(LOCAL_NETWORK) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(LOCAL_NETWORK), 1)
        }
    }

    /** The app was ended while this share was being copied: the page says so. */
    private fun cutOff(share: File) {
        if (!share.isDirectory || File(share, ".ready").exists()) return
        try {
            share.listFiles()?.forEach { it.deleteRecursively() }
            File(share, ".fileshare-share.json").writeText(JSONObject().put("failed", 1).toString())
            File(share, ".ready").writeText("")
        } catch (_: Throwable) {
            share.deleteRecursively()
        }
    }

    /** What was pressed on a notification, if that started the app: the plugin that
     * shows them says it before anyone listens. */
    private fun answer(intent: Intent) {
        val action = intent.getStringExtra("NotificationUserAction") ?: return
        try {
            val about = JSONObject(intent.getStringExtra("LocalNotficationObject") ?: "{}")
            val extra = about.optJSONObject("extra")
            BackgroundBridge.answer(extra?.optString("transfer") ?: "", action)
        } catch (_: Throwable) {
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        stageShare(intent)
    }

    override fun onWebViewCreate(webView: WebView) {
        super.onWebViewCreate(webView)
        page = webView
        webView.setOnDragListener { _, event -> onDrag(webView, event) }
    }

    private fun postDrag(webView: WebView, detail: JSONObject) {
        webView.evaluateJavascript(
            "window.dispatchEvent(new CustomEvent('fileshare-native-drag', {detail: $detail}))",
            null
        )
    }

    /** The drag position in the page's CSS pixels. */
    private fun dragAt(webView: WebView, type: String, event: DragEvent): JSONObject {
        val density = webView.resources.displayMetrics.density
        return JSONObject().put("type", type).put("x", (event.x / density).toDouble()).put("y", (event.y / density).toDouble())
    }

    private fun onDrag(webView: WebView, event: DragEvent): Boolean {
        when (event.action) {
            DragEvent.ACTION_DRAG_ENTERED -> postDrag(webView, dragAt(webView, "enter", event))
            DragEvent.ACTION_DRAG_LOCATION -> postDrag(webView, dragAt(webView, "over", event))
            DragEvent.ACTION_DRAG_EXITED -> postDrag(webView, JSONObject().put("type", "leave"))
            DragEvent.ACTION_DROP -> dropped(webView, event)
            DragEvent.ACTION_DRAG_ENDED -> if (!event.result) postDrag(webView, JSONObject().put("type", "leave"))
        }
        // Accept every drag (ACTION_DRAG_STARTED) so the rest arrive too.
        return true
    }

    private fun dropped(webView: WebView, event: DragEvent) {
        val clip = event.clipData ?: return
        val permissions = requestDragAndDropPermissions(event)
        val at = dragAt(webView, "drop", event)
        val dir = File(File(cacheDir, "fileshare-dropped"), UUID.randomUUID().toString())
        // Large files take a while: copy off the main thread.
        thread(name = "fileshare-drop") {
            dir.mkdirs()
            val items = JSONArray()
            var failed = 0
            for (i in 0 until clip.itemCount) {
                val item = clip.getItemAt(i)
                try {
                    val uri = item.uri
                    if (uri != null) {
                        val copy = copyIn(uri, dir)
                        if (copy == null) failed++ else items.put(JSONObject().put("path", copy.absolutePath))
                    } else {
                        val text = item.coerceToText(this)?.toString()
                        if (!text.isNullOrBlank()) {
                            val dest = uniqueFile(dir, "Dropped text.txt")
                            dest.writeText(text)
                            items.put(JSONObject().put("path", dest.absolutePath))
                        }
                    }
                } catch (_: Throwable) {
                    failed++
                }
            }
            permissions?.release()
            if (items.length() == 0) dir.deleteRecursively()
            val nothing = items.length() == 0 && failed == 0
            runOnUiThread {
                postDrag(
                    webView,
                    if (nothing) JSONObject().put("type", "leave") else at.put("items", items).put("failed", failed)
                )
            }
        }
    }

    private fun sharedUris(intent: Intent): List<Uri> {
        @Suppress("DEPRECATION")
        return when (intent.action) {
            Intent.ACTION_SEND -> listOfNotNull(
                if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                else intent.getParcelableExtra(Intent.EXTRA_STREAM)
            )
            Intent.ACTION_SEND_MULTIPLE ->
                (if (Build.VERSION.SDK_INT >= 33) intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
                else intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)) ?: emptyList()
            else -> emptyList()
        }
    }

    private fun stageShare(intent: Intent?) {
        if (intent == null) return
        if (intent.action != Intent.ACTION_SEND && intent.action != Intent.ACTION_SEND_MULTIPLE) return
        val uris = sharedUris(intent)
        val text = intent.getStringExtra(Intent.EXTRA_TEXT)
        val to = intent.getStringExtra(ShortcutManagerCompat.EXTRA_SHORTCUT_ID)
        // Handle each share once, even when the activity is recreated.
        setIntent(Intent(this, MainActivity::class.java))
        if (uris.isEmpty() && text.isNullOrBlank()) return
        val batch = File(shareInbox(), UUID.randomUUID().toString())
        copying.add(batch.name)
        // Large files take a while: copy off the main thread, and tell the
        // page when they're there.
        thread(name = "fileshare-share") {
            try {
                batch.mkdirs()
                var failed = uris.count { copyIn(it, batch) == null }
                if (uris.isEmpty() && !text.isNullOrBlank()) {
                    try {
                        uniqueFile(batch, "Shared text.txt").writeText(text)
                    } catch (_: Throwable) {
                        failed++
                    }
                }
                val about = JSONObject().put("failed", failed)
                if (!to.isNullOrBlank()) about.put("to", to)
                File(batch, ".fileshare-share.json").writeText(about.toString())
                File(batch, ".ready").writeText("")
            } catch (_: Throwable) {
                // No room even for that.
                batch.deleteRecursively()
            } finally {
                copying.remove(batch.name)
            }
            runOnUiThread {
                page?.evaluateJavascript("window.dispatchEvent(new Event('fileshare-shared'))", null)
            }
        }
    }

    /** All of it, or nothing. */
    private fun copyIn(uri: Uri, dir: File): File? {
        val copy = uniqueFile(dir, displayName(uri))
        try {
            val from = contentResolver.openInputStream(uri) ?: return null
            from.use { input -> copy.outputStream().use { input.copyTo(it) } }
            return copy
        } catch (_: Throwable) {
            copy.delete()
            return null
        }
    }

    private fun displayName(uri: Uri): String {
        try {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val name = c.getString(0)
                    if (!name.isNullOrBlank()) return name
                }
            }
        } catch (_: Throwable) {
        }
        return uri.lastPathSegment?.substringAfterLast('/')?.takeIf { it.isNotBlank() } ?: "shared"
    }

    private fun uniqueFile(dir: File, name: String): File {
        val clean = name.replace('/', '_').replace('\u0000', '_').ifBlank { "shared" }
        var f = File(dir, clean)
        val base = f.nameWithoutExtension
        val ext = f.extension
        var n = 2
        while (f.exists()) {
            f = File(dir, if (ext.isEmpty()) "$base $n" else "$base $n.$ext")
            n++
        }
        return f
    }
}
