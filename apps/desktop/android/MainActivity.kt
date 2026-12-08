package io.fileshare.desktop

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.system.Os
import androidx.core.content.pm.ShortcutManagerCompat
import java.io.File
import java.util.UUID
import kotlin.concurrent.thread

/**
 * Replaces the activity `tauri android init` generates (see
 * scripts/android-patch.py). Adds the Android share sheet: files shared with
 * FileShare are copied into the share inbox the Rust side drains
 * (src-tauri/src/share.rs), one directory per share, marked `.ready` last.
 * A direct-share pick (a contact shortcut) goes along as `{"to": key}`.
 */
class MainActivity : TauriActivity() {
    private fun shareInbox(): File = File(cacheDir, "share-inbox")

    override fun onCreate(savedInstanceState: Bundle?) {
        shareInbox().mkdirs()
        try {
            Os.setenv("FILESHARE_SHARE_INBOX", shareInbox().absolutePath, true)
        } catch (_: Throwable) {
        }
        stageShare(intent)
        super.onCreate(savedInstanceState)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        stageShare(intent)
    }

    override fun onStop() {
        super.onStop()
        ShareShortcuts.publish(this, File(cacheDir, "share-targets.json"))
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
        // Large files take a while: copy off the main thread. The app polls
        // for finished batches for a few seconds after it comes forward.
        thread(name = "fileshare-share") {
            batch.mkdirs()
            var count = 0
            for (uri in uris) {
                try {
                    val dest = uniqueFile(batch, displayName(uri))
                    contentResolver.openInputStream(uri)?.use { input ->
                        dest.outputStream().use { input.copyTo(it) }
                        count++
                    }
                } catch (_: Throwable) {
                }
            }
            if (uris.isEmpty() && !text.isNullOrBlank()) {
                uniqueFile(batch, "Shared text.txt").writeText(text)
                count++
            }
            if (count == 0) {
                batch.deleteRecursively()
                return@thread
            }
            if (!to.isNullOrBlank()) {
                File(batch, ".fileshare-share.json").writeText(org.json.JSONObject().put("to", to).toString())
            }
            File(batch, ".ready").writeText("")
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
