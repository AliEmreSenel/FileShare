package io.fileshare.desktop

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.webkit.MimeTypeMap
import androidx.core.content.FileProvider
import java.io.File

/** The app's own already has the name of its class. */
class SharedFiles : FileProvider()

/**
 * "Send via Bluetooth": hands files to the system's Bluetooth sharing, which
 * asks for a device and sends them with Object Push (Android has no API for
 * it). Called from Rust over JNI (crates/fileshare-bluetooth/src/android.rs).
 * The files go out through [SharedFiles], which android-patch.py declares.
 */
object BluetoothShare {
    /** "" once Bluetooth sharing has the files, otherwise why not. */
    @JvmStatic
    fun send(context: Context, paths: Array<String>): String {
        // Paths, file:// links, or content:// links the picker gave us.
        val links = paths.filter { it.startsWith("content://") }.map { Uri.parse(it) }
        val files = paths.filter { !it.startsWith("content://") }
            .map { File(if (it.startsWith("file://")) Uri.parse(it).path ?: it else it) }
            .filter { it.isFile }
        if (files.isEmpty() && links.isEmpty()) return "There's nothing to send (folders can't go over Bluetooth)"
        val authority = "${context.packageName}.fileshare-files"
        val uris: ArrayList<Uri> = try {
            ArrayList(files.map { FileProvider.getUriForFile(context, authority, it) } + links)
        } catch (e: IllegalArgumentException) {
            return "These files can't be shared from here"
        }
        val intent = if (uris.size == 1) {
            Intent(Intent.ACTION_SEND).putExtra(Intent.EXTRA_STREAM, uris[0])
        } else {
            Intent(Intent.ACTION_SEND_MULTIPLE).putParcelableArrayListExtra(Intent.EXTRA_STREAM, uris)
        }
        intent.type = if (links.isEmpty()) mimeType(files) else "*/*"
        // Grants the receiving app read access to every file.
        intent.clipData = ClipData.newRawUri(null, uris[0]).apply {
            uris.drop(1).forEach { addItem(ClipData.Item(it)) }
        }
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        // The Bluetooth app's package differs between phones.
        val bluetooth = context.packageManager.queryIntentActivities(intent, 0)
            .firstOrNull { it.activityInfo.packageName.contains("bluetooth", ignoreCase = true) }
            ?: return "This device can't send files over Bluetooth"
        intent.setClassName(bluetooth.activityInfo.packageName, bluetooth.activityInfo.name)
        return try {
            context.startActivity(intent)
            ""
        } catch (e: Throwable) {
            e.message ?: "Bluetooth sharing didn't open"
        }
    }

    private fun mimeType(files: List<File>): String {
        val types = files.map {
            MimeTypeMap.getSingleton().getMimeTypeFromExtension(it.extension.lowercase()) ?: "application/octet-stream"
        }.distinct()
        return types.singleOrNull() ?: "*/*"
    }
}
