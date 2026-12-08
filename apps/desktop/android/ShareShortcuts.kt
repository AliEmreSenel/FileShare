package io.fileshare.desktop

import android.content.Context
import android.content.Intent
import androidx.core.app.Person
import androidx.core.content.pm.ShortcutInfoCompat
import androidx.core.content.pm.ShortcutManagerCompat
import java.io.File
import org.json.JSONArray

/**
 * Direct share: recent contacts appear as targets in the Android share sheet.
 * The Rust side writes them to `share-targets.json` (see share.rs); picking
 * one delivers the share with that contact's key as the shortcut ID.
 */
object ShareShortcuts {
    const val CATEGORY = "io.fileshare.desktop.SHARE_TARGET"
    private var published: String? = null

    fun publish(context: Context, file: File) {
        val json = try {
            file.readText()
        } catch (_: Throwable) {
            return
        }
        if (json == published) return
        try {
            val list = JSONArray(json)
            val shortcuts = (0 until list.length()).mapNotNull { i ->
                val o = list.optJSONObject(i) ?: return@mapNotNull null
                val key = o.optString("key").ifBlank { return@mapNotNull null }
                val name = o.optString("name").ifBlank { key }
                ShortcutInfoCompat.Builder(context, key)
                    .setShortLabel(name)
                    .setLongLived(true)
                    .setPerson(Person.Builder().setName(name).setKey(key).build())
                    .setCategories(setOf(CATEGORY))
                    .setIntent(Intent(context, MainActivity::class.java).setAction(Intent.ACTION_DEFAULT))
                    .build()
            }
            ShortcutManagerCompat.removeAllDynamicShortcuts(context)
            for (s in shortcuts.take(ShortcutManagerCompat.getMaxShortcutCountPerActivity(context))) {
                ShortcutManagerCompat.pushDynamicShortcut(context, s)
            }
            published = json
        } catch (_: Throwable) {
        }
    }
}
