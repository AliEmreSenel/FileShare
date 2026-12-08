package io.fileshare.desktop

import android.content.Context
import android.net.ConnectivityManager

/**
 * Whether the active network is metered (mobile data, a metered Wi-Fi or
 * hotspot), for the daemon's "wait for an unmetered network" rule.
 * Called from Rust over JNI (crates/fileshare-daemon/src/metered.rs).
 */
object NetworkBridge {
    /** 1 metered, 0 not, -1 unknown (no network, no permission). */
    @JvmStatic
    fun isMetered(context: Context): Int {
        return try {
            val cm = context.getSystemService(ConnectivityManager::class.java) ?: return -1
            if (cm.activeNetwork == null) -1 else if (cm.isActiveNetworkMetered) 1 else 0
        } catch (_: Throwable) {
            -1
        }
    }
}
