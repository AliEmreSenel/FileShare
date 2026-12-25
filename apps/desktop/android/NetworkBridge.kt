package io.fileshare.desktop

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager

/**
 * Which networks are metered (mobile data, a metered Wi-Fi or hotspot), for
 * the daemon's "wait for an unmetered network" rule.
 * Called from Rust over JNI (crates/fileshare-daemon/src/metered.rs).
 */
object NetworkBridge {
    private var multicast: WifiManager.MulticastLock? = null

    /**
     * Let multicast through Wi-Fi for as long as the app runs: most phones
     * drop it otherwise to save power, and nearby discovery (mDNS and the
     * LAN beacons) never hears anyone.
     */
    @JvmStatic
    fun holdMulticast(context: Context) {
        if (multicast != null) return
        try {
            val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
            multicast = wifi.createMulticastLock("fileshare-lan").apply {
                setReferenceCounted(false)
                acquire()
            }
        } catch (_: Throwable) {
        }
    }

    /**
     * The interfaces of the networks that aren't metered, separated by
     * commas. The active one isn't the only one there is: mobile data can be
     * on next to Wi-Fi.
     */
    @Suppress("DEPRECATION") // Asking for all of them needs no callback.
    @JvmStatic
    fun unmetered(context: Context): String {
        return try {
            val cm = context.getSystemService(ConnectivityManager::class.java) ?: return ""
            cm.allNetworks
                .filter {
                    val can = cm.getNetworkCapabilities(it)
                    can?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == true
                }
                .mapNotNull { cm.getLinkProperties(it)?.interfaceName }
                .joinToString(",")
        } catch (_: Throwable) {
            ""
        }
    }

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
