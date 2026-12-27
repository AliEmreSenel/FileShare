package io.fileshare.desktop

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat

/** The running transfers, from the Rust side (src-tauri/src/background.rs). */
object BackgroundBridge {
    @JvmStatic external fun activeTransfers(): Int

    /** Combined progress of the running transfers, 0..1000. */
    @JvmStatic external fun progressPermille(): Int

    /** For how many seconds nothing moved, though they run. */
    @JvmStatic external fun quietFor(): Int

    /** A notification was answered: about which transfer, and with which button. */
    @JvmStatic external fun answer(about: String, action: String)

    /** How many go on once the network isn't metered. */
    @JvmStatic external fun waitingForWifi(): Int
}

/**
 * Keeps FileShare running while transfers move and the app is off screen:
 * Android stops a background app's work within seconds otherwise. Shows the
 * progress in a notification and stops itself when nothing is running, or nobody
 * was there for some minutes: it may only run for some hours a day. What then
 * doesn't go on by itself is said in another one.
 *
 * Android only lets an app start one while it is on screen, so MainActivity
 * starts it then (see [startIfNeeded]); once started it goes on without the
 * screen, until the app is closed (swiped away): the page's process ends then.
 */
class TransferService : Service() {
    companion object {
        private const val CHANNEL = "transfers"
        private const val NOTIFICATION = 7301
        private const val STOPPED = 7302
        private const val PATIENCE = 300

        @Volatile
        private var running = false

        @Volatile
        private var onScreen = false

        fun startIfNeeded(context: Context) {
            if (running) return
            val moves = try {
                BackgroundBridge.activeTransfers() > 0 && BackgroundBridge.quietFor() < PATIENCE
            } catch (_: Throwable) {
                return
            }
            if (!moves) return
            try {
                ContextCompat.startForegroundService(context, Intent(context, TransferService::class.java))
            } catch (_: Throwable) {
                // Not allowed right now (the app just left the screen).
            }
        }

        /** The app is opened. */
        fun shown(context: Context) {
            onScreen = true
            context.getSystemService(NotificationManager::class.java)?.cancel(STOPPED)
        }

        /** The app isn't on screen any more, or it's being `closed`. */
        fun left(context: Context, closed: Boolean) {
            onScreen = false
            if (closed || !running) tellStopped(context)
        }

        /** Says what waits until the app is opened again, if anything does. */
        private fun tellStopped(context: Context) {
            val (title, text) = try {
                when {
                    BackgroundBridge.activeTransfers() > 0 && BackgroundBridge.quietFor() >= PATIENCE ->
                        "The other device isn't there" to "Open FileShare to go on once it is"
                    BackgroundBridge.activeTransfers() > 0 -> "Transfers stopped" to "Open FileShare to go on"
                    BackgroundBridge.waitingForWifi() > 0 -> "Waiting for Wi-Fi" to "Once you're on it, open FileShare to go on"
                    else -> return
                }
            } catch (_: Throwable) {
                return
            }
            val said = builder(context).setContentTitle(title).setContentText(text).setAutoCancel(true).build()
            context.getSystemService(NotificationManager::class.java)?.notify(STOPPED, said)
        }

        private fun builder(context: Context): NotificationCompat.Builder {
            if (Build.VERSION.SDK_INT >= 26) {
                val channel = NotificationChannel(CHANNEL, "Transfers", NotificationManager.IMPORTANCE_LOW)
                channel.description = "Files being sent or received"
                context.getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
            }
            val open = PendingIntent.getActivity(
                context, 0, Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            return NotificationCompat.Builder(context, CHANNEL)
                .setSmallIcon(context.applicationInfo.icon)
                .setOnlyAlertOnce(true)
                .setContentIntent(open)
        }
    }

    private val handler = Handler(Looper.getMainLooper())
    /** What the notification says: how many, and how much of them. */
    private var said = 1 to 0
    private val tick = object : Runnable {
        override fun run() = update()
    }

    override fun onCreate() {
        super.onCreate()
        running = true
        val type = if (Build.VERSION.SDK_INT >= 29) ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC else 0
        ServiceCompat.startForeground(this, NOTIFICATION, notification(), type)
        handler.post(tick)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int = START_NOT_STICKY

    private fun update() {
        val active = try {
            if (BackgroundBridge.quietFor() < PATIENCE) BackgroundBridge.activeTransfers() else 0
        } catch (_: Throwable) {
            0
        }
        if (active <= 0) return end()
        val percent = try {
            BackgroundBridge.progressPermille() / 10
        } catch (_: Throwable) {
            0
        }
        if (said != active to percent) {
            said = active to percent
            getSystemService(NotificationManager::class.java)?.notify(NOTIFICATION, notification())
        }
        handler.postDelayed(tick, 1000)
    }

    private fun end() {
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
        if (!onScreen) tellStopped(this)
    }

    /** Android 15 and later: it has run for the 6 hours a day that are allowed, and must end. */
    override fun onTimeout(startId: Int, fgsType: Int) = end()

    private fun notification(): Notification {
        val (active, percent) = said
        return builder(this)
            .setContentTitle(if (active == 1) "Transferring a file" else "$active transfers running")
            .setContentText("$percent%")
            .setProgress(100, percent, false)
            .setOngoing(true)
            .build()
    }

    override fun onDestroy() {
        handler.removeCallbacks(tick)
        running = false
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null
}
