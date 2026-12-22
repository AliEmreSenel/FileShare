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
}

/**
 * Keeps FileShare running while transfers move and the app is off screen:
 * Android stops a background app's work within seconds otherwise. Shows the
 * progress in a notification and stops itself when nothing is running.
 *
 * Android only lets an app start one while it is on screen, so MainActivity
 * starts it then (see [startIfNeeded]); once started it outlives the screen.
 */
class TransferService : Service() {
    companion object {
        private const val CHANNEL = "transfers"
        private const val NOTIFICATION = 7301

        /** Android 15 allows data-sync services 6 hours a day. */
        private const val MAX_RUN_MS = 5L * 60 * 60 * 1000 + 50L * 60 * 1000

        @Volatile
        private var running = false

        fun startIfNeeded(context: Context) {
            if (running) return
            val active = try {
                BackgroundBridge.activeTransfers()
            } catch (_: Throwable) {
                return
            }
            if (active <= 0) return
            try {
                ContextCompat.startForegroundService(context, Intent(context, TransferService::class.java))
            } catch (_: Throwable) {
                // Not allowed right now (the app just left the screen).
            }
        }
    }

    private val handler = Handler(Looper.getMainLooper())
    private var startedAt = 0L
    private val tick = object : Runnable {
        override fun run() = update()
    }

    override fun onCreate() {
        super.onCreate()
        running = true
        startedAt = android.os.SystemClock.elapsedRealtime()
        if (Build.VERSION.SDK_INT >= 26) {
            val channel = NotificationChannel(CHANNEL, "Transfers", NotificationManager.IMPORTANCE_LOW)
            channel.description = "Files being sent or received"
            getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
        }
        val type = if (Build.VERSION.SDK_INT >= 29) ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC else 0
        ServiceCompat.startForeground(this, NOTIFICATION, notification(1, 0), type)
        handler.post(tick)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int = START_NOT_STICKY

    private fun update() {
        val active = try {
            BackgroundBridge.activeTransfers()
        } catch (_: Throwable) {
            0
        }
        val tooLong = android.os.SystemClock.elapsedRealtime() - startedAt > MAX_RUN_MS
        if (active <= 0 || tooLong) {
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        val permille = try {
            BackgroundBridge.progressPermille()
        } catch (_: Throwable) {
            0
        }
        getSystemService(NotificationManager::class.java)?.notify(NOTIFICATION, notification(active, permille))
        handler.postDelayed(tick, 1000)
    }

    private fun notification(active: Int, permille: Int): Notification {
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(applicationInfo.icon)
            .setContentTitle(if (active == 1) "Transferring a file" else "$active transfers running")
            .setContentText("${permille / 10}%")
            .setProgress(1000, permille.coerceIn(0, 1000), false)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(open)
            .build()
    }

    override fun onDestroy() {
        handler.removeCallbacks(tick)
        running = false
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null
}
