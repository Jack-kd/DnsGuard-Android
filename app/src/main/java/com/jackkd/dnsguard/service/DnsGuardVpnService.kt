package com.jackkd.dnsguard.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.jackkd.dnsguard.MainActivity
import com.jackkd.dnsguard.R
import com.jackkd.dnsguard.data.CaptureStore
import com.jackkd.dnsguard.log.FileLogger
import com.jackkd.dnsguard.data.RuleEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import java.util.concurrent.atomic.AtomicBoolean
import com.jackkd.tun2socks.tunnelapi.Tunnelapi
import com.jackkd.tun2socks.tunnelapi.Protector
import com.jackkd.tun2socks.tunnelapi.Listener

/**
 * DnsGuard VPN service powered by a native tun2socks (lwIP) userspace stack.
 * The tun fd is handed to Go, which routes all TCP/UDP traffic directly to the
 * internet and reports SNI / HTTP / connections back through callbacks. This
 * avoids a hand-written TCP stack (the cause of prior network blackholes).
 */
class DnsGuardVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val running = AtomicBoolean(false)
    private var vpnFd: ParcelFileDescriptor? = null

    companion object {
        const val ACTION_START = "com.jackkd.dnsguard.action.START"
        const val ACTION_STOP = "com.jackkd.dnsguard.action.STOP"
        const val EXTRA_RUNNING = "running"
        const val EXTRA_BLOCKED = "blocked"

        @Volatile var isRunning = false; private set
        @Volatile var blockedCount = 0; private set
        fun incBlocked() { blockedCount++ }

        private const val TUN_ADDR = "10.23.0.2"
        private const val TUN_PREFIX = 30
        private const val MTU = 1500
        private const val CHANNEL_ID = "dnsguard_vpn"
        private const val NOTIF_ID = 1001
    }

    override fun onCreate() {
        super.onCreate()
        FileLogger.init(this)
        FileLogger.i("SVC", "DnsGuardVpnService.onCreate (tun2socks engine)")
        createChannel()
        startForeground(NOTIF_ID, buildNotification())
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        FileLogger.i("SVC", "onStartCommand action=${intent?.action}")
        when (intent?.action) {
            ACTION_STOP -> { stopVpn(); return START_NOT_STICKY }
            else -> startVpn()
        }
        return START_STICKY
    }

    private val protector = object : Protector {
        override fun protect(fd: Long): Boolean {
            val ok = this@DnsGuardVpnService.protect(fd.toInt())
            FileLogger.i("PROTECT", "protect(fd=$fd)=$ok")
            return ok
        }
    }

    private val listener = object : Listener {
        override fun onEvent(kind: String, detail: String) {
            when (kind) {
                "SNI" -> {
                    FileLogger.i("SNI", detail)
                    CaptureStore.get().add(CaptureStore.Entry("SNI", detail.substringBefore(" -> "), detail))
                }
                "HTTP" -> {
                    FileLogger.i("HTTP", detail)
                    val host = detail.substringBefore(" -> ")
                    CaptureStore.get().add(CaptureStore.Entry("HTTP", host, detail))
                }
                "CONNECT" -> FileLogger.i("TCP", "CONNECT $detail")
                "TCP_ERR" -> FileLogger.w("TCP", "ERR $detail")
                "STATUS" -> FileLogger.i("ENGINE", detail)
            }
        }
    }

    private fun startVpn() {
        if (!running.compareAndSet(false, true)) return
        try {
            val builder = Builder()
                .addAddress(TUN_ADDR, TUN_PREFIX)
                .addDnsServer(TUN_ADDR)
                .addRoute("0.0.0.0", 0)
                .setMtu(MTU)
                .setSession(getString(R.string.app_name))
            // Exclude ourselves so Go's own sockets never loop back into the tunnel.
            try { builder.addDisallowedApplication(packageName) } catch (e: Exception) {
                FileLogger.w("VPN", "addDisallowedApplication failed: ${e.message}")
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)

            val fd = builder.establish()
            if (fd == null) {
                FileLogger.e("VPN", "establish() returned null")
                running.set(false); stopSelf(); return
            }
            vpnFd = fd
            isRunning = true
            updateNotification()
            FileLogger.i("VPN", "tun established fd=${fd.fd}, starting tun2socks engine")
            try {
                Tunnelapi.start(fd.fd.toLong(), protector, listener)
                FileLogger.i("ENGINE", "tun2socks engine started OK")
            } catch (e: Exception) {
                FileLogger.e("ENGINE", "Tunnelapi.start error=${e.message}", e)
            }
        } catch (e: Exception) {
            FileLogger.e("VPN", "Failed to start VPN", e)
            running.set(false); isRunning = false; stopSelf()
        }
    }

    private fun stopVpn() {
        try { Tunnelapi.stop() } catch (e: Exception) { FileLogger.w("ENGINE", "stop error: ${e.message}") }
        try { vpnFd?.close() } catch (_: Exception) {}
        vpnFd = null
        running.set(false)
        isRunning = false
        FileLogger.i("VPN", "VPN stopped")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        FileLogger.w("VPN", "onRevoke: system took over VPN")
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        FileLogger.i("SVC", "onDestroy")
        try { Tunnelapi.stop() } catch (_: Exception) {}
        try { vpnFd?.close() } catch (_: Exception) {}
        vpnFd = null
        running.set(false); isRunning = false
        super.onDestroy()
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(CHANNEL_ID, getString(R.string.notification_channel_name), NotificationManager.IMPORTANCE_LOW)
            getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
        }
    }

    private fun buildNotification(): Notification {
        val pi = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val stopPi = PendingIntent.getService(this, 1, Intent(this, DnsGuardVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(getString(R.string.notif_title))
            .setContentText(getString(R.string.notif_text))
            .setContentIntent(pi)
            .addAction(0, getString(R.string.action_stop), stopPi)
            .setOngoing(true)
            .build()
    }

    private fun updateNotification() {
        try { getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildNotification()) } catch (_: Exception) {}
    }
}
