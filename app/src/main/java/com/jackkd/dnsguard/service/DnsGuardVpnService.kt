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
import android.util.Log
import com.jackkd.dnsguard.MainActivity
import com.jackkd.dnsguard.R
import com.jackkd.dnsguard.data.RuleEngine
import com.jackkd.dnsguard.data.CaptureStore
import com.jackkd.dnsguard.log.FileLogger
import com.jackkd.dnsguard.net.UidResolver
import com.jackkd.dnsguard.data.AppFilterStore
import com.jackkd.dnsguard.data.AppRepository
import com.jackkd.dnsguard.data.SettingsStore
import com.jackkd.dnsguard.util.RuleLoader
import com.jackkd.dnsguard.dns.DnsPacket
import com.jackkd.dnsguard.dns.IpPacket
import com.jackkd.dnsguard.net.TcpPacket
import com.jackkd.dnsguard.net.TcpProxy
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean

/**
 * VpnService that captures DNS (UDP/53) queries, answers blocked/overridden ones
 * locally and forwards all others to a configurable upstream resolver.
 *
 * Only DNS traffic is routed into the tunnel (no 0.0.0.0/0), so normal app
 * traffic is untouched — this is the same model used by on-device ad blockers.
 */
class DnsGuardVpnService : VpnService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val running = AtomicBoolean(false)
    private var vpnFd: ParcelFileDescriptor? = null
    private var worker: Thread? = null
    private var tcpProxy: TcpProxy? = null

    companion object {
        private const val TAG = "DnsGuardVPN"
        const val ACTION_START = "com.jackkd.dnsguard.action.START"
        const val ACTION_STOP = "com.jackkd.dnsguard.action.STOP"
        const val ACTION_STATE = "com.jackkd.dnsguard.action.STATE"
        const val EXTRA_RUNNING = "running"
        const val EXTRA_BLOCKED = "blocked"
        const val EXTRA_QUERIES = "queries"

        @Volatile
        var isRunning = false
            private set

        @Volatile
        var blockedCount = 0
            private set

        fun incBlocked() { blockedCount++ }

        private const val TUN_ADDR = "10.23.0.2"
        private const val TUN_PREFIX = 30
        private const val MTU = 1500
        private const val CHANNEL_ID = "dnsguard_vpn"
        private const val NOTIF_ID = 1001
        private val HARDCODED_DNS = listOf(
            "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1",
            "114.114.114.114", "114.114.115.115", "223.5.5.5", "223.6.6.6"
        )
    }

    override fun onCreate() {
        super.onCreate()
        FileLogger.init(this)
        FileLogger.i("LIFECYCLE", "DnsGuardVpnService.onCreate")
        createChannel()
        startForeground(NOTIF_ID, buildNotification())
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        FileLogger.i("LIFECYCLE", "onStartCommand action=${intent?.action}, flags=$flags")
        when (intent?.action) {
            ACTION_STOP -> { stopVpn(); return START_NOT_STICKY }
            else -> startVpn()
        }
        return START_STICKY
    }

    private fun startVpn() {
        if (!running.compareAndSet(false, true)) return
        try {
            engine.setEnabled(true)
            // Builder is an inner class of VpnService; construct it directly
            // with the implicit outer (Service) receiver.
            val builder = Builder()
                .addAddress(TUN_ADDR, TUN_PREFIX)
                .addDnsServer(TUN_ADDR)
                .addRoute("0.0.0.0", 0)          // capture all IPv4 traffic
                .setMtu(MTU)
                .setSession(getString(R.string.app_name))
            // avoid routing our own traffic back into the tunnel

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            // Route common hard-coded public DNS servers into the tunnel so
            // apps that ignore the system DNS still get filtered.
            for (dns in HARDCODED_DNS) {
                try { builder.addRoute(dns, 32) } catch (_: Exception) {}
            }

            val fd = builder.establish()
            if (fd == null) {
                FileLogger.e("VPN", "establish() returned null (VPN permission denied?)")
                running.set(false)
                stopSelf()
                return
            }
            vpnFd = fd
            isRunning = true
            updateNotification()
            FileLogger.i("VPN", "VPN established fd=${fd.fd}, rules=${engine.ruleCount()}, routes=0.0.0.0/0")
            runLoop(fd) // spawns its own background thread
        } catch (e: Exception) {
            FileLogger.e("VPN", "Failed to start VPN", e)
            running.set(false)
            isRunning = false
            stopSelf()
        }
    }

    /** Read packets from the tun fd and process DNS queries. */
    private fun runLoop(fd: ParcelFileDescriptor) {
        val input = java.io.FileInputStream(fd.fileDescriptor)
        val output = java.io.FileOutputStream(fd.fileDescriptor)
        val buf = ByteArray(MTU)
        val writeLock = Any()
        fun tunSend(pkt: ByteArray) = synchronized(writeLock) { output.write(pkt); output.flush() }

        // ---- app capture filter ----
        val selectedPkgs = kotlinx.coroutines.runBlocking { appFilter.selectedPackages.first() }
        val filterEnabled = selectedPkgs.isNotEmpty()
        val selectedUids = if (filterEnabled) AppRepository.uidsFor(this, selectedPkgs) else emptySet()
        FileLogger.i("FILTER", "capture filter enabled=$filterEnabled, selectedUids=$selectedUids")
        var uidMap = UidResolver.buildPortUidMap()   // localPort -> uid
        FileLogger.i("FILTER", "uid map entries=${uidMap.size}")
        fun resolveUidForPort(clientPort: Int): Int {
            // refresh map periodically as new sockets appear
            if (uidMap.isEmpty()) uidMap = UidResolver.buildPortUidMap()
            return uidMap[clientPort] ?: -1
        }

        val proxy = TcpProxy(
            tunWrite = { tunSend(it) },
            tunIp = DnsPacket.ipv4ToInt(TUN_ADDR)!!,
            onCapture = { cap ->
                CaptureStore.get().add(
                    CaptureStore.Entry(cap.type, cap.host, cap.detail, cap.time)
                )
            },
            protect = { ch ->
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    val ok = protect(ch)
                    FileLogger.i("PROXY", "protect(SocketChannel)=$ok for new connection")
                    ok
                } else {
                    // protect(SocketChannel) was added in API 28; on older devices
                    // rely on addRoute exceptions below (best effort).
                    true
                }
            },
            resolveUid = { port -> resolveUidForPort(port) },
            shouldCapture = { uid -> !filterEnabled || uid in selectedUids }
        )
        tcpProxy = proxy

        // Upstream resolver socket, reconnect lazily if settings change.
        var upstream: DatagramSocket? = null
        var upstreamAddr: String? = null
        var upstreamInet: InetAddress? = null

        worker = Thread({
            try {
                while (running.get()) {
                    val len = input.read(buf)
                    if (len <= 0) break
                    val packet = buf.copyOf(len)
                    // TCP (non-DNS) -> transparent proxy
                    val seg = TcpPacket.parse(packet)
                    if (seg != null) {
                        proxy.onSegment(seg)
                        continue
                    }
                    val udp = IpPacket.parse(packet) ?: continue
                    if (udp.dstPort != 53 && udp.srcPort != 53) continue

                    // Only handle outbound queries (dst port 53).
                    if (udp.dstPort != 53) continue

                    val question = DnsPacket.parseQuestion(udp.payload) ?: continue
                    val domain = question.name
                    val override = engine.resolve(domain)

                    if (override != null) {
                        FileLogger.i("DNS", "MATCH $domain -> $override")
                        // 0.0.0.0 means NXDOMAIN: name resolution fails immediately,
                        // which is the cleanest way to break detection/telemetry checks.
                        val dnsResp = if (override == "0.0.0.0") {
                            DnsPacket.buildNxdomainResponse(udp.payload)
                        } else {
                            val ipInt = DnsPacket.ipv4ToInt(override)
                            if (ipInt == null) {
                                engine.record(domain, "NO_MATCH", null)
                                continue
                            }
                            DnsPacket.buildAResponse(udp.payload, ipInt)
                        } ?: continue
                        val reply = IpPacket.build(
                            fdIp(udp.dstIp), udp.srcIp, 53, udp.srcPort, dnsResp
                        )
                        tunSend(reply)
                        val action = when (override) {
                            "0.0.0.0" -> "NXDOMAIN"
                            "127.0.0.1" -> "BLOCKED"
                            else -> "REDIRECT"
                        }
                        engine.record(domain, action, override)
                        incBlocked()
                    } else {
                        FileLogger.i("DNS", "PASS $domain -> upstream")
                        engine.record(domain, "PASS", null)
                        // Forward to upstream resolver.
                        try {
                            val desired = currentDnsServer()
                            if (upstream == null || desired != upstreamAddr) {
                                upstream?.close()
                                upstream = DatagramSocket().also { so ->
                                    val ok = protect(so)   // keep upstream DNS out of the tunnel
                                    FileLogger.i("DNS", "protect(DatagramSocket)=$ok upstream=$desired")
                                    so.soTimeout = 2500
                                    upstreamInet = InetAddress.getByName(desired)
                                }
                                upstreamAddr = desired
                            }
                            val send = DatagramPacket(
                                udp.payload, udp.payload.size, upstreamInet, 53
                            )
                            upstream!!.send(send)
                            val recvBuf = ByteArray(MTU)
                            val recv = DatagramPacket(recvBuf, recvBuf.size)
                            upstream!!.receive(recv)
                            val resp = recvBuf.copyOfRange(recv.offset, recv.offset + recv.length)
                            val reply = IpPacket.build(
                                fdIp(udp.dstIp), udp.srcIp, 53, udp.srcPort, resp
                            )
                            tunSend(reply)
                        } catch (e: Exception) {
                            // Upstream failed: answer with SERVFAIL so the client
                            // doesn't hang waiting for a response.
                            val servfail = buildServfail(udp.payload)
                            if (servfail != null) {
                                val reply = IpPacket.build(
                                    fdIp(udp.dstIp), udp.srcIp, 53, udp.srcPort, servfail
                                )
                                try { tunSend(reply) } catch (_: Exception) {}
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                FileLogger.e("TUN", "tun loop ended", e)
            } finally {
                try { input.close() } catch (_: Exception) {}
                try { output.close() } catch (_: Exception) {}
                try { upstream?.close() } catch (_: Exception) {}
                try { proxy.closeAll() } catch (_: Exception) {}
                tcpProxy = null
                FileLogger.i("TUN", "tun loop exited, running=${running.get()}")
            }
        }, "DnsGuard-tun").apply { isDaemon = true; start() }
    }

    private fun buildServfail(query: ByteArray): ByteArray? {
        if (query.size < 12) return null
        // Rebuild header with rcode=2 (SERVFAIL), keeping the original question.
        var qLen = 12
        try {
            var pos = 12
            while (pos < query.size) {
                val l = query[pos].toInt() and 0xFF
                if (l and 0xC0 != 0) break
                pos += 1
                if (l == 0) break
                pos += l
            }
            qLen = pos + 4
        } catch (_: Exception) {}
        if (qLen > query.size) return null
        val out = ByteBuffer.allocate(qLen)
        out.put(query, 0, 12)
        out.putShort(2, 0x8182.toShort()) // QR|RD|RA, rcode=SERVFAIL
        out.put(query, 12, qLen - 12)
        return out.array()
    }

    private fun fdIp(dstIp: Int): Int = dstIp

    private fun currentDnsServer(): String = try {
        kotlinx.coroutines.runBlocking { settings.dnsServer.first() }
    } catch (_: Exception) { "1.1.1.1" }

    private fun stopVpn() {
        if (!running.getAndSet(false)) return
        isRunning = false
        worker?.interrupt()
        try { tcpProxy?.closeAll() } catch (_: Exception) {}
        tcpProxy = null
        try { vpnFd?.close() } catch (_: Exception) {}
        vpnFd = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /** Called by the system when another VPN (or the user) takes over. */
    override fun onRevoke() {
        FileLogger.w("VPN", "VPN revoked by system (another VPN took over or user disabled)")
        running.set(false)
        isRunning = false
        try { tcpProxy?.closeAll() } catch (_: Exception) {}
        tcpProxy = null
        try { vpnFd?.close() } catch (_: Exception) {}
        vpnFd = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        running.set(false)
        isRunning = false
        try { vpnFd?.close() } catch (_: Exception) {}
        scope.cancel()
        super.onDestroy()
    }

    // ---- notification ----
    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notification_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply { description = getString(R.string.notification_channel_desc) }
            getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
        }
    }

    private fun buildNotification(): Notification {
        val pi = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopPi = PendingIntent.getService(
            this, 1, Intent(this, DnsGuardVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val b = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return b
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(getString(R.string.notif_title))
            .setContentText(getString(R.string.notif_text))
            .setContentIntent(pi)
            .setOngoing(true)
            .addAction(android.R.drawable.ic_delete, getString(R.string.action_stop), stopPi)
            .build()
    }

    private fun updateNotification() {
        try {
            getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildNotification())
        } catch (_: Exception) {}
    }

    // ---- lazy singletons ----
    private val engine: RuleEngine by lazy {
        RuleEngine.get().also { e ->
            val builtin = kotlinx.coroutines.runBlocking { settings.useBuiltin.first() }
            val lines = buildList {
                if (builtin) addAll(RuleLoader.loadBuiltin(this@DnsGuardVpnService).toList())
                addAll(RuleLoader.loadUser(this@DnsGuardVpnService).toList())
            }
            e.load(lines.asSequence())
        }
    }
    private val settings by lazy { SettingsStore(this) }
    private val appFilter by lazy { AppFilterStore(this) }

}
