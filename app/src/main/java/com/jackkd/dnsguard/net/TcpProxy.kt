package com.jackkd.dnsguard.net

import com.jackkd.dnsguard.log.FileLogger

import com.jackkd.dnsguard.net.TcpPacket.Segment
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * User-space transparent TCP proxy.
 *
 * For each TCP connection seen on the tun device it opens a real SocketChannel
 * to the original destination, relays bytes both ways, and records observable
 * metadata (TLS SNI, plain HTTP requests) into CaptureStore.
 *
 * This is the foundation of "filter + capture in one VPN": no second VPN (such
 * as a separate packet-sniffer app) is needed.
 */
class TcpProxy(
    private val tunWrite: (ByteArray) -> Unit,
    private val tunIp: Int,
    private val onCapture: (Capture) -> Unit,
    private val protect: (java.nio.channels.SocketChannel) -> Boolean,
    private val resolveUid: (clientPort: Int) -> Int,
    private val shouldCapture: (uid: Int) -> Boolean
) {
    data class Capture(
        val type: String,      // "HTTP" | "SNI" | "CONNECT"
        val host: String,
        val detail: String,
        val time: Long = System.currentTimeMillis()
    )

    private data class Conn(
        val key: String,
        val clientIp: Int,
        val clientPort: Int,
        val serverIp: Int,
        val serverPort: Int,
        val channel: SocketChannel,
        val uid: Int = -1,
        val captureAllowed: Boolean = true,
        var serverIss: Long,        // next sequence number we send to client
        var clientAck: Long,        // ack we send back to client
        var connected: Boolean = false,
        var pending: ByteArray = ByteArray(0),
        var sniSeen: Boolean = false,
        var httpBuffer: ByteArray = ByteArray(0),
        val pumpLock: Any = Any()
    )

    private val conns = ConcurrentHashMap<String, Conn>()
    private val seq = AtomicLong(System.currentTimeMillis())
    private val pumpThread = Thread({
        while (!Thread.currentThread().isInterrupted) {
            try {
                for ((k, c) in conns) pumpServer(c, k)
                Thread.sleep(20)
            } catch (e: InterruptedException) { break }
            catch (e: Exception) { /* keep pumping */ }
        }
    }, "TcpProxy-pump").apply { isDaemon = true }

    init { pumpThread.start() }

    /** Handle one inbound TCP segment from the tun device. */
    fun onSegment(seg: Segment) {
        val key = connKey(seg.srcIp, seg.srcPort, seg.dstIp, seg.dstPort)
        var c = conns[key]
        if (seg.isSyn && seg.payload.isEmpty()) {
            // close any stale connection with same key
            c?.let { closeConn(it, key) }
            c = openConnection(seg, key) ?: return
        }
        if (c == null) return

        if (seg.isRst) { closeConn(c, key); return }
        if (seg.isFin) { closeConn(c, key); return }

        if (seg.hasPayload) {
            // client -> server
            try {
                writeAll(c.channel, seg.payload)
                inspectClientData(c, seg.payload)
            } catch (e: Exception) {
                closeConn(c, key); return
            }
            // Send ACK to client
            c.clientAck = (seg.seq + seg.payload.size) and 0xFFFFFFFFL
            sendAck(c)
        } else if (seg.isAck) {
            // pure ACK from client; nothing to do except keep state
        }

        // pump any data arriving from the real server
        pumpServer(c, key)
    }

    private fun openConnection(seg: Segment, key: String): Conn? = try {
        val ch = SocketChannel.open()
        protect(ch)   // exclude this socket from the VPN tunnel to avoid a loop
        ch.configureBlocking(false)
        val addr = InetSocketAddress(ipToString(seg.dstIp), seg.dstPort)
        ch.connect(addr)
        val iss = seq.getAndIncrement()
        val uid = resolveUid(seg.srcPort)
        val allowed = shouldCapture(uid)
        val c = Conn(
            key = key,
            clientIp = seg.srcIp, clientPort = seg.srcPort,
            serverIp = seg.dstIp, serverPort = seg.dstPort,
            channel = ch, uid = uid, captureAllowed = allowed,
            serverIss = iss,
            clientAck = (seg.seq + 1) and 0xFFFFFFFFL
        )
        conns[key] = c
        FileLogger.i("TCP", "OPEN $key -> ${ipToString(seg.dstIp)}:${seg.dstPort}, uid=$uid, capture=$allowed")
        // SYN-ACK back to client
        sendSynAck(c)
        if (allowed) onCapture(Capture("CONNECT", ipToString(seg.dstIp), "port=${seg.dstPort} uid=$uid"))
        c
    } catch (e: Exception) {
        null
    }

    private fun pumpServer(c: Conn, key: String) = synchronized(c.pumpLock) {
        if (!c.channel.isConnected) {
            // finish non-blocking connect
            try { if (!c.channel.finishConnect()) return } catch (e: Exception) { closeConn(c, key); return }
            c.connected = true
        }
        val localBuf = ByteBuffer.allocateDirect(16 * 1024)
        while (true) {
            localBuf.clear()
            val n = try { c.channel.read(localBuf) } catch (e: Exception) { -1 }
            if (n <= 0) {
                if (n < 0) closeConn(c, key)
                break
            }
            val data = ByteArray(n)
            localBuf.flip(); localBuf.get(data)
            // server -> client
            tunWrite(TcpPacket.build(
                tunIp, c.clientIp, c.serverPort, c.clientPort,
                c.serverIss, c.clientAck, TcpPacket.PSH or TcpPacket.ACK, 65535, data
            ))
            c.serverIss = (c.serverIss + n) and 0xFFFFFFFFL
        }
    }

    private fun sendSynAck(c: Conn) {
        tunWrite(TcpPacket.build(
            tunIp, c.clientIp, c.serverPort, c.clientPort,
            c.serverIss, c.clientAck, TcpPacket.SYN or TcpPacket.ACK, 65535, ByteArray(0)
        ))
        c.serverIss = (c.serverIss + 1) and 0xFFFFFFFFL
    }

    private fun sendAck(c: Conn) {
        tunWrite(TcpPacket.build(
            tunIp, c.clientIp, c.serverPort, c.clientPort,
            c.serverIss, c.clientAck, TcpPacket.ACK, 65535, ByteArray(0)
        ))
    }

    /** Inspect client payload for TLS SNI and plain HTTP request line. */
    private fun inspectClientData(c: Conn, data: ByteArray) {
        if (!c.captureAllowed) return
        // TLS ClientHello -> SNI
        if (!c.sniSeen && data.size > 5 && (data[0].toInt() and 0xFF) == 0x16) {
            parseSni(data)?.let { sni ->
                c.sniSeen = true
                FileLogger.i("CAPTURE", "SNI=$sni -> ${ipToString(c.serverIp)}:${c.serverPort}")
                onCapture(Capture("SNI", sni, "TLS → ${ipToString(c.serverIp)}:${c.serverPort}"))
            }
        }
        // Plain HTTP request
        if (data.size > 4) {
            val head = String(data, 0, minOf(data.size, 2048), Charsets.ISO_8859_1)
            if (head.startsWith("GET ") || head.startsWith("POST ") || head.startsWith("PUT ") ||
                head.startsWith("HEAD ") || head.startsWith("DELETE ")) {
                val firstLine = head.lineSequence().firstOrNull() ?: ""
                var host = ipToString(c.serverIp)
                val hostMatch = Regex("(?i)\\r?\\nHost:\\s*([^\\r\\n]+)").find(head)
                if (hostMatch != null) host = hostMatch.groupValues[1].trim()
                FileLogger.i("CAPTURE", "HTTP $host : $firstLine")
                onCapture(Capture("HTTP", host, firstLine))
            }
        }
    }

    /** Extract SNI hostname from a TLS ClientHello record. */
    private fun parseSni(data: ByteArray): String? { return try {
        if (data.size < 43 || data[0] != 0x16.toByte()) return null
        val type = data[5].toInt() and 0xFF
        if (type != 0x01) return null // ClientHello
        // handshake length (3 bytes at 6..8), then client version(2) + random(32) = 34
        var p = 9 + 34
        if (p + 2 > data.size) return null
        val sessionLen = data[p].toInt() and 0xFF; p += 1 + sessionLen
        if (p + 2 > data.size) return null
        val cipherLen = ((data[p].toInt() and 0xFF) shl 8) or (data[p + 1].toInt() and 0xFF); p += 2 + cipherLen
        if (p + 1 > data.size) return null
        val compLen = data[p].toInt() and 0xFF; p += 1 + compLen
        if (p + 2 > data.size) return null
        val extLen = ((data[p].toInt() and 0xFF) shl 8) or (data[p + 1].toInt() and 0xFF); p += 2
        val extEnd = minOf(p + extLen, data.size)
        while (p + 4 <= extEnd) {
            val extType = ((data[p].toInt() and 0xFF) shl 8) or (data[p + 1].toInt() and 0xFF); p += 2
            val extDataLen = ((data[p].toInt() and 0xFF) shl 8) or (data[p + 1].toInt() and 0xFF); p += 2
            if (extType == 0x0000) { // server_name
                if (p + 5 > data.size) break
                val listLen = ((data[p].toInt() and 0xFF) shl 8) or (data[p + 1].toInt() and 0xFF)
                var q = p + 2
                val qEnd = minOf(q + listLen, data.size)
                if (q + 3 <= qEnd) {
                    val nameType = data[q].toInt() and 0xFF; q += 1
                    val nameLen = ((data[q].toInt() and 0xFF) shl 8) or (data[q + 1].toInt() and 0xFF); q += 2
                    if (nameType == 0 && q + nameLen <= data.size) {
                        return String(data, q, nameLen, Charsets.US_ASCII)
                    }
                }
            }
            p += extDataLen
        }
        null
    } catch (e: Exception) { null } }

    private fun writeAll(ch: SocketChannel, data: ByteArray) {
        val bb = ByteBuffer.wrap(data)
        while (bb.hasRemaining()) ch.write(bb)
    }

    private fun closeConn(c: Conn, key: String) {
        FileLogger.i("TCP", "CLOSE $key")
        conns.remove(key)
        try { c.channel.close() } catch (_: Exception) {}
        tunWrite(TcpPacket.build(
            tunIp, c.clientIp, c.serverPort, c.clientPort,
            c.serverIss, c.clientAck, TcpPacket.FIN or TcpPacket.ACK, 65535, ByteArray(0)
        ))
    }

    fun closeAll() {
        pumpThread.interrupt()
        for ((k, c) in conns) closeConn(c, k)
    }

    private fun connKey(sip: Int, sp: Int, dip: Int, dp: Int): String =
        "$sip:$sp>$dip:$dp"

    private fun ipToString(ip: Int) = "${ip shr 24 and 0xFF}.${ip shr 16 and 0xFF}.${ip shr 8 and 0xFF}.${ip and 0xFF}"
}
