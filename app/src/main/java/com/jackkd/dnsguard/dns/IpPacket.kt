package com.jackkd.dnsguard.dns

import java.nio.ByteBuffer

/** IPv4 + UDP helpers for the VPN tun interface. */
object IpPacket {

    data class UdpDatagram(
        val srcIp: Int, val dstIp: Int,
        val srcPort: Int, val dstPort: Int,
        val payload: ByteArray
    )

    /** Parse an IPv4/UDP datagram; returns null for non-UDP or fragmented packets. */
    fun parse(raw: ByteArray): UdpDatagram? {
        if (raw.size < 20) return null
        val verIhl = raw[0].toInt() and 0xFF
        if (verIhl shr 4 != 4) return null
        val ihl = (verIhl and 0x0F) * 4
        if (ihl < 20 || raw.size < ihl + 8) return null
        val protocol = raw[9].toInt() and 0xFF
        if (protocol != 17) return null // UDP
        val flagsFrag = ((raw[6].toInt() and 0xFF) shl 8) or (raw[7].toInt() and 0xFF)
        if (flagsFrag and 0x1FFF != 0) return null // fragmented: not supported

        val bb = ByteBuffer.wrap(raw)
        val srcIp = intAt(bb, 12)
        val dstIp = intAt(bb, 16)
        var p = ihl
        val srcPort = ((raw[p].toInt() and 0xFF) shl 8) or (raw[p + 1].toInt() and 0xFF); p += 2
        val dstPort = ((raw[p].toInt() and 0xFF) shl 8) or (raw[p + 1].toInt() and 0xFF); p += 2
        val udpLen = ((raw[p].toInt() and 0xFF) shl 8) or (raw[p + 1].toInt() and 0xFF); p += 2
        p += 2 // checksum
        if (udpLen < 8 || p + udpLen - 8 > raw.size) return null
        val payload = raw.copyOfRange(p, p + udpLen - 8)
        return UdpDatagram(srcIp, dstIp, srcPort, dstPort, payload)
    }

    /** Build a complete IPv4/UDP packet from a payload, with correct checksums. */
    fun build(srcIp: Int, dstIp: Int, srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val out = ByteBuffer.allocate(totalLen)

        // ---- IP header ----
        out.put(0x45.toByte())              // version 4, IHL 5
        out.put(0)                           // DSCP
        out.putShort(totalLen.toShort())
        out.putShort(0)                      // identification
        out.putShort(0)                      // flags / fragment offset
        out.put(64.toByte())                 // TTL
        out.put(17.toByte())                 // protocol UDP
        out.putShort(0)                      // IP checksum placeholder
        out.putInt(srcIp)
        out.putInt(dstIp)
        // IP header checksum
        val ipCsum = checksum(out.array(), 0, 20)
        out.put(10, (ipCsum shr 8).toByte())
        out.put(11, ipCsum.toByte())

        // ---- UDP header ----
        out.putShort(srcPort.toShort())
        out.putShort(dstPort.toShort())
        out.putShort(udpLen.toShort())
        out.putShort(0)                      // UDP checksum placeholder
        out.put(payload)

        // UDP checksum with pseudo-header (IPv4: optional but compute it properly)
        val udpCsum = udpChecksum(srcIp, dstIp, out.array(), 20, udpLen)
        val c = if (udpCsum == 0) 0xFFFF else udpCsum
        out.put(20 + 6, (c shr 8).toByte())
        out.put(20 + 7, c.toByte())
        return out.array()
    }

    private fun udpChecksum(srcIp: Int, dstIp: Int, buf: ByteArray, offset: Int, udpLen: Int): Int {
        val pseudo = ByteBuffer.allocate(12 + udpLen)
        pseudo.putInt(srcIp).putInt(dstIp).put(0).put(17).putShort(udpLen.toShort())
        // force zero checksum field in the UDP header copy
        val copy = buf.copyOfRange(offset, offset + udpLen)
        copy[6] = 0; copy[7] = 0
        pseudo.put(copy)
        return checksum(pseudo.array(), 0, pseudo.array().size)
    }

    /** Standard one's-complement 16-bit checksum. */
    fun checksum(buf: ByteArray, from: Int, len: Int): Int {
        var sum = 0L
        var i = from
        val end = from + len
        while (i + 1 < end) {
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (buf[i].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv().toInt() and 0xFFFF
    }

    private fun intAt(bb: ByteBuffer, pos: Int): Int {
        val b = bb.array()
        return ((b[pos].toInt() and 0xFF) shl 24) or ((b[pos + 1].toInt() and 0xFF) shl 16) or
               ((b[pos + 2].toInt() and 0xFF) shl 8) or (b[pos + 3].toInt() and 0xFF)
    }
}
