package com.jackkd.dnsguard.net

import com.jackkd.dnsguard.dns.IpPacket
import java.nio.ByteBuffer

/** Minimal IPv4 + TCP codec for the user-space transparent proxy. */
object TcpPacket {

    const val FIN = 0x01
    const val SYN = 0x02
    const val RST = 0x04
    const val PSH = 0x08
    const val ACK = 0x10

    data class Segment(
        val srcIp: Int, val dstIp: Int,
        val srcPort: Int, val dstPort: Int,
        val seq: Long, val ack: Long,
        val flags: Int, val window: Int,
        val payload: ByteArray
    ) {
        val isSyn get() = flags and SYN != 0
        val isAck get() = flags and ACK != 0
        val isRst get() = flags and RST != 0
        val isFin get() = flags and FIN != 0
        val hasPayload get() = payload.isNotEmpty()
    }

    fun parse(raw: ByteArray): Segment? {
        if (raw.size < 20) return null
        val verIhl = raw[0].toInt() and 0xFF
        if (verIhl shr 4 != 4) return null
        val ihl = (verIhl and 0x0F) * 4
        if (ihl < 20 || raw.size < ihl + 20) return null
        if ((raw[9].toInt() and 0xFF) != 6) return null
        val frag = ((raw[6].toInt() and 0xFF) shl 8) or (raw[7].toInt() and 0xFF)
        if (frag and 0x1FFF != 0) return null
        val srcIp = u32(raw, 12)
        val dstIp = u32(raw, 16)
        var p = ihl
        val srcPort = u16(raw, p); p += 2
        val dstPort = u16(raw, p); p += 2
        val seq = (u32(raw, p).toLong() and 0xFFFFFFFFL); p += 4
        val ack = (u32(raw, p).toLong() and 0xFFFFFFFFL); p += 4
        val dataOffset = ((raw[p].toInt() and 0xFF) shr 4) * 4
        val flags = raw[p + 1].toInt() and 0xFF
        val window = u16(raw, p + 4)
        val tcpStart = p
        if (dataOffset < 20 || tcpStart + dataOffset > raw.size) return null
        val payload = raw.copyOfRange(tcpStart + dataOffset, raw.size)
        return Segment(srcIp, dstIp, srcPort, dstPort, seq, ack, flags, window, payload)
    }

    fun build(
        srcIp: Int, dstIp: Int, srcPort: Int, dstPort: Int,
        seq: Long, ack: Long, flags: Int, window: Int,
        payload: ByteArray
    ): ByteArray {
        val tcpHeaderLen = 20
        val tcpLen = tcpHeaderLen + payload.size
        val totalLen = 20 + tcpLen
        val out = ByteBuffer.allocate(totalLen)
        out.put(0x45.toByte()); out.put(0)
        out.putShort(totalLen.toShort()); out.putShort(0); out.putShort(0)
        out.put(64.toByte()); out.put(6.toByte()); out.putShort(0)
        out.putInt(srcIp); out.putInt(dstIp)
        val ipCsum = IpPacket.checksum(out.array(), 0, 20)
        out.put(10, (ipCsum shr 8).toByte()); out.put(11, ipCsum.toByte())
        out.putShort(srcPort.toShort()); out.putShort(dstPort.toShort())
        out.putInt(seq.toInt()); out.putInt(ack.toInt())
        out.put((tcpHeaderLen / 4 shl 4).toByte()); out.put(flags.toByte())
        out.putShort(window.toShort()); out.putShort(0); out.putShort(0)
        out.put(payload)
        val tcpCsum = tcpChecksum(srcIp, dstIp, out.array(), 20, tcpLen)
        out.put(20 + 16, (tcpCsum shr 8).toByte()); out.put(20 + 17, tcpCsum.toByte())
        return out.array()
    }

    private fun tcpChecksum(srcIp: Int, dstIp: Int, buf: ByteArray, offset: Int, tcpLen: Int): Int {
        val pseudo = ByteBuffer.allocate(12 + tcpLen)
        pseudo.putInt(srcIp).putInt(dstIp).put(0).put(6).putShort(tcpLen.toShort())
        val copy = buf.copyOfRange(offset, offset + tcpLen)
        copy[16] = 0; copy[17] = 0
        pseudo.put(copy)
        val arr = pseudo.array()
        return IpPacket.checksum(arr, 0, arr.size)
    }

    private fun u16(b: ByteArray, i: Int) = ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
    private fun u32(b: ByteArray, i: Int) =
        ((b[i].toInt() and 0xFF) shl 24) or ((b[i + 1].toInt() and 0xFF) shl 16) or
        ((b[i + 2].toInt() and 0xFF) shl 8) or (b[i + 3].toInt() and 0xFF)
}
