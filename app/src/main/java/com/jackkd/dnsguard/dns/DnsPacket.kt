package com.jackkd.dnsguard.dns

import java.nio.ByteBuffer

/** Minimal DNS codec: parses the first question and can build an A-record answer. */
object DnsPacket {

    data class Question(val name: String, val type: Int, val qclass: Int)

    /**
     * Parse the first question name from a raw DNS message.
     * Returns null when the packet is not a well-formed query.
     */
    fun parseQuestion(raw: ByteArray): Question? {
        if (raw.size < 12) return null
        val bb = ByteBuffer.wrap(raw)
        val id = bb.short.toInt() and 0xFFFF
        val flags = bb.short.toInt() and 0xFFFF
        val qd = bb.short.toInt() and 0xFFFF
        // Only handle standard queries (QR bit == 0) with at least one question.
        if (flags and 0x8000 != 0 || qd < 1) return null
        // skip AN, NS, AR
        bb.short; bb.short; bb.short

        val sb = StringBuilder()
        var hops = 0
        try {
            while (true) {
                if (bb.position() >= raw.size) return null
                val len = bb.get().toInt() and 0xFF
                if (len == 0) break
                if (len and 0xC0 != 0) return null // compression pointer in question: unsupported
                if (bb.position() + len > raw.size) return null
                if (sb.isNotEmpty()) sb.append('.')
                for (i in 0 until len) sb.append(bb.get().toChar())
                if (++hops > 40) return null
            }
            if (bb.remaining() < 4) return null
            val type = bb.short.toInt() and 0xFFFF
            val qclass = bb.short.toInt() and 0xFFFF
            if (sb.isEmpty()) return null
            return Question(sb.toString().lowercase(), type, qclass)
        } catch (e: Exception) {
            return null
        }
    }

    /**
     * Build a DNS response answering the query with a single A record pointing at [ipv4].
     * The question section from the original query is copied verbatim.
     */
    fun buildAResponse(query: ByteArray, ipv4: Int): ByteArray? {
        val q = parseQuestion(query) ?: return null
        val qnameEnd = findQuestionEnd(query) ?: return null
        val out = ByteBuffer.allocate(qnameEnd + 2 + 2 + 16)
        val src = ByteBuffer.wrap(query)
        val id = src.short
        out.putShort(id)                 // transaction id
        out.putShort(0x8180.toShort())   // QR=1, Opcode=0, AA=0, RD=1, RA=1, rcode=0
        out.putShort(1)                  // QDCOUNT
        out.putShort(1)                  // ANCOUNT
        out.putShort(0)                  // NSCOUNT
        out.putShort(0)                  // ARCOUNT
        // copy original question (QNAME + QTYPE + QCLASS)
        out.put(query, 12, qnameEnd - 12)
        // answer
        out.putShort(0xC00C.toShort())   // NAME = pointer to offset 12
        out.putShort(0x0001)             // TYPE A
        out.putShort(0x0001)             // CLASS IN
        out.putInt(60)                   // TTL
        out.putShort(0x0004)             // RDLENGTH
        out.putInt(ipv4)                 // RDATA
        return out.array()
    }

    /**
     * Build a DNS response with rcode=NXDOMAIN (3): the queried name does not exist.
     * No answer records are included, so the client fails resolution immediately —
     * cleaner than redirecting to an arbitrary public IP.
     */
    fun buildNxdomainResponse(query: ByteArray): ByteArray? {
        val qnameEnd = findQuestionEnd(query) ?: return null
        val out = ByteBuffer.allocate(qnameEnd + 10)
        val src = ByteBuffer.wrap(query)
        val id = src.short
        out.putShort(id)                       // transaction id
        out.putShort(0x8183.toShort())         // QR=1, RD=1, RA=1, rcode=3 (NXDOMAIN)
        out.putShort(1)                        // QDCOUNT
        out.putShort(0)                        // ANCOUNT
        out.putShort(0)                        // NSCOUNT
        out.putShort(0)                        // ARCOUNT
        out.put(query, 12, qnameEnd - 12)      // echo original question
        return out.array()
    }

    /** Offset just past the first question section. */
    private fun findQuestionEnd(raw: ByteArray): Int? {
        var pos = 12
        try {
            while (pos < raw.size) {
                val len = raw[pos].toInt() and 0xFF
                if (len and 0xC0 != 0) return null
                pos += 1
                if (len == 0) break
                pos += len
            }
            return pos + 4 // QTYPE + QCLASS
        } catch (e: Exception) {
            return null
        }
    }

    fun ipv4ToInt(ip: String): Int? = try {
        val p = ip.split('.').map { it.toInt() }
        if (p.size != 4 || p.any { it < 0 || it > 255 }) null
        else ((p[0] shl 24) or (p[1] shl 16) or (p[2] shl 8) or p[3])
    } catch (e: Exception) { null }
}
