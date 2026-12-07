package com.jackkd.dnsguard.data

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Ring buffer of captured connections (SNI / HTTP / CONNECT). */
class CaptureStore private constructor() {
    data class Entry(val type: String, val host: String, val detail: String, val time: Long = System.currentTimeMillis())

    private val max = 500
    private val items = ArrayDeque<Entry>()
    private val lock = Any()

    fun add(e: Entry) = synchronized(lock) {
        items.addFirst(e)
        while (items.size > max) items.removeLast()
    }

    val all: List<Entry> get() = synchronized(lock) { items.toList() }

    fun clear() = synchronized(lock) { items.clear() }

    /** Export as a plain-text capture suitable for analysis. */
    fun exportText(): String {
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault())
        val sb = StringBuilder()
        sb.appendLine("# DnsGuard capture export")
        sb.appendLine("# generated: ${fmt.format(Date())}")
        sb.appendLine("# entries: ${all.size}")
        sb.appendLine()
        for (e in all) {
            sb.appendLine("[${fmt.format(Date(e.time))}] ${e.type} ${e.host} ${e.detail}")
        }
        return sb.toString()
    }

    companion object {
        @Volatile private var inst: CaptureStore? = null
        fun get(): CaptureStore = inst ?: synchronized(this) { inst ?: CaptureStore().also { inst = it } }
    }
}
