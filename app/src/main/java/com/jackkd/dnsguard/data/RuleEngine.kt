package com.jackkd.dnsguard.data

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Holds the active DNS override rules. Domain matching supports exact names and
 * a leading "*." wildcard suffix. Rules are plain text: "<ip> <domain>" per line
 * (AdGuard/hosts style), '#' starts a comment.
 */
class RuleEngine private constructor() {

    @Volatile
    var enabled: Boolean = true
        private set

    private val exact = HashMap<String, String>()
    private val wildcard = ArrayList<Pair<String, String>>()

    /** Query log: most recent first, bounded. */
    data class Query(val domain: String, val action: String, val ip: String?, val time: Long)
    private val _log = ArrayDeque<Query>()
    val log: List<Query> get() = synchronized(_log) { _log.toList() }

    fun setEnabled(v: Boolean) { enabled = v }

    fun clear() { exact.clear(); wildcard.clear() }

    fun load(lines: Sequence<String>) {
        clear()
        for (raw in lines) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val parts = line.split(Regex("\\s+"), limit = 2)
            if (parts.size < 2) continue
            val ip = parts[0].trim()
            val domain = parts[1].trim().lowercase().removeSuffix(".")
            if (domain.isEmpty()) continue
            if (domain.startsWith("*.")) {
                wildcard.add(domain.substring(2) to ip)
            } else {
                exact[domain] = ip
            }
        }
    }

    /** Resolve a domain to an override IP, or null when no rule matches. */
    fun resolve(domain: String): String? {
        if (!enabled) return null
        val d = domain.lowercase().removeSuffix(".")
        exact[d]?.let { return it }
        for ((suffix, ip) in wildcard) {
            if (d == suffix || d.endsWith(".$suffix")) return ip
        }
        return null
    }

    fun ruleCount(): Int = exact.size + wildcard.size

    fun record(domain: String, action: String, ip: String?) {
        synchronized(_log) {
            _log.addFirst(Query(domain, action, ip, System.currentTimeMillis()))
            while (_log.size > MAX_LOG) _log.removeLast()
        }
    }

    fun clearLog() = synchronized(_log) { _log.clear() }

    companion object {
        private const val MAX_LOG = 300
        @Volatile
        private var instance: RuleEngine? = null
        fun get(): RuleEngine = instance ?: synchronized(this) {
            instance ?: RuleEngine().also { instance = it }
        }
    }
}
