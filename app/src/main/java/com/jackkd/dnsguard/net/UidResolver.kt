package com.jackkd.dnsguard.net

import java.io.BufferedReader
import java.io.FileReader

/**
 * Resolves the owner uid of a TCP connection from its local port.
 *
 * Strategy:
 *  1) On API 29+ the tun fd can be queried with VpnService.getConnectionOwnerUid
 *     (handled by the caller, which has the fd). Here we implement the portable
 *     fallback: parse /proc/net/tcp{,6} for a socket in ESTABLISHED/SYN_SENT whose
 *     local port matches, then read /proc/<pid>/fd to find owner uid.
 *  2) Falls back to -1 (unknown) when not resolvable.
 */
object UidResolver {

    /** Map of localPort -> uid built from /proc/net/tcp and /proc/<pid>/fd. */
    fun buildPortUidMap(): Map<Int, Int> {
        val inodeToPort = HashMap<Long, Int>()
        parseProcNet("/proc/net/tcp", inodeToPort)
        parseProcNet("/proc/net/tcp6", inodeToPort)
        if (inodeToPort.isEmpty()) return emptyMap()

        val inodeToUid = HashMap<Long, Int>()
        val procDir = java.io.File("/proc")
        val pids = procDir.listFiles { f -> f.isDirectory && f.name.all { it.isDigit() } } ?: return emptyMap()
        for (pidDir in pids) {
            val pid = pidDir.name.toIntOrNull() ?: continue
            val fdDir = java.io.File(pidDir, "fd")
            val fds = fdDir.listFiles() ?: continue
            for (fd in fds) {
                val link = try { java.nio.file.Files.readSymbolicLink(fd.toPath()).toString() } catch (e: Exception) { continue }
                // socket:[123456]
                if (link.startsWith("socket:[") && link.endsWith("]")) {
                    val inode = link.substring(8, link.length - 1).toLongOrNull() ?: continue
                    if (inodeToPort.containsKey(inode)) {
                        inodeToUid[inode] = uidOfPid(pid)
                    }
                }
            }
        }
        val result = HashMap<Int, Int>()
        for ((inode, port) in inodeToPort) {
            inodeToUid[inode]?.let { result[port] = it }
        }
        return result
    }

    private fun uidOfPid(pid: Int): Int {
        return try {
            BufferedReader(FileReader("/proc/$pid/status")).use { r ->
                r.lineSequence().firstOrNull { it.startsWith("Uid:") }
                    ?.split(Regex("\\s+"))?.getOrNull(1)?.toInt() ?: -1
            }
        } catch (e: Exception) { -1 }
    }

    private fun parseProcNet(path: String, out: MutableMap<Long, Int>) {
        try {
            BufferedReader(FileReader(path)).use { r ->
                var first = true
                while (true) {
                    val line = r.readLine() ?: break
                    if (first) { first = false; continue }
                    val parts = line.trim().split(Regex("\\s+"))
                    if (parts.size < 10) continue
                    // state 01 = ESTABLISHED, 02 = SYN_SENT
                    if (parts[3] != "01" && parts[3] != "02") continue
                    val local = parts[1] // hex IP:PORT
                    val portHex = local.substringAfterLast(':')
                    val port = portHex.toInt(16)
                    val inode = parts[9].toLongOrNull() ?: continue
                    out[inode] = port
                }
            }
        } catch (e: Exception) { /* cannot read: leave empty */ }
    }
}
