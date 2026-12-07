package com.jackkd.dnsguard.net

import android.os.Build

/**
 * Resolves the uid that owns a packet seen on the VPN interface.
 *
 * Primary path (API 29+): VpnService.getConnectionOwnerUid(Connection), the
 * official API designed for exactly this purpose — accurate even with Android's
 * per-app network isolation.
 * Fallback (< API 29): parse /proc/net/{tcp,udp} inode->uid mapping.
 */
object UidResolver {
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17
    private const val UNKNOWN = -1

    /** Official API. Returns -1 when it cannot resolve. */
    fun uidViaVpn(
        protocol: Int,
        localIp: String,
        localPort: Int,
        remoteIp: String,
        remotePort: Int
    ): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return UNKNOWN
        return try {
            // Use reflection: VpnService.Connection / getConnectionOwnerUid are
            // hidden from the compile-time SDK in some toolchains (API 29+).
            val connCls = Class.forName("android.net.VpnService\$Connection")
            val ctor = connCls.getConstructor(
                Int::class.javaPrimitiveType, String::class.java, Int::class.javaPrimitiveType,
                String::class.java, Int::class.javaPrimitiveType
            )
            val conn = ctor.newInstance(protocol, localIp, localPort, remoteIp, remotePort)
            val m = Class.forName("android.net.VpnService")
                .getMethod("getConnectionOwnerUid", connCls)
            m.invoke(null, conn) as Int
        } catch (e: Exception) {
            UNKNOWN
        }
    }

    /** Legacy fallback: build a localPort -> uid map from /proc. */
    fun buildPortUidMap(): Map<Int, Int> {
        val inodeToPort = HashMap<Long, Int>()
        parseProcNet("/proc/net/tcp", inodeToPort)
        parseProcNet("/proc/net/tcp6", inodeToPort)
        parseProcNet("/proc/net/udp", inodeToPort)
        parseProcNet("/proc/net/udp6", inodeToPort)
        if (inodeToPort.isEmpty()) return emptyMap()

        val inodeToUid = HashMap<Long, Int>()
        val procDir = java.io.File("/proc")
        val pids = procDir.listFiles { f -> f.isDirectory && f.name.all { it.isDigit() } }
            ?: return emptyMap()
        for (pidDir in pids) {
            val pid = pidDir.name.toIntOrNull() ?: continue
            val fdDir = java.io.File(pidDir, "fd")
            val fds = fdDir.listFiles() ?: continue
            for (fd in fds) {
                val link = try {
                    java.nio.file.Files.readSymbolicLink(fd.toPath()).toString()
                } catch (e: Exception) { continue }
                if (link.startsWith("socket:[") && link.endsWith("]")) {
                    val inode = link.substring(8, link.length - 1).toLongOrNull() ?: continue
                    if (inodeToPort.containsKey(inode)) inodeToUid[inode] = uidOfPid(pid)
                }
            }
        }
        val result = HashMap<Int, Int>()
        for ((inode, port) in inodeToPort) inodeToUid[inode]?.let { result[port] = it }
        return result
    }

    private fun uidOfPid(pid: Int): Int = try {
        java.io.BufferedReader(java.io.FileReader("/proc/$pid/status")).use { r ->
            r.lineSequence().firstOrNull { it.startsWith("Uid:") }
                ?.split(Regex("\\s+"))?.getOrNull(1)?.toInt() ?: UNKNOWN
        }
    } catch (e: Exception) { UNKNOWN }

    private fun parseProcNet(path: String, out: MutableMap<Long, Int>) {
        try {
            java.io.BufferedReader(java.io.FileReader(path)).use { r ->
                var first = true
                while (true) {
                    val line = r.readLine() ?: break
                    if (first) { first = false; continue }
                    val parts = line.trim().split(Regex("\\s+"))
                    if (parts.size < 10) continue
                    // tcp: 01=ESTABLISHED 02=SYN_SENT; udp: 07=UNCONN 01=ESTABLISHED
                    val local = parts[1]
                    val port = local.substringAfterLast(':').toInt(16)
                    val inode = parts[9].toLongOrNull() ?: continue
                    out[inode] = port
                }
            }
        } catch (e: Exception) { /* ignore */ }
    }

    /** Reverse-lookup package label for a uid (first package with that uid). */
    fun labelForUid(uid: Int, packages: List<Pair<String, Int>>): String? =
        packages.firstOrNull { it.second == uid }?.first
}
