package com.jackkd.dnsguard.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager

data class AppInfo(
    val packageName: String,
    val label: String,
    val uid: Int,
    val isSystem: Boolean
)

object AppRepository {
    /** List user-installed apps (with system apps flagged separately). */
    fun list(context: Context): List<AppInfo> {
        val pm = context.packageManager
        val result = mutableListOf<AppInfo>()
        for (pi in pm.getInstalledPackages(0)) {
            val ai: ApplicationInfo = pi.applicationInfo ?: continue
            // skip apps with no label / no code
            val label = try { ai.loadLabel(pm).toString() } catch (e: Exception) { pi.packageName }
            val isSystem = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            result.add(AppInfo(pi.packageName, label, ai.uid, isSystem))
        }
        return result.sortedWith(compareBy({ it.isSystem }, { it.label }))
    }

    /** Resolve selected package names to their uids. */
    fun uidsFor(context: Context, packages: Set<String>): Set<Int> {
        val pm = context.packageManager
        val uids = mutableSetOf<Int>()
        for (pkg in packages) {
            try { pm.getApplicationInfo(pkg, 0)?.let { uids.add(it.uid) } } catch (_: Exception) {}
        }
        return uids
    }
}
