package com.jackkd.dnsguard.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val pending = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                val auto = com.jackkd.dnsguard.data.SettingsStore(context).autostart.first()
                if (auto && android.net.VpnService.prepare(context) == null) {
                    context.startForegroundService(
                        Intent(context, DnsGuardVpnService::class.java)
                            .setAction(DnsGuardVpnService.ACTION_START)
                    )
                }
            } catch (_: Exception) {}
            finally { pending.finish() }
        }
    }
}
