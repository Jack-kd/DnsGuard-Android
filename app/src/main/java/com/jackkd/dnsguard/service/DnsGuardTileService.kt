package com.jackkd.dnsguard.service

import android.annotation.TargetApi
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.Toast

@TargetApi(Build.VERSION_CODES.N)
class DnsGuardTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        updateTile()
    }

    override fun onClick() {
        super.onClick()
        if (DnsGuardVpnService.isRunning) {
            startService(Intent(this, DnsGuardVpnService::class.java).setAction(DnsGuardVpnService.ACTION_STOP))
        } else {
            val intent = VpnService.prepare(this)
            if (intent != null) {
                Toast.makeText(this, "请先在应用中授权 VPN 连接", Toast.LENGTH_LONG).show()
                startActivity(Intent(this, com.jackkd.dnsguard.MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            } else {
                startService(Intent(this, DnsGuardVpnService::class.java).setAction(DnsGuardVpnService.ACTION_START))
            }
        }
        updateTile()
    }

    private fun updateTile() {
        val tile = qsTile ?: return
        tile.state = if (DnsGuardVpnService.isRunning) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = getString(com.jackkd.dnsguard.R.string.qs_tile_label)
        try { tile.updateTile() } catch (_: Exception) {}
    }
}
