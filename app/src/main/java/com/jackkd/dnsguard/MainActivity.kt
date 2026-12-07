package com.jackkd.dnsguard

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import com.jackkd.dnsguard.service.DnsGuardVpnService
import com.jackkd.dnsguard.ui.theme.DnsGuardTheme
import com.jackkd.dnsguard.ui.screens.MainScreen

class MainActivity : ComponentActivity() {

    private val vpnLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) startVpn()
    }

    private val notifLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* proceed regardless */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED) {
            notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        setContent {
            DnsGuardTheme {
                Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    MainScreen(
                        isRunningProvider = { DnsGuardVpnService.isRunning },
                        blockedProvider = { DnsGuardVpnService.blockedCount },
                        onToggle = { toggleVpn() }
                    )
                }
            }
        }
    }

    private fun toggleVpn() {
        if (DnsGuardVpnService.isRunning) stopService(Intent(this, DnsGuardVpnService::class.java).setAction(DnsGuardVpnService.ACTION_STOP))
        else prepareAndStart()
    }

    private fun startVpn() {
        val i = Intent(this, DnsGuardVpnService::class.java).setAction(DnsGuardVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(i) else startService(i)
    }

    private fun prepareAndStart() {
        val intent = VpnService.prepare(this)
        if (intent != null) vpnLauncher.launch(intent) else startVpn()
    }
}
