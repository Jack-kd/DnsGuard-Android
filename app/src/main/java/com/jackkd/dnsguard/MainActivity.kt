package com.jackkd.dnsguard

import android.Manifest
import android.content.Intent
import android.provider.Settings
import android.net.Uri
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
import com.jackkd.dnsguard.log.FileLogger
import com.jackkd.dnsguard.ui.theme.DnsGuardTheme
import com.jackkd.dnsguard.ui.screens.MainScreen

class MainActivity : ComponentActivity() {

    private val vpnLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        FileLogger.i("UI", "VPN permission result=${result.resultCode} (OK=$RESULT_OK)")
        if (result.resultCode == RESULT_OK) startVpn()
        else {
            FileLogger.w("UI", "VPN permission denied -> opening app settings")
            openPermissionSettings()
        }
    }

    private val notifLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* proceed regardless */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        FileLogger.init(this)
        FileLogger.i("LIFECYCLE", "MainActivity.onCreate, sdk=${Build.VERSION.SDK_INT}")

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
                        onToggle = { toggleVpn() },
                        onOpenSettings = { openPermissionSettings() },
                        hasVpnPermission = { hasVpnPermission() },
                        hasNotifPermission = { hasNotificationPermission() }
                    )
                }
            }
        }
    }

    private fun toggleVpn() {
        FileLogger.i("UI", "toggleVpn, currentlyRunning=${DnsGuardVpnService.isRunning}")
        if (DnsGuardVpnService.isRunning) {
            FileLogger.i("UI", "-> stopping VPN")
            stopService(Intent(this, DnsGuardVpnService::class.java).setAction(DnsGuardVpnService.ACTION_STOP))
        } else {
            FileLogger.i("UI", "-> preparing VPN")
            prepareAndStart()
        }
    }

    /** Open this app's system settings page so the user can grant permissions. */
    fun openPermissionSettings() {
        try {
            val i = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.parse("package:$packageName")
            }
            startActivity(i)
            FileLogger.i("UI", "opened app details settings")
        } catch (e: Exception) {
            FileLogger.e("UI", "failed to open settings", e)
        }
    }

    /** Whether VPN permission is currently granted (prepare()==null means granted). */
    fun hasVpnPermission(): Boolean = VpnService.prepare(this) == null

    /** Whether POST_NOTIFICATIONS is granted (or not required). */
    fun hasNotificationPermission(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
        ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED

    private fun startVpn() {
        FileLogger.i("UI", "startVpn called")
        val i = Intent(this, DnsGuardVpnService::class.java).setAction(DnsGuardVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(i) else startService(i)
    }

    private fun prepareAndStart() {
        val intent = VpnService.prepare(this)
        FileLogger.i("UI", "VpnService.prepare -> ${if (intent == null) "already granted" else "needs permission"}")
        if (intent != null) vpnLauncher.launch(intent) else startVpn()
    }

    override fun onStart() { super.onStart(); FileLogger.i("LIFECYCLE", "MainActivity.onStart") }
    override fun onResume() { super.onResume(); FileLogger.i("LIFECYCLE", "MainActivity.onResume") }
    override fun onPause() { super.onPause(); FileLogger.i("LIFECYCLE", "MainActivity.onPause") }
    override fun onDestroy() { FileLogger.i("LIFECYCLE", "MainActivity.onDestroy"); super.onDestroy() }
}
