package com.jackkd.dnsguard.data

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.dataStore by preferencesDataStore("dnsguard_settings")

class SettingsStore(private val context: Context) {
    companion object {
        private val KEY_AUTOSTART = booleanPreferencesKey("autostart")
        private val KEY_USE_BUILTIN = booleanPreferencesKey("use_builtin_rules")
        private val KEY_BLOCK_IP = stringPreferencesKey("block_ip")
        private val KEY_DNS_SERVER = stringPreferencesKey("dns_server")
    }

    val autostart: Flow<Boolean> = context.dataStore.data.map { it[KEY_AUTOSTART] ?: false }
    val useBuiltin: Flow<Boolean> = context.dataStore.data.map { it[KEY_USE_BUILTIN] ?: true }
    val blockIp: Flow<String> = context.dataStore.data.map { it[KEY_BLOCK_IP] ?: "127.0.0.1" }
    val dnsServer: Flow<String> = context.dataStore.data.map { it[KEY_DNS_SERVER] ?: "1.1.1.1" }

    suspend fun setAutostart(v: Boolean) = context.dataStore.edit { it[KEY_AUTOSTART] = v }
    suspend fun setUseBuiltin(v: Boolean) = context.dataStore.edit { it[KEY_USE_BUILTIN] = v }
    suspend fun setBlockIp(v: String) = context.dataStore.edit { it[KEY_BLOCK_IP] = v }
    suspend fun setDnsServer(v: String) = context.dataStore.edit { it[KEY_DNS_SERVER] = v }
}
