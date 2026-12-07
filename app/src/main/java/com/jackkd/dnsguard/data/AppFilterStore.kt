package com.jackkd.dnsguard.data

import android.content.Context
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.appFilterDataStore by preferencesDataStore("dnsguard_app_filter")

/** Stores the set of package names whose traffic should be captured. */
class AppFilterStore(private val context: Context) {
    companion object {
        private val KEY_SELECTED = stringSetPreferencesKey("selected_packages")
        private val KEY_ENABLED = stringSetPreferencesKey("filter_enabled_marker")
        private val KEY_FILTER_ON = stringSetPreferencesKey("filter_on_marker")
    }

    val selectedPackages: Flow<Set<String>> =
        context.appFilterDataStore.data.map { it[KEY_SELECTED] ?: emptySet() }

    suspend fun setSelected(pkgs: Set<String>) =
        context.appFilterDataStore.edit { it[KEY_SELECTED] = pkgs }

    suspend fun clear() = context.appFilterDataStore.edit { it.remove(KEY_SELECTED) }
}
