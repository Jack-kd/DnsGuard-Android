package com.jackkd.dnsguard.util

import android.content.Context
import java.io.File

object RuleLoader {
    const val USER_RULES_FILE = "user_rules.txt"

    fun loadBuiltin(context: Context): Sequence<String> =
        context.assets.open("default_rules.txt").bufferedReader().lineSequence()

    fun loadUser(context: Context): Sequence<String> {
        val f = File(context.filesDir, USER_RULES_FILE)
        return if (f.exists()) f.readLines().asSequence() else emptySequence()
    }

    fun saveUser(context: Context, lines: List<String>) {
        File(context.filesDir, USER_RULES_FILE).writeText(lines.joinToString("\n"))
    }

    fun exportRules(context: Context): String {
        val sb = StringBuilder()
        loadBuiltin(context).forEach { sb.appendLine(it) }
        sb.appendLine()
        sb.appendLine("# ---- user rules ----")
        loadUser(context).forEach { sb.appendLine(it) }
        return sb.toString()
    }
}
