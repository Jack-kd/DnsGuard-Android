package com.jackkd.dnsguard.log

import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.LinkedBlockingQueue

/**
 * Writes a detailed, timestamped trace to the public Download/DnsGuard folder.
 * Uses MediaStore on Android 10+ (scoped storage) and a plain File below that.
 * Logging is async and buffered so it never blocks the VPN data path.
 */
object FileLogger {
    private const val DIR = "DnsGuard"
    private const val PREFIX = "dnsguard_"
    private val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.getDefault())
    private val fileFmt = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.getDefault())
    private val queue = LinkedBlockingQueue<String>()
    private var context: Context? = null
    private var started = false
    private var sessionTag = ""
    @Volatile private var enabled = false
    val isRecording: Boolean get() = enabled

    fun init(ctx: Context) {
        context = ctx.applicationContext
        if (started) return
        started = true
        sessionTag = fileFmt.format(Date())
        Thread({
            while (true) {
                val line = queue.take()
                try { append(line) } catch (_: Exception) {}
            }
        }, "DnsGuard-logger").apply { isDaemon = true; start() }
        i("SYS", "FileLogger ready (not recording). sdk=${Build.VERSION.SDK_INT}")
    }

    /** Begin a fresh full-trace log session. */
    fun startRecording() {
        sessionTag = fileFmt.format(Date())
        enabled = true
        i("SYS", "========== RECORDING START ==========")
        i("SYS", "DnsGuard session=$sessionTag, sdk=${Build.VERSION.SDK_INT}")
    }

    /** Stop recording and seal the log. */
    fun stopRecording() {
        if (!enabled) return
        i("SYS", "========== RECORDING STOP ==========")
        enabled = false
    }

    fun setEnabled(v: Boolean) { if (v) startRecording() else stopRecording() }

    fun i(tag: String, msg: String) = log("I", tag, msg)
    fun w(tag: String, msg: String) = log("W", tag, msg)
    fun e(tag: String, msg: String, t: Throwable? = null) {
        log("E", tag, msg + (t?.let { " | ${it.javaClass.simpleName}: ${it.message}\n${android.util.Log.getStackTraceString(it)}" } ?: ""))
    }

    private fun log(level: String, tag: String, msg: String) {
        if (!enabled) return
        val line = "${fmt.format(Date())} [$level][$tag] $msg"
        queue.offer(line)
    }

    private fun fileName() = "${PREFIX}${sessionTag}.log"

    private fun append(line: String) {
        val ctx = context ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val resolver = ctx.contentResolver
            val collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
            // find existing file
            val projection = arrayOf(MediaStore.Downloads._ID)
            val sel = "${MediaStore.Downloads.DISPLAY_NAME}=?"
            val cursor = resolver.query(collection, projection, sel, arrayOf(fileName()), null)
            val uri: Uri
            if (cursor != null && cursor.moveToFirst()) {
                val id = cursor.getLong(cursor.getColumnIndexOrThrow(MediaStore.Downloads._ID))
                cursor.close()
                uri = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY, id)
            } else {
                cursor?.close()
                val values = android.content.ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, fileName())
                    put(MediaStore.Downloads.MIME_TYPE, "text/plain")
                    put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/$DIR")
                    put(MediaStore.Downloads.IS_PENDING, 1)
                }
                uri = resolver.insert(collection, values) ?: return
                values.clear(); values.put(MediaStore.Downloads.IS_PENDING, 0)
                resolver.update(uri, values, null, null)
            }
            resolver.openOutputStream(uri, "wa")?.use { it.write((line + "\n").toByteArray()) }
        } else {
            @Suppress("DEPRECATION")
            val dir = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), DIR)
            if (!dir.exists()) dir.mkdirs()
            FileOutputStream(File(dir, fileName()), true).use { it.write((line + "\n").toByteArray()) }
        }
    }
}
