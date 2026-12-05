package com.neuronix.app

import android.content.Context
import android.net.Uri
import androidx.documentfile.provider.DocumentFile
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Periodic WorkManager task that inspects the user-selected SAF call recording
 * folder for newly added audio files without recording calls or altering originals.
 */
class CallRecordingScanWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val prefs = applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val treeUriRaw = prefs.getString(KEY_SAF_TREE_URI, null) ?: return Result.success()
        val monitorMode = prefs.getString(KEY_MONITOR_MODE, "unsaved_only") ?: "unsaved_only"
        if (monitorMode == "disabled") {
            return Result.success()
        }

        val treeUri = runCatching { Uri.parse(treeUriRaw) }.getOrNull() ?: return Result.success()
        val treeDoc = DocumentFile.fromTreeUri(applicationContext, treeUri) ?: return Result.success()
        if (!treeDoc.canRead()) {
            return Result.success()
        }

        val seenSet = prefs.getStringSet(KEY_SEEN_URIS, emptySet())?.toMutableSet() ?: mutableSetOf()
        val pendingRaw = prefs.getString(KEY_PENDING_RECORDINGS, "[]") ?: "[]"
        val pendingArray = runCatching { JSONArray(pendingRaw) }.getOrElse { JSONArray() }

        val supportedExt = setOf("mp3", "wav", "m4a", "aac")
        val children = treeDoc.listFiles()
        for (doc in children) {
            if (!doc.isFile) continue
            val name = doc.name ?: continue
            val ext = name.substringAfterLast('.', "").lowercase()
            if (ext !in supportedExt) continue

            val uriStr = doc.uri.toString()
            if (uriStr in seenSet) continue

            seenSet.add(uriStr)
            val entry = JSONObject().apply {
                put("uri", uriStr)
                put("name", name)
                put("sizeBytes", doc.length())
                put("mimeType", doc.type ?: "audio/$ext")
                put("lastModified", doc.lastModified())
                put("status", "pending_confirmation")
            }
            pendingArray.put(entry)
        }

        // Clean up any stale temp files created during inspection.
        val deleteTemps = prefs.getBoolean(KEY_DELETE_TEMPS, true)
        if (deleteTemps) {
            cleanupTempFiles(applicationContext)
        }

        prefs.edit()
            .putStringSet(KEY_SEEN_URIS, seenSet)
            .putString(KEY_PENDING_RECORDINGS, pendingArray.toString())
            .putLong(KEY_LAST_SCAN_MS, System.currentTimeMillis())
            .apply()

        return Result.success()
    }

    private fun cleanupTempFiles(context: Context) {
        val tempDir = File(context.cacheDir, "neuronix_call_temps")
        if (tempDir.exists() && tempDir.isDirectory) {
            tempDir.listFiles()?.forEach { file ->
                runCatching { file.delete() }
            }
        }
    }

    companion object {
        const val PREFS_NAME = "neuronix_android_prefs"
        const val KEY_SAF_TREE_URI = "saf_tree_uri"
        const val KEY_MONITOR_MODE = "call_monitor_mode"
        const val KEY_REQUIRE_CONFIRM = "call_require_confirm"
        const val KEY_DELETE_TEMPS = "call_delete_temps"
        const val KEY_SELECTED_NUMBERS = "call_selected_numbers"
        const val KEY_EXCLUDED_NUMBERS = "call_excluded_numbers"
        const val KEY_SEEN_URIS = "call_seen_uris"
        const val KEY_PENDING_RECORDINGS = "call_pending_recordings"
        const val KEY_LAST_SCAN_MS = "call_last_scan_ms"
        const val WORK_NAME = "neuronix_saf_call_scan"
    }
}
