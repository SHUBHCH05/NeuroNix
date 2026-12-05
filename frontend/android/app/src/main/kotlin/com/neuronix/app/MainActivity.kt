package com.neuronix.app

import android.app.Activity
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.core.app.NotificationCompat
import androidx.documentfile.provider.DocumentFile
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import org.json.JSONArray
import java.io.ByteArrayOutputStream
import java.util.concurrent.TimeUnit

class MainActivity : FlutterActivity() {
    private val fileChannelName = "com.neuronix.app/files"
    private val integrationChannelName = "com.neuronix.app/android_integrations"

    private var integrationChannel: MethodChannel? = null
    private var pendingPickFileResult: MethodChannel.Result? = null
    private var pendingSafTreeResult: MethodChannel.Result? = null
    private var queuedIncomingPayload: Map<String, Any?>? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ensureNotificationChannel()
        captureIncomingIntent(intent, notifyFlutter = false)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        captureIncomingIntent(intent, notifyFlutter = true)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, fileChannelName)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "pickDocument" -> {
                        if (pendingPickFileResult != null) {
                            result.error("PICK_IN_PROGRESS", "A file picker dialog is already open.", null)
                            return@setMethodCallHandler
                        }
                        pendingPickFileResult = result
                        val openIntent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                            addCategory(Intent.CATEGORY_OPENABLE)
                            type = "*/*"
                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        }
                        startActivityForResult(openIntent, REQ_PICK_DOCUMENT)
                    }
                    else -> result.notImplemented()
                }
            }

        integrationChannel = MethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            integrationChannelName,
        ).also { channel ->
            channel.setMethodCallHandler { call, result ->
                when (call.method) {
                    "consumeInitialIntent" -> {
                        result.success(queuedIncomingPayload)
                        queuedIncomingPayload = null
                    }
                    "readContentUri" -> {
                        val uriRaw = call.argument<String>("uri")
                        if (uriRaw.isNullOrBlank()) {
                            result.error("INVALID_URI", "Missing content URI.", null)
                            return@setMethodCallHandler
                        }
                        handleReadContentUri(uriRaw, result)
                    }
                    "openFileWithChooser" -> {
                        val uriRaw = call.argument<String>("uri")
                        val mimeType = call.argument<String>("mimeType") ?: "*/*"
                        if (uriRaw.isNullOrBlank()) {
                            result.error("INVALID_URI", "Missing content URI.", null)
                            return@setMethodCallHandler
                        }
                        handleOpenFileWithChooser(uriRaw, mimeType, result)
                    }
                    "pickSafCallFolder" -> {
                        if (pendingSafTreeResult != null) {
                            result.error("SAF_IN_PROGRESS", "Folder selection is already open.", null)
                            return@setMethodCallHandler
                        }
                        pendingSafTreeResult = result
                        val safIntent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                            addFlags(
                                Intent.FLAG_GRANT_READ_URI_PERMISSION or
                                    Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION,
                            )
                        }
                        startActivityForResult(safIntent, REQ_PICK_SAF_TREE)
                    }
                    "getCallMonitorState" -> {
                        result.success(readCallMonitorState())
                    }
                    "updateCallMonitorRules" -> {
                        val mode = call.argument<String>("mode") ?: "unsaved_only"
                        val requireConfirm = call.argument<Boolean>("requireConfirmation") ?: true
                        val deleteTemps = call.argument<Boolean>("deleteTempCopies") ?: true
                        val selected = call.argument<String>("selectedNumbers") ?: ""
                        val excluded = call.argument<String>("excludedNumbers") ?: ""
                        saveCallMonitorRules(mode, requireConfirm, deleteTemps, selected, excluded)
                        result.success(readCallMonitorState())
                    }
                    "clearPendingCallRecordings" -> {
                        val prefs = getSharedPreferences(CallRecordingScanWorker.PREFS_NAME, Context.MODE_PRIVATE)
                        prefs.edit().putString(CallRecordingScanWorker.KEY_PENDING_RECORDINGS, "[]").apply()
                        result.success(true)
                    }
                    "scanSafFolderNow" -> {
                        result.success(scanSafFolderImmediately())
                    }
                    "showSecurityNotification" -> {
                        val title = call.argument<String>("title") ?: "NeuroNix Security Alert"
                        val body = call.argument<String>("body") ?: "Review security assessment details."
                        showLocalNotification(title, body)
                        result.success(true)
                    }
                    else -> result.notImplemented()
                }
            }
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_PICK_DOCUMENT) {
            val callback = pendingPickFileResult
            pendingPickFileResult = null
            if (callback == null) return
            if (resultCode != Activity.RESULT_OK || data?.data == null) {
                callback.success(null)
                return
            }
            handleReadContentUri(data.data.toString(), callback)
            return
        }

        if (requestCode == REQ_PICK_SAF_TREE) {
            val callback = pendingSafTreeResult
            pendingSafTreeResult = null
            if (callback == null) return
            if (resultCode != Activity.RESULT_OK || data?.data == null) {
                callback.success(null)
                return
            }
            val uri = data.data!!
            val takeFlags = Intent.FLAG_GRANT_READ_URI_PERMISSION
            runCatching {
                contentResolver.takePersistableUriPermission(uri, takeFlags)
            }.onFailure { err ->
                callback.error("SAF_PERMISSION_FAILED", "Could not persist folder permission: ${err.message}", null)
                return
            }
            val prefs = getSharedPreferences(CallRecordingScanWorker.PREFS_NAME, Context.MODE_PRIVATE)
            prefs.edit().putString(CallRecordingScanWorker.KEY_SAF_TREE_URI, uri.toString()).apply()
            scheduleCallMonitorWork()
            callback.success(readCallMonitorState())
        }
    }

    private fun captureIncomingIntent(incoming: Intent?, notifyFlutter: Boolean) {
        if (incoming == null) return
        val action = incoming.action ?: return
        if (action != Intent.ACTION_VIEW && action != Intent.ACTION_SEND) return

        val mime = incoming.type ?: ""
        if (action == Intent.ACTION_SEND && mime.startsWith("text/")) {
            val sharedText = incoming.getStringExtra(Intent.EXTRA_TEXT) ?: return
            val payload = mapOf<String, Any?>(
                "kind" to "shared_text",
                "text" to sharedText,
                "mimeType" to mime,
            )
            deliverOrQueueIntent(payload, notifyFlutter)
            return
        }

        val uri: Uri? = if (action == Intent.ACTION_VIEW) {
            incoming.data
        } else {
            @Suppress("DEPRECATION")
            incoming.getParcelableExtra(Intent.EXTRA_STREAM)
        }
        if (uri == null) return

        val payload = mapOf<String, Any?>(
            "kind" to "file_intent",
            "action" to action,
            "uri" to uri.toString(),
            "mimeType" to (contentResolver.getType(uri) ?: mime),
        )
        deliverOrQueueIntent(payload, notifyFlutter)
    }

    private fun deliverOrQueueIntent(payload: Map<String, Any?>, notifyFlutter: Boolean) {
        if (notifyFlutter && integrationChannel != null) {
            integrationChannel?.invokeMethod("onIncomingIntent", payload)
        } else {
            queuedIncomingPayload = payload
        }
    }

    private fun handleReadContentUri(uriRaw: String, result: MethodChannel.Result) {
        val uri = runCatching { Uri.parse(uriRaw) }.getOrNull()
        if (uri == null) {
            result.error("INVALID_URI", "Malformed file URI.", null)
            return
        }
        try {
            var displayName = "shared_file"
            var reportedSize = -1L
            contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (nameIdx >= 0) {
                        displayName = cursor.getString(nameIdx) ?: displayName
                    }
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                        reportedSize = cursor.getLong(sizeIdx)
                    }
                }
            }
            if (reportedSize > MAX_READ_BYTES) {
                result.error("FILE_TOO_LARGE", "File exceeds the 25 MB inspection limit.", null)
                return
            }

            val bytes = contentResolver.openInputStream(uri)?.use { input ->
                val buffer = ByteArrayOutputStream()
                val chunk = ByteArray(16 * 1024)
                var total = 0
                while (true) {
                    val read = input.read(chunk)
                    if (read <= 0) break
                    total += read
                    if (total > MAX_READ_BYTES) {
                        result.error("FILE_TOO_LARGE", "File exceeds the 25 MB inspection limit.", null)
                        return
                    }
                    buffer.write(chunk, 0, read)
                }
                buffer.toByteArray()
            } ?: run {
                result.error("UNREADABLE_URI", "Unable to open file stream for inspection.", null)
                return
            }

            val resolvedMime = contentResolver.getType(uri) ?: "application/octet-stream"
            result.success(
                mapOf(
                    "uri" to uriRaw,
                    "name" to displayName,
                    "mimeType" to resolvedMime,
                    "bytes" to bytes,
                ),
            )
        } catch (sec: SecurityException) {
            result.error(
                "URI_PERMISSION_EXPIRED",
                "Read permission for this file expired. Please share or select the file again.",
                sec.message,
            )
        } catch (err: Exception) {
            result.error("READ_FAILED", "Failed to read file safely: ${err.message}", null)
        }
    }

    private fun handleOpenFileWithChooser(
        uriRaw: String,
        mimeType: String,
        result: MethodChannel.Result,
    ) {
        val uri = runCatching { Uri.parse(uriRaw) }.getOrNull()
        if (uri == null) {
            result.error("INVALID_URI", "Malformed file URI.", null)
            return
        }
        try {
            val viewIntent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, mimeType)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            val matches = packageManager.queryIntentActivities(viewIntent, 0)
                .filter { it.activityInfo.packageName != packageName }
            if (matches.isEmpty()) {
                result.error(
                    "NO_COMPATIBLE_APP",
                    "No compatible application was found on this device for $mimeType.",
                    null,
                )
                return
            }

            val chooser = Intent.createChooser(viewIntent, "Open file with").apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                putExtra(
                    Intent.EXTRA_EXCLUDE_COMPONENTS,
                    arrayOf(ComponentName(this@MainActivity, MainActivity::class.java)),
                )
            }
            startActivity(chooser)
            result.success(true)
        } catch (sec: SecurityException) {
            result.error(
                "URI_PERMISSION_EXPIRED",
                "Permission to access the original file expired before opening.",
                sec.message,
            )
        } catch (notFound: ActivityNotFoundException) {
            result.error(
                "NO_COMPATIBLE_APP",
                "No compatible application could open this file type.",
                notFound.message,
            )
        } catch (err: Exception) {
            result.error("OPEN_FAILED", "Could not open file: ${err.message}", null)
        }
    }

    private fun scheduleCallMonitorWork() {
        val request = PeriodicWorkRequestBuilder<CallRecordingScanWorker>(15, TimeUnit.MINUTES)
            .build()
        WorkManager.getInstance(applicationContext).enqueueUniquePeriodicWork(
            CallRecordingScanWorker.WORK_NAME,
            ExistingPeriodicWorkPolicy.UPDATE,
            request,
        )
    }

    private fun saveCallMonitorRules(
        mode: String,
        requireConfirm: Boolean,
        deleteTemps: Boolean,
        selectedNumbers: String,
        excludedNumbers: String,
    ) {
        val prefs = getSharedPreferences(CallRecordingScanWorker.PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit()
            .putString(CallRecordingScanWorker.KEY_MONITOR_MODE, mode)
            .putBoolean(CallRecordingScanWorker.KEY_REQUIRE_CONFIRM, requireConfirm)
            .putBoolean(CallRecordingScanWorker.KEY_DELETE_TEMPS, deleteTemps)
            .putString(CallRecordingScanWorker.KEY_SELECTED_NUMBERS, selectedNumbers)
            .putString(CallRecordingScanWorker.KEY_EXCLUDED_NUMBERS, excludedNumbers)
            .apply()

        if (mode == "disabled") {
            WorkManager.getInstance(applicationContext).cancelUniqueWork(CallRecordingScanWorker.WORK_NAME)
        } else if (prefs.getString(CallRecordingScanWorker.KEY_SAF_TREE_URI, null) != null) {
            scheduleCallMonitorWork()
        }
    }

    private fun scanSafFolderImmediately(): Map<String, Any?> {
        val prefs = getSharedPreferences(CallRecordingScanWorker.PREFS_NAME, Context.MODE_PRIVATE)
        val treeUriRaw = prefs.getString(CallRecordingScanWorker.KEY_SAF_TREE_URI, null)
            ?: return readCallMonitorState()
        val treeUri = runCatching { Uri.parse(treeUriRaw) }.getOrNull()
            ?: return readCallMonitorState()
        val treeDoc = DocumentFile.fromTreeUri(applicationContext, treeUri)
        if (treeDoc == null || !treeDoc.canRead()) {
            return readCallMonitorState()
        }

        val seenSet = prefs.getStringSet(CallRecordingScanWorker.KEY_SEEN_URIS, emptySet())?.toMutableSet()
            ?: mutableSetOf()
        val pendingRaw = prefs.getString(CallRecordingScanWorker.KEY_PENDING_RECORDINGS, "[]") ?: "[]"
        val pendingArray = runCatching { JSONArray(pendingRaw) }.getOrElse { JSONArray() }
        val supportedExt = setOf("mp3", "wav", "m4a", "aac")

        for (doc in treeDoc.listFiles()) {
            if (!doc.isFile) continue
            val name = doc.name ?: continue
            val ext = name.substringAfterLast('.', "").lowercase()
            if (ext !in supportedExt) continue
            val uriStr = doc.uri.toString()
            if (uriStr in seenSet) continue
            seenSet.add(uriStr)
            pendingArray.put(
                org.json.JSONObject().apply {
                    put("uri", uriStr)
                    put("name", name)
                    put("sizeBytes", doc.length())
                    put("mimeType", doc.type ?: "audio/$ext")
                    put("lastModified", doc.lastModified())
                    put("status", "pending_confirmation")
                },
            )
        }

        prefs.edit()
            .putStringSet(CallRecordingScanWorker.KEY_SEEN_URIS, seenSet)
            .putString(CallRecordingScanWorker.KEY_PENDING_RECORDINGS, pendingArray.toString())
            .putLong(CallRecordingScanWorker.KEY_LAST_SCAN_MS, System.currentTimeMillis())
            .apply()
        return readCallMonitorState()
    }

    private fun readCallMonitorState(): Map<String, Any?> {
        val prefs = getSharedPreferences(CallRecordingScanWorker.PREFS_NAME, Context.MODE_PRIVATE)
        return mapOf(
            "folderUri" to prefs.getString(CallRecordingScanWorker.KEY_SAF_TREE_URI, null),
            "mode" to (prefs.getString(CallRecordingScanWorker.KEY_MONITOR_MODE, "unsaved_only") ?: "unsaved_only"),
            "requireConfirmation" to prefs.getBoolean(CallRecordingScanWorker.KEY_REQUIRE_CONFIRM, true),
            "deleteTempCopies" to prefs.getBoolean(CallRecordingScanWorker.KEY_DELETE_TEMPS, true),
            "selectedNumbers" to (prefs.getString(CallRecordingScanWorker.KEY_SELECTED_NUMBERS, "") ?: ""),
            "excludedNumbers" to (prefs.getString(CallRecordingScanWorker.KEY_EXCLUDED_NUMBERS, "") ?: ""),
            "pendingJson" to (prefs.getString(CallRecordingScanWorker.KEY_PENDING_RECORDINGS, "[]") ?: "[]"),
            "lastScanMs" to prefs.getLong(CallRecordingScanWorker.KEY_LAST_SCAN_MS, 0L),
        )
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Security Alerts",
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                description = "High and critical risk notifications from NeuroNix"
            }
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }
    }

    private fun showLocalNotification(title: String, body: String) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        manager.notify((System.currentTimeMillis() % 100000).toInt(), notification)
    }

    companion object {
        private const val REQ_PICK_DOCUMENT = 4101
        private const val REQ_PICK_SAF_TREE = 4102
        private const val MAX_READ_BYTES = 25 * 1024 * 1024
        private const val CHANNEL_ID = "neuronix_security_alerts"
    }
}
