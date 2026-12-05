import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../../../core/utilities/formatters.dart';
import '../../../core/utilities/sha256_util.dart';
import '../../../shared/models/file_analysis_models.dart';

enum IncomingIntentKind { fileIntent, sharedText }

class IncomingAndroidIntent {
  const IncomingAndroidIntent({
    required this.kind,
    this.uri,
    this.mimeType,
    this.sharedText,
  });

  factory IncomingAndroidIntent.fromMap(Map<String, dynamic> map) {
    final kindRaw = map['kind']?.toString();
    return IncomingAndroidIntent(
      kind: kindRaw == 'shared_text'
          ? IncomingIntentKind.sharedText
          : IncomingIntentKind.fileIntent,
      uri: map['uri']?.toString(),
      mimeType: map['mimeType']?.toString(),
      sharedText: map['text']?.toString(),
    );
  }

  final IncomingIntentKind kind;
  final String? uri;
  final String? mimeType;
  final String? sharedText;
}

class AndroidReadUriResult {
  const AndroidReadUriResult({
    required this.uri,
    required this.file,
  });

  final String uri;
  final PickedFileData file;
}

class PendingCallRecording {
  const PendingCallRecording({
    required this.uri,
    required this.name,
    required this.sizeBytes,
    required this.mimeType,
    required this.lastModifiedMs,
  });

  factory PendingCallRecording.fromJson(Map<String, dynamic> json) {
    return PendingCallRecording(
      uri: (json['uri'] ?? '').toString(),
      name: (json['name'] ?? 'recording').toString(),
      sizeBytes: json['sizeBytes'] is num
          ? (json['sizeBytes'] as num).round()
          : 0,
      mimeType: (json['mimeType'] ?? 'audio/wav').toString(),
      lastModifiedMs: json['lastModified'] is num
          ? (json['lastModified'] as num).round()
          : 0,
    );
  }

  final String uri;
  final String name;
  final int sizeBytes;
  final String mimeType;
  final int lastModifiedMs;
}

class CallMonitorState {
  const CallMonitorState({
    this.folderUri,
    this.mode = 'unsaved_only',
    this.requireConfirmation = true,
    this.deleteTempCopies = true,
    this.selectedNumbers = '',
    this.excludedNumbers = '',
    this.pendingRecordings = const <PendingCallRecording>[],
    this.lastScanMs = 0,
  });

  factory CallMonitorState.fromMap(Map<String, dynamic> map) {
    var pending = const <PendingCallRecording>[];
    final pendingRaw = map['pendingJson']?.toString();
    if (pendingRaw != null && pendingRaw.trim().isNotEmpty) {
      try {
        final decoded = jsonDecode(pendingRaw);
        if (decoded is List) {
          pending = decoded
              .whereType<Map<dynamic, dynamic>>()
              .map(
                (m) => PendingCallRecording.fromJson(
                  Map<String, dynamic>.from(m),
                ),
              )
              .toList();
        }
      } catch (_) {
        pending = const <PendingCallRecording>[];
      }
    }

    return CallMonitorState(
      folderUri: map['folderUri']?.toString(),
      mode: (map['mode'] ?? 'unsaved_only').toString(),
      requireConfirmation: map['requireConfirmation'] is bool
          ? map['requireConfirmation'] as bool
          : true,
      deleteTempCopies: map['deleteTempCopies'] is bool
          ? map['deleteTempCopies'] as bool
          : true,
      selectedNumbers: (map['selectedNumbers'] ?? '').toString(),
      excludedNumbers: (map['excludedNumbers'] ?? '').toString(),
      pendingRecordings: pending,
      lastScanMs: map['lastScanMs'] is num
          ? (map['lastScanMs'] as num).round()
          : 0,
    );
  }

  final String? folderUri;
  final String mode;
  final bool requireConfirmation;
  final bool deleteTempCopies;
  final String selectedNumbers;
  final String excludedNumbers;
  final List<PendingCallRecording> pendingRecordings;
  final int lastScanMs;
}

/// Platform-agnostic interface for Android-specific security integrations.
abstract class AndroidIntegrationService {
  bool get isSupportedOnCurrentPlatform;

  void setIncomingIntentListener(
    void Function(IncomingAndroidIntent intent)? listener,
  );
  Future<IncomingAndroidIntent?> consumeInitialIntent();
  Future<AndroidReadUriResult> readContentUri(String uri);
  Future<void> openFileWithChooser({
    required String uri,
    required String mimeType,
  });

  Future<CallMonitorState> getCallMonitorState();
  Future<CallMonitorState?> pickSafCallFolder();
  Future<CallMonitorState> updateCallMonitorRules({
    required String mode,
    required bool requireConfirmation,
    required bool deleteTempCopies,
    required String selectedNumbers,
    required String excludedNumbers,
  });
  Future<CallMonitorState> scanSafFolderNow();
  Future<void> clearPendingCallRecordings();
  Future<void> showSecurityNotification({
    required String title,
    required String body,
  });
}

AndroidIntegrationService createAndroidIntegrationService() {
  if (!kIsWeb && defaultTargetPlatform == TargetPlatform.android) {
    return AndroidMethodChannelIntegrationService();
  }
  return const UnsupportedAndroidIntegrationService();
}

class AndroidMethodChannelIntegrationService
    implements AndroidIntegrationService {
  AndroidMethodChannelIntegrationService() {
    _channel.setMethodCallHandler((call) async {
      if (call.method == 'onIncomingIntent' &&
          call.arguments is Map<dynamic, dynamic>) {
        final intent = IncomingAndroidIntent.fromMap(
          Map<String, dynamic>.from(call.arguments as Map<dynamic, dynamic>),
        );
        _listener?.call(intent);
      }
    });
  }

  static const MethodChannel _channel =
      MethodChannel('com.neuronix.app/android_integrations');

  void Function(IncomingAndroidIntent intent)? _listener;

  @override
  bool get isSupportedOnCurrentPlatform => true;

  @override
  void setIncomingIntentListener(
    void Function(IncomingAndroidIntent intent)? listener,
  ) {
    _listener = listener;
  }

  @override
  Future<IncomingAndroidIntent?> consumeInitialIntent() async {
    try {
      final res = await _channel
          .invokeMapMethod<String, dynamic>('consumeInitialIntent')
          .timeout(const Duration(milliseconds: 300), onTimeout: () => null);
      if (res == null) return null;
      return IncomingAndroidIntent.fromMap(res);
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  @override
  Future<AndroidReadUriResult> readContentUri(String uri) async {
    final res = await _channel.invokeMapMethod<String, dynamic>(
      'readContentUri',
      <String, dynamic>{'uri': uri},
    );
    if (res == null || res['bytes'] is! Uint8List) {
      throw StateError('Unable to read content from the selected URI.');
    }
    final filename = (res['name'] ?? 'shared_file').toString();
    final bytes = res['bytes'] as Uint8List;
    final mime = (res['mimeType'] ?? Formatters.guessMimeType(filename))
        .toString();
    return AndroidReadUriResult(
      uri: (res['uri'] ?? uri).toString(),
      file: PickedFileData(
        filename: filename,
        bytes: bytes,
        sha256: Sha256Util.hashBytes(bytes),
        mimeType: mime,
      ),
    );
  }

  @override
  Future<void> openFileWithChooser({
    required String uri,
    required String mimeType,
  }) async {
    await _channel.invokeMethod<bool>(
      'openFileWithChooser',
      <String, dynamic>{'uri': uri, 'mimeType': mimeType},
    );
  }

  @override
  Future<CallMonitorState> getCallMonitorState() async {
    try {
      final res = await _channel
          .invokeMapMethod<String, dynamic>('getCallMonitorState');
      return res == null
          ? const CallMonitorState()
          : CallMonitorState.fromMap(res);
    } on MissingPluginException {
      return const CallMonitorState();
    }
  }

  @override
  Future<CallMonitorState?> pickSafCallFolder() async {
    try {
      final res =
          await _channel.invokeMapMethod<String, dynamic>('pickSafCallFolder');
      return res == null ? null : CallMonitorState.fromMap(res);
    } on MissingPluginException {
      return null;
    }
  }

  @override
  Future<CallMonitorState> updateCallMonitorRules({
    required String mode,
    required bool requireConfirmation,
    required bool deleteTempCopies,
    required String selectedNumbers,
    required String excludedNumbers,
  }) async {
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>(
        'updateCallMonitorRules',
        <String, dynamic>{
          'mode': mode,
          'requireConfirmation': requireConfirmation,
          'deleteTempCopies': deleteTempCopies,
          'selectedNumbers': selectedNumbers,
          'excludedNumbers': excludedNumbers,
        },
      );
      return res == null
          ? const CallMonitorState()
          : CallMonitorState.fromMap(res);
    } on MissingPluginException {
      return const CallMonitorState();
    }
  }

  @override
  Future<CallMonitorState> scanSafFolderNow() async {
    try {
      final res =
          await _channel.invokeMapMethod<String, dynamic>('scanSafFolderNow');
      return res == null
          ? const CallMonitorState()
          : CallMonitorState.fromMap(res);
    } on MissingPluginException {
      return const CallMonitorState();
    }
  }

  @override
  Future<void> clearPendingCallRecordings() async {
    try {
      await _channel.invokeMethod<bool>('clearPendingCallRecordings');
    } on MissingPluginException {
      // No-op when native integration channel is absent.
    }
  }

  @override
  Future<void> showSecurityNotification({
    required String title,
    required String body,
  }) async {
    try {
      await _channel.invokeMethod<bool>(
        'showSecurityNotification',
        <String, dynamic>{'title': title, 'body': body},
      );
    } on MissingPluginException {
      // No-op when native integration channel is absent.
    } on PlatformException {
      // Notification permission or channel unavailable.
    }
  }
}

class UnsupportedAndroidIntegrationService
    implements AndroidIntegrationService {
  const UnsupportedAndroidIntegrationService();

  @override
  bool get isSupportedOnCurrentPlatform => false;

  @override
  void setIncomingIntentListener(
    void Function(IncomingAndroidIntent intent)? listener,
  ) {}

  @override
  Future<IncomingAndroidIntent?> consumeInitialIntent() async => null;

  @override
  Future<AndroidReadUriResult> readContentUri(String uri) {
    throw UnsupportedError('Content URI reading is only available on Android.');
  }

  @override
  Future<void> openFileWithChooser({
    required String uri,
    required String mimeType,
  }) {
    throw UnsupportedError('External app chooser is only available on Android.');
  }

  @override
  Future<CallMonitorState> getCallMonitorState() async =>
      const CallMonitorState();

  @override
  Future<CallMonitorState?> pickSafCallFolder() async => null;

  @override
  Future<CallMonitorState> updateCallMonitorRules({
    required String mode,
    required bool requireConfirmation,
    required bool deleteTempCopies,
    required String selectedNumbers,
    required String excludedNumbers,
  }) async =>
      const CallMonitorState();

  @override
  Future<CallMonitorState> scanSafFolderNow() async => const CallMonitorState();

  @override
  Future<void> clearPendingCallRecordings() async {}

  @override
  Future<void> showSecurityNotification({
    required String title,
    required String body,
  }) async {}
}
