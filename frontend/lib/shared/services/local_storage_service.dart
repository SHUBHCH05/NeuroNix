import 'dart:convert';

import '../../core/utilities/platform_bridge.dart';
import '../models/app_settings.dart';
import '../models/history_item.dart';

/// Local-first JSON persistence backed by browser localStorage on Web and
/// local JSON storage on IO/Android.
class LocalStorageService {
  LocalStorageService({PlatformBridge? bridge})
      : _bridge = bridge ?? createPlatformBridge();

  static const String _historyKey = 'neuronix_history_v1';
  static const String _settingsKey = 'neuronix_settings_v1';

  final PlatformBridge _bridge;

  Future<List<HistoryItem>> loadHistory() async {
    final raw = await _bridge.readStorage(_historyKey);
    if (raw == null || raw.trim().isEmpty) return <HistoryItem>[];
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! List) return <HistoryItem>[];
      return decoded
          .whereType<Map<dynamic, dynamic>>()
          .map((m) => HistoryItem.fromJson(Map<String, dynamic>.from(m)))
          .toList()
        ..sort((a, b) => b.createdAt.compareTo(a.createdAt));
    } catch (_) {
      return <HistoryItem>[];
    }
  }

  Future<void> saveHistory(List<HistoryItem> items) async {
    final encoded = jsonEncode(items.map((e) => e.toJson()).toList());
    await _bridge.writeStorage(_historyKey, encoded);
  }

  Future<void> clearHistory() async {
    await _bridge.removeStorage(_historyKey);
  }

  Future<AppSettings> loadSettings() async {
    final raw = await _bridge.readStorage(_settingsKey);
    if (raw == null || raw.trim().isEmpty) return const AppSettings();
    try {
      final decoded = jsonDecode(raw);
      if (decoded is Map) {
        return AppSettings.fromJson(Map<String, dynamic>.from(decoded));
      }
      return const AppSettings();
    } catch (_) {
      return const AppSettings();
    }
  }

  Future<void> saveSettings(AppSettings settings) async {
    await _bridge.writeStorage(_settingsKey, jsonEncode(settings.toJson()));
  }
}
