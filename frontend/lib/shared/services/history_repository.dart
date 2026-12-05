import '../../core/networking/api_client.dart';
import '../models/history_item.dart';
import '../models/risk_assessment.dart';
import 'local_storage_service.dart';
import 'security_api_service.dart';

/// Coordinates local-first history persistence with optional backend sync.
class HistoryRepository {
  HistoryRepository({
    required LocalStorageService localStorage,
    required SecurityApiService apiService,
  })  : _localStorage = localStorage,
        _apiService = apiService;

  final LocalStorageService _localStorage;
  final SecurityApiService _apiService;

  Future<List<HistoryItem>> loadLocal() => _localStorage.loadHistory();

  Future<List<HistoryItem>> recordAssessment(
    RiskAssessment assessment, {
    required String title,
    required bool syncedToBackend,
    int retentionDays = 30,
  }) async {
    final existing = await _localStorage.loadHistory();
    final item = HistoryItem.fromAssessment(
      assessment,
      title: title,
      syncedToBackend: syncedToBackend,
    );
    final merged = <HistoryItem>[
      item,
      ...existing.where((e) => e.id != item.id),
    ];
    final pruned = _applyRetention(merged, retentionDays);
    await _localStorage.saveHistory(pruned);
    return pruned;
  }

  Future<List<HistoryItem>> syncWithBackend({int retentionDays = 30}) async {
    final local = await _localStorage.loadHistory();
    try {
      final remote = await _apiService.fetchHistory();
      final byId = <String, HistoryItem>{
        for (final item in local) item.id: item,
      };
      for (final remoteItem in remote) {
        final existing = byId[remoteItem.id];
        byId[remoteItem.id] = HistoryItem(
          id: remoteItem.id,
          sourceType: remoteItem.sourceType,
          title: remoteItem.title,
          summary: remoteItem.summary.isNotEmpty
              ? remoteItem.summary
              : (existing?.summary ?? ''),
          riskCategory: remoteItem.riskCategory,
          riskScore: remoteItem.riskScore,
          createdAt: remoteItem.createdAt,
          syncedToBackend: true,
          assessment: remoteItem.assessment ?? existing?.assessment,
        );
      }
      final merged = byId.values.toList()
        ..sort((a, b) => b.createdAt.compareTo(a.createdAt));
      final pruned = _applyRetention(merged, retentionDays);
      await _localStorage.saveHistory(pruned);
      return pruned;
    } on ApiException {
      return local;
    }
  }

  Future<HistoryItem?> loadDetail(HistoryItem item) async {
    if (item.assessment != null) return item;
    if (!item.syncedToBackend || item.id.startsWith('local-')) return item;
    try {
      final detailed = await _apiService.fetchHistoryDetail(item.id);
      return detailed;
    } on ApiException {
      return item;
    }
  }

  Future<List<HistoryItem>> deleteItem(
    HistoryItem item, {
    required bool syncBackend,
  }) async {
    final local = await _localStorage.loadHistory();
    final updated = local.where((e) => e.id != item.id).toList();
    await _localStorage.saveHistory(updated);

    if (syncBackend && item.syncedToBackend && !item.id.startsWith('local-')) {
      try {
        await _apiService.deleteHistoryItem(item.id);
      } on ApiException {
        // Local deletion remains authoritative when offline.
      }
    }
    return updated;
  }

  Future<void> clearAll({required bool syncBackend}) async {
    await _localStorage.clearHistory();
    if (syncBackend) {
      try {
        await _apiService.clearHistory();
      } on ApiException {
        // Ignore remote failure if offline.
      }
    }
  }

  List<HistoryItem> _applyRetention(List<HistoryItem> items, int retentionDays) {
    final cutoff = DateTime.now().subtract(Duration(days: retentionDays));
    return items.where((item) => item.createdAt.isAfter(cutoff)).toList();
  }
}
