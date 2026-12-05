import '../../core/networking/api_client.dart';
import '../models/app_settings.dart';
import '../models/call_analysis_models.dart';
import '../models/file_analysis_models.dart';
import '../models/health_status.dart';
import '../models/history_item.dart';
import '../models/message_analysis_request.dart';
import '../models/risk_assessment.dart';
import '../models/threat_intelligence_models.dart';
import '../models/training_models.dart';

/// High-level API service for NeuroNix backend endpoints.
class SecurityApiService {
  SecurityApiService(this._client);

  final ApiClient _client;

  String get baseUrl => _client.baseUrl;

  void updateBaseUrl(String baseUrl) => _client.updateBaseUrl(baseUrl);

  Future<HealthStatus> checkHealth() async {
    try {
      final raw = await _client.getJson(
        '/health',
        timeout: const Duration(seconds: 6),
      );
      if (raw is Map<String, dynamic>) {
        return HealthStatus.fromJson(raw);
      }
      if (raw is Map) {
        return HealthStatus.fromJson(Map<String, dynamic>.from(raw));
      }
      return HealthStatus.disconnected(
        errorMessage: 'Unexpected status response from security service.',
      );
    } on ApiException catch (e) {
      return HealthStatus.disconnected(errorMessage: e.message);
    }
  }

  Future<RiskAssessment> analyzeMessage(MessageAnalysisRequest request) async {
    final raw = await _client.postJson('/api/analyze/message', request.toJson());
    final map = _asMap(raw);
    return RiskAssessment.fromJson(
      map,
      fallbackSourceType: 'message',
      fallbackTitle: _messageTitle(request),
    );
  }

  Future<FileHashCheckResult> checkFileHash(
    FileHashCheckRequest request,
  ) async {
    final raw = await _client.postJson(
      '/api/analyze/file/hash-check',
      request.toJson(),
    );
    return FileHashCheckResult.fromJson(
      _asMap(raw),
      filename: request.filename,
      sha256: request.sha256,
    );
  }

  Future<RiskAssessment> analyzeFile({
    required PickedFileData file,
    required bool externalUploadConsent,
    bool saveToHistory = true,
    String language = 'en',
  }) async {
    final raw = await _client.postMultipart(
      '/api/analyze/file',
      fileFieldName: 'file',
      filename: file.filename,
      bytes: file.bytes,
      mimeType: file.mimeType,
      fields: <String, String>{
        'external_upload_consent': externalUploadConsent.toString(),
        'save_to_history': saveToHistory.toString(),
        'language': language,
      },
    );
    return RiskAssessment.fromJson(
      _asMap(raw),
      fallbackSourceType: 'file',
      fallbackTitle: file.filename,
    );
  }

  Future<CallAnalysisResult> analyzeCall({
    required PickedFileData audioFile,
    String? callerPhone,
    String? callerName,
    bool isSavedContact = false,
    String? context,
    bool externalConsent = false,
    bool saveToHistory = true,
    String language = 'en',
  }) async {
    final fields = <String, String>{
      'is_saved_contact': isSavedContact.toString(),
      'external_consent': externalConsent.toString(),
      'save_to_history': saveToHistory.toString(),
      'language': language,
      if (callerPhone != null && callerPhone.trim().isNotEmpty)
        'caller_phone': callerPhone.trim(),
      if (callerName != null && callerName.trim().isNotEmpty)
        'caller_name': callerName.trim(),
      if (context != null && context.trim().isNotEmpty)
        'context': context.trim(),
    };

    final raw = await _client.postMultipart(
      '/api/analyze/call',
      fileFieldName: 'file',
      filename: audioFile.filename,
      bytes: audioFile.bytes,
      mimeType: audioFile.mimeType,
      fields: fields,
    );
    return CallAnalysisResult.fromJson(
      _asMap(raw),
      fallbackFilename: audioFile.filename,
    );
  }

  Future<List<HistoryItem>> fetchHistory({int limit = 50}) async {
    final raw = await _client.getJson(
      '/api/history',
      queryParams: <String, String>{'limit': '$limit'},
    );
    List<dynamic> items = const <dynamic>[];
    if (raw is List) {
      items = raw;
    } else if (raw is Map) {
      final candidate = raw['items'] ?? raw['history'] ?? raw['incidents'];
      if (candidate is List) {
        items = candidate;
      }
    }
    return items
        .whereType<Map<dynamic, dynamic>>()
        .map((m) => HistoryItem.fromJson(Map<String, dynamic>.from(m)))
        .toList();
  }

  Future<HistoryItem> fetchHistoryDetail(String id) async {
    final raw = await _client.getJson('/api/history/$id');
    return HistoryItem.fromJson(_asMap(raw));
  }

  Future<void> deleteHistoryItem(String id) async {
    await _client.deleteJson('/api/history/$id');
  }

  Future<void> clearHistory() async {
    await _client.deleteJson('/api/history');
  }

  Future<AppSettings> fetchSettings({AppSettings? localFallback}) async {
    final raw = await _client.getJson('/api/settings');
    return AppSettings.fromJson(_asMap(raw), localFallback: localFallback);
  }

  Future<AppSettings> updateSettings(AppSettings settings) async {
    final raw =
        await _client.putJson('/api/settings', settings.toBackendJson());
    final map = _asMap(raw);
    return map.isEmpty
        ? settings
        : AppSettings.fromJson(map, localFallback: settings);
  }

  Future<ThreatCorrelationResult> correlateThreatIntelligence(
    ThreatCorrelationRequest request,
  ) async {
    final raw = await _client.postJson(
      '/api/threat-intelligence/correlate',
      request.toJson(),
    );
    return ThreatCorrelationResult.fromJson(_asMap(raw));
  }

  Future<TrainingScenarioListResult> fetchTrainingScenarios({
    String? category,
    String language = 'en',
  }) async {
    final query = <String, String>{
      'language': language,
      if (category != null && category.trim().isNotEmpty)
        'category': category.trim(),
    };
    final raw = await _client.getJson(
      '/api/training/scenarios',
      queryParams: query,
    );
    return TrainingScenarioListResult.fromJson(_asMap(raw));
  }

  Future<TrainingSubmissionResult> submitTrainingAnswer({
    required String scenarioId,
    required String selectedOptionId,
    String language = 'en',
  }) async {
    final raw = await _client.postJson(
      '/api/training/submit',
      <String, dynamic>{
        'scenario_id': scenarioId,
        'selected_option_id': selectedOptionId,
        'language': language,
      },
    );
    return TrainingSubmissionResult.fromJson(_asMap(raw));
  }

  static Map<String, dynamic> _asMap(dynamic raw) {
    if (raw is Map<String, dynamic>) return raw;
    if (raw is Map) return Map<String, dynamic>.from(raw);
    return const <String, dynamic>{};
  }

  static String _messageTitle(MessageAnalysisRequest req) {
    if (req.senderName != null && req.senderName!.trim().isNotEmpty) {
      return 'Message from ${req.senderName!.trim()}';
    }
    if (req.senderPhone != null && req.senderPhone!.trim().isNotEmpty) {
      return 'Message from ${req.senderPhone!.trim()}';
    }
    if (req.sourcePlatform != null && req.sourcePlatform!.trim().isNotEmpty) {
      return '${req.sourcePlatform!.trim()} Message';
    }
    return 'Message Assessment';
  }
}
