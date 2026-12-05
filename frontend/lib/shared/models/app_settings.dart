import '../../core/config/app_config.dart';
import '../../core/localization/app_language.dart';

/// User privacy, retention, consent, language, and backend sync preferences.
class AppSettings {
  const AppSettings({
    String? apiBaseUrl,
    this.preferredLanguage = AppLanguage.en,
    this.syncHistoryToBackend = true,
    this.saveHistoryByDefault = true,
    this.allowExternalFileUploadWithConsent = true,
    this.externalCallAnalysisConsent = false,
    this.retentionDays = 30,
    this.redactSensitivePreviews = true,
    this.preferredCallMonitorMode = 'unsaved_only',
    this.updatedAt,
  }) : _customApiBaseUrl = apiBaseUrl;

  factory AppSettings.fromJson(
    Map<String, dynamic> json, {
    AppSettings? localFallback,
  }) {
    final fallback = localFallback ?? const AppSettings();
    final retentionRaw =
        json['history_retention_days'] ?? json['retention_days'];
    final parsedRetention = retentionRaw is num
        ? retentionRaw.round().clamp(1, 365)
        : fallback.retentionDays;

    final rawUrl = json['api_base_url']?.toString().trim();
    final explicitlyCustomized = json['has_custom_api_base_url'] == true;
    final defaultUrl = AppConfig.defaultApiBaseUrl;

    String? resolvedCustomUrl = fallback._customApiBaseUrl;
    if (rawUrl != null && rawUrl.isNotEmpty) {
      final isStaleLocalDefault =
          rawUrl == AppConfig.localFallbackApiBaseUrl &&
              !explicitlyCustomized &&
              defaultUrl != AppConfig.localFallbackApiBaseUrl;
      if (!isStaleLocalDefault && rawUrl != defaultUrl) {
        resolvedCustomUrl = rawUrl;
      } else if (!isStaleLocalDefault && explicitlyCustomized) {
        resolvedCustomUrl = rawUrl;
      }
    }

    return AppSettings(
      apiBaseUrl: resolvedCustomUrl,
      preferredLanguage: json['preferred_language'] != null
          ? AppLanguage.fromCode(json['preferred_language'].toString())
          : fallback.preferredLanguage,
      syncHistoryToBackend: json['sync_history_to_backend'] is bool
          ? json['sync_history_to_backend'] as bool
          : fallback.syncHistoryToBackend,
      saveHistoryByDefault: json['save_history_by_default'] is bool
          ? json['save_history_by_default'] as bool
          : fallback.saveHistoryByDefault,
      allowExternalFileUploadWithConsent:
          (json['external_upload_consent_default'] ??
                  json['allow_external_file_upload_with_consent']) is bool
              ? (json['external_upload_consent_default'] ??
                  json['allow_external_file_upload_with_consent']) as bool
              : fallback.allowExternalFileUploadWithConsent,
      externalCallAnalysisConsent:
          json['external_call_analysis_consent'] is bool
              ? json['external_call_analysis_consent'] as bool
              : fallback.externalCallAnalysisConsent,
      retentionDays: parsedRetention,
      redactSensitivePreviews: json['redact_sensitive_previews'] is bool
          ? json['redact_sensitive_previews'] as bool
          : fallback.redactSensitivePreviews,
      preferredCallMonitorMode:
          (json['preferred_call_monitor_mode'] ??
                  fallback.preferredCallMonitorMode)
              .toString(),
      updatedAt: json['updated_at'] != null
          ? DateTime.tryParse(json['updated_at'].toString())
          : fallback.updatedAt,
    );
  }

  final String? _customApiBaseUrl;
  final AppLanguage preferredLanguage;
  final bool syncHistoryToBackend;
  final bool saveHistoryByDefault;
  final bool allowExternalFileUploadWithConsent;
  final bool externalCallAnalysisConsent;
  final int retentionDays;
  final bool redactSensitivePreviews;
  final String preferredCallMonitorMode;
  final DateTime? updatedAt;

  bool get hasCustomApiBaseUrl =>
      _customApiBaseUrl != null && _customApiBaseUrl.trim().isNotEmpty;

  String get apiBaseUrl => hasCustomApiBaseUrl
      ? _customApiBaseUrl!.trim()
      : AppConfig.defaultApiBaseUrl;

  AppSettings copyWith({
    String? apiBaseUrl,
    bool clearCustomApiBaseUrl = false,
    AppLanguage? preferredLanguage,
    bool? syncHistoryToBackend,
    bool? saveHistoryByDefault,
    bool? allowExternalFileUploadWithConsent,
    bool? externalCallAnalysisConsent,
    int? retentionDays,
    bool? redactSensitivePreviews,
    String? preferredCallMonitorMode,
    DateTime? updatedAt,
  }) {
    String? nextCustomUrl = _customApiBaseUrl;
    if (clearCustomApiBaseUrl) {
      nextCustomUrl = null;
    } else if (apiBaseUrl != null) {
      final trimmed = apiBaseUrl.trim();
      nextCustomUrl = (trimmed.isEmpty || trimmed == AppConfig.defaultApiBaseUrl)
          ? null
          : trimmed;
    }

    return AppSettings(
      apiBaseUrl: nextCustomUrl,
      preferredLanguage: preferredLanguage ?? this.preferredLanguage,
      syncHistoryToBackend: syncHistoryToBackend ?? this.syncHistoryToBackend,
      saveHistoryByDefault: saveHistoryByDefault ?? this.saveHistoryByDefault,
      allowExternalFileUploadWithConsent: allowExternalFileUploadWithConsent ??
          this.allowExternalFileUploadWithConsent,
      externalCallAnalysisConsent:
          externalCallAnalysisConsent ?? this.externalCallAnalysisConsent,
      retentionDays: retentionDays ?? this.retentionDays,
      redactSensitivePreviews:
          redactSensitivePreviews ?? this.redactSensitivePreviews,
      preferredCallMonitorMode:
          preferredCallMonitorMode ?? this.preferredCallMonitorMode,
      updatedAt: updatedAt ?? this.updatedAt,
    );
  }

  /// Local persistence representation (includes custom endpoint URL and sync toggle).
  Map<String, dynamic> toJson() {
    return <String, dynamic>{
      if (hasCustomApiBaseUrl) ...<String, dynamic>{
        'api_base_url': apiBaseUrl,
        'has_custom_api_base_url': true,
      },
      'sync_history_to_backend': syncHistoryToBackend,
      ...toBackendJson(),
      if (updatedAt != null) 'updated_at': updatedAt!.toIso8601String(),
    };
  }

  /// Exact payload accepted by `PUT /api/settings`.
  Map<String, dynamic> toBackendJson() {
    return <String, dynamic>{
      'save_history_by_default': saveHistoryByDefault,
      'external_upload_consent_default': allowExternalFileUploadWithConsent,
      'external_call_analysis_consent': externalCallAnalysisConsent,
      'history_retention_days': retentionDays,
      'redact_sensitive_previews': redactSensitivePreviews,
      'preferred_call_monitor_mode': preferredCallMonitorMode,
      'preferred_language': preferredLanguage.code,
    };
  }
}
