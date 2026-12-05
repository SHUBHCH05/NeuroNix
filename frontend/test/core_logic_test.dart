import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:neuronix/core/config/app_config.dart';
import 'package:neuronix/core/constants/app_constants.dart';
import 'package:neuronix/core/localization/app_language.dart';
import 'package:neuronix/core/localization/app_strings.dart';
import 'package:neuronix/core/localization/strings_en.dart';
import 'package:neuronix/core/localization/strings_hi.dart';
import 'package:neuronix/core/localization/strings_mr.dart';
import 'package:neuronix/core/networking/api_client.dart';
import 'package:neuronix/core/networking/http_transport.dart';
import 'package:neuronix/core/utilities/formatters.dart';
import 'package:neuronix/core/utilities/platform_bridge.dart';
import 'package:neuronix/core/utilities/sha256_util.dart';
import 'package:neuronix/shared/models/app_settings.dart';
import 'package:neuronix/shared/models/call_analysis_models.dart';
import 'package:neuronix/shared/models/file_analysis_models.dart';
import 'package:neuronix/shared/models/risk_assessment.dart';
import 'package:neuronix/shared/models/threat_intelligence_models.dart';
import 'package:neuronix/shared/models/training_models.dart';
import 'package:neuronix/shared/services/history_repository.dart';
import 'package:neuronix/shared/services/local_storage_service.dart';
import 'package:neuronix/shared/services/security_api_service.dart';

class _StubTransport implements HttpTransport {
  @override
  Future<HttpResponseData> request({
    required String method,
    required Uri uri,
    Map<String, String>? headers,
    String? body,
    Duration timeout = const Duration(seconds: 30),
  }) async {
    if (uri.path == '/api/analyze/file/hash-check') {
      return HttpResponseData(
        statusCode: 200,
        body: jsonEncode(<String, dynamic>{
          'known_threat': false,
          'consent_required': true,
          'privacy_explanation': 'Unknown hash; explicit consent required.',
        }),
      );
    }
    return const HttpResponseData(statusCode: 200, body: '[]');
  }

  @override
  Future<HttpResponseData> postMultipart({
    required Uri uri,
    required String fileFieldName,
    required String filename,
    required Uint8List bytes,
    required String mimeType,
    Map<String, String> fields = const <String, String>{},
    Duration timeout = const Duration(seconds: 90),
  }) async {
    return HttpResponseData(
      statusCode: 200,
      body: jsonEncode(<String, dynamic>{
        'incident_id': 'file-1',
        'risk_category': 'Suspicious',
        'risk_score': 55,
        'explanation': 'Archive contains executable script.',
        'confirmed_indicators': <String>[],
        'suspicious_indicators': <String>['Embedded script detected'],
        'recommended_actions': <String>['Do not open untrusted archives.'],
        'created_at': '2026-12-05T10:00:00Z',
      }),
    );
  }
}

class _MemoryBridge implements PlatformBridge {
  final Map<String, String> _map = <String, String>{};

  @override
  bool get isAndroidPlatform => false;

  @override
  bool get isWebPlatform => false;

  @override
  Future<String?> exportTextFile({
    required String filename,
    required String content,
    String mimeType = 'application/json',
  }) async =>
      filename;

  @override
  Future<RawPickedFile?> pickFile({
    required List<String> allowedExtensions,
  }) async =>
      null;

  @override
  Future<String?> readStorage(String key) async => _map[key];

  @override
  Future<void> removeStorage(String key) async => _map.remove(key);

  @override
  Stream<RawPickedFile> watchDroppedFiles() =>
      const Stream<RawPickedFile>.empty();

  @override
  Future<void> writeStorage(String key, String value) async {
    _map[key] = value;
  }
}

void main() {
  test('Sha256Util matches standard test vectors', () {
    expect(
      Sha256Util.hashUtf8(''),
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(
      Sha256Util.hashUtf8('abc'),
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
    expect(
      Sha256Util.hashUtf8(
        'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
      ),
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    );
  });

  test('Formatters sanitizes provider names', () {
    expect(
      Formatters.sanitizeDisplayLabel('Gemini and VirusTotal via FastAPI'),
      'AI Security Analysis and File Threat Intelligence via Security Service',
    );
  });

  test('RiskAssessment and HistoryRepository handle local persistence',
      () async {
    final api = SecurityApiService(ApiClient(transport: _StubTransport()));
    final storage = LocalStorageService(bridge: _MemoryBridge());
    final repo = HistoryRepository(localStorage: storage, apiService: api);

    final hashCheck = await api.checkFileHash(
      const FileHashCheckRequest(
        sha256: 'abc',
        filename: 'invoice.pdf',
        fileSize: 1200,
        mimeType: 'application/pdf',
      ),
    );
    expect(hashCheck.consentRequired, true);

    final assessment = RiskAssessment.fromJson(<String, dynamic>{
      'incident_id': 'inc-99',
      'risk_category': 'Inconclusive',
      'risk_score': 35,
      'explanation': 'Partial metadata only.',
      'created_at': DateTime.now().toIso8601String(),
    });
    expect(assessment.riskCategory, RiskCategory.inconclusive);

    final afterRecord = await repo.recordAssessment(
      assessment,
      title: 'invoice.pdf',
      syncedToBackend: false,
    );
    expect(afterRecord.length, 1);

    final afterDelete = await repo.deleteItem(
      afterRecord.first,
      syncBackend: false,
    );
    expect(afterDelete.isEmpty, true);
  });

  test('CallAnalysisResult and AppSettings parse M3 schemas', () {
    final call = CallAnalysisResult.fromJson(<String, dynamic>{
      'incident_id': 'call-1',
      'filename': 'sample.wav',
      'transcription_status': 'skipped_no_consent',
      'risk_category': 'Inconclusive',
      'risk_score': 30,
      'suspicious_statements': <String>[],
      'explanation': 'Metadata only.',
      'created_at': '2026-12-05T11:30:00Z',
    });
    expect(call.transcriptionStatus, 'skipped_no_consent');
    expect(call.assessment.riskCategory, RiskCategory.inconclusive);

    final settings = AppSettings.fromJson(<String, dynamic>{
      'save_history_by_default': false,
      'external_upload_consent_default': true,
      'external_call_analysis_consent': true,
      'history_retention_days': 90,
      'redact_sensitive_previews': true,
      'preferred_call_monitor_mode': 'all_calls',
    });
    expect(settings.retentionDays, 90);
    expect(settings.toBackendJson()['preferred_call_monitor_mode'], 'all_calls');
  });

  test('ThreatCorrelationResult and Training models parse M5 schemas', () {
    final correlation = ThreatCorrelationResult.fromJson(<String, dynamic>{
      'query_indicators': <String, List<String>>{
        'phone_numbers': <String>['+1-555-0199'],
      },
      'total_related': 1,
      'overall_similarity': 'High',
      'related_incidents': <Map<String, dynamic>>[
        <String, dynamic>{
          'incident_id': 'inc-1',
          'title': 'Bank KYC Message',
          'analysis_type': 'message',
          'risk_category': 'High Risk',
          'risk_score': 82,
          'similarity_level': 'High',
          'shared_indicators': <String, List<String>>{
            'phone_numbers': <String>['+1-555-0199'],
          },
          'evidence': <String>['Shared phone number +1-555-0199'],
          'created_at': '2026-12-05T10:00:00Z',
        },
      ],
      'shared_indicator_summary': <String, List<String>>{
        'phone_numbers': <String>['+1-555-0199'],
      },
      'timeline': <Map<String, dynamic>>[
        <String, dynamic>{
          'incident_id': 'inc-1',
          'title': 'Bank KYC Message',
          'analysis_type': 'message',
          'risk_category': 'High Risk',
          'risk_score': 82,
          'matched_indicators': <String>['+1-555-0199'],
          'created_at': '2026-12-05T10:00:00Z',
        },
      ],
      'attribution_disclaimer':
          'Shared indicators do not prove the same threat actor.',
    });
    expect(correlation.totalRelated, 1);
    expect(correlation.relatedIncidents.first.similarityLevel, 'High');

    final trainingList = TrainingScenarioListResult.fromJson(<String, dynamic>{
      'scenarios': <Map<String, dynamic>>[
        <String, dynamic>{
          'id': 'sc-1',
          'category': 'fake_kyc',
          'category_label': 'Fake KYC',
          'title': 'Urgent Account Freeze SMS',
          'difficulty': 'beginner',
          'channel': 'SMS',
          'sender_display': '+1-555-0199',
          'prompt_content': 'Click link to verify KYC.',
          'options': <Map<String, dynamic>>[
            <String, dynamic>{'id': 'a', 'label': 'Open the link'},
            <String, dynamic>{'id': 'b', 'label': 'Verify via official app'},
          ],
        },
      ],
      'total': 1,
      'categories': <String>['fake_kyc'],
    });
    expect(trainingList.scenarios.length, 1);

    final submission = TrainingSubmissionResult.fromJson(<String, dynamic>{
      'scenario_id': 'sc-1',
      'category': 'fake_kyc',
      'is_correct': true,
      'selected_option_id': 'b',
      'correct_option_id': 'b',
      'score_awarded': 10,
      'explanation': 'Always verify via official channels.',
      'red_flags': <String>['Artificial deadline'],
      'safety_takeaway': 'Never trust unsolicited KYC links.',
    });
    expect(submission.isCorrect, true);
    expect(submission.scoreAwarded, 10);
  });

  test('AppConfig resolves Cloud Run defaults, same-origin Web, and overrides', () {
    expect(
      AppConfig.resolveDefaultApiBaseUrl(
        baseUri: Uri.parse('https://neuronix-12345.a.run.app/app'),
        isWeb: true,
      ),
      'https://neuronix-12345.a.run.app',
    );
    expect(
      AppConfig.resolveDefaultApiBaseUrl(
        baseUri: Uri.parse('http://localhost:52000/'),
        isWeb: true,
      ),
      AppConfig.defaultCloudRunApiBaseUrl,
    );
    expect(
      AppConfig.resolveDefaultApiBaseUrl(
        baseUri: Uri.parse('http://127.0.0.1:8080/'),
        isWeb: true,
      ),
      AppConfig.defaultCloudRunApiBaseUrl,
    );
    expect(
      AppConfig.resolveDefaultApiBaseUrl(
        baseUri: Uri.parse('https://neuronix-12345.a.run.app/'),
        isWeb: true,
        definedUrl: 'https://custom-api.example.com',
      ),
      'https://custom-api.example.com',
    );
    expect(
      AppConfig.resolveDefaultApiBaseUrl(
        baseUri: Uri.parse('https://neuronix-12345.a.run.app/'),
        isWeb: false,
      ),
      AppConfig.defaultCloudRunApiBaseUrl,
    );

    const defaultSettings = AppSettings();
    expect(defaultSettings.apiBaseUrl, AppConfig.defaultCloudRunApiBaseUrl);
    expect(defaultSettings.hasCustomApiBaseUrl, false);
    expect(defaultSettings.toJson().containsKey('api_base_url'), false);

    final staleLocal = AppSettings.fromJson(<String, dynamic>{
      'api_base_url': AppConfig.localFallbackApiBaseUrl,
    });
    expect(staleLocal.apiBaseUrl, AppConfig.defaultCloudRunApiBaseUrl);
    expect(staleLocal.hasCustomApiBaseUrl, false);

    final explicitLocal = AppSettings.fromJson(<String, dynamic>{
      'api_base_url': AppConfig.localFallbackApiBaseUrl,
      'has_custom_api_base_url': true,
    });
    expect(explicitLocal.apiBaseUrl, AppConfig.localFallbackApiBaseUrl);
    expect(explicitLocal.hasCustomApiBaseUrl, true);

    final customSettings =
        defaultSettings.copyWith(apiBaseUrl: 'https://api.neuronix.example');
    expect(customSettings.hasCustomApiBaseUrl, true);
    expect(
      customSettings.toJson()['api_base_url'],
      'https://api.neuronix.example',
    );
  });

  test('Multilingual localization tables are complete and clean for EN/HI/MR', () {
    expect(AppLanguage.fromCode('hi-IN'), AppLanguage.hi);
    expect(AppLanguage.fromCode('mr-IN'), AppLanguage.mr);
    expect(AppLanguage.fromCode('fr'), AppLanguage.en);

    expect(RiskCategory.highRisk.localizedLabel(AppLanguage.hi), 'उच्च जोखिम');
    expect(RiskCategory.highRisk.localizedLabel(AppLanguage.mr), 'जास्त धोका');

    for (final key in enStrings.keys) {
      expect(hiStrings.containsKey(key), true, reason: 'Missing HI key: $key');
      expect(mrStrings.containsKey(key), true, reason: 'Missing MR key: $key');
    }

    for (final lang in AppLanguage.values) {
      final table = AppStrings.tableFor(lang);
      for (final val in table.values) {
        final lower = val.toLowerCase();
        expect(lower.contains('gemini'), false);
        expect(lower.contains('virustotal'), false);
        expect(lower.contains('fastapi'), false);
        expect(lower.contains('sqlite'), false);
        expect(lower.contains('100% safe'), false);
      }
    }

    final settings = AppSettings.fromJson(<String, dynamic>{
      'preferred_language': 'mr',
    });
    expect(settings.preferredLanguage, AppLanguage.mr);
    expect(settings.toBackendJson()['preferred_language'], 'mr');
  });
}
