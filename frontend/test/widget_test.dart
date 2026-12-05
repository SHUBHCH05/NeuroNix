import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:neuronix/app.dart';
import 'package:neuronix/core/networking/api_client.dart';
import 'package:neuronix/core/networking/http_transport.dart';
import 'package:neuronix/core/utilities/platform_bridge.dart';
import 'package:neuronix/features/android_integrations/services/android_integration_service.dart';
import 'package:neuronix/shared/services/local_storage_service.dart';
import 'package:neuronix/shared/services/security_api_service.dart';

class _FakeHttpTransport implements HttpTransport {
  final List<String> calls = <String>[];
  final List<String> trainingLanguages = <String>[];
  String? lastMessageLanguage;

  @override
  Future<HttpResponseData> request({
    required String method,
    required Uri uri,
    Map<String, String>? headers,
    String? body,
    Duration timeout = const Duration(seconds: 30),
  }) async {
    calls.add('$method ${uri.path}');
    if (uri.path == '/api/analyze/message' && body != null) {
      final decoded = jsonDecode(body);
      if (decoded is Map<dynamic, dynamic>) {
        lastMessageLanguage = decoded['language']?.toString();
      }
    }
    if (uri.path == '/api/training/scenarios') {
      trainingLanguages.add(uri.queryParameters['language'] ?? 'en');
    }
    if (uri.path == '/health') {
      return HttpResponseData(
        statusCode: 200,
        body: jsonEncode(<String, dynamic>{
          'status': 'ok',
          'version': '0.2.0',
          'capabilities': <String, bool>{'message_analysis': true},
        }),
      );
    }
    if (uri.path == '/api/analyze/message') {
      return HttpResponseData(
        statusCode: 200,
        body: jsonEncode(<String, dynamic>{
          'incident_id': 'inc-msg-1',
          'risk_category': 'High Risk',
          'risk_score': 82,
          'confidence': 0.86,
          'warning_signs': <String>['Urgent account suspension threat'],
          'suspicious_indicators': <String>['Requests OTP verification'],
          'confirmed_indicators': <String>[],
          'extracted_indicators': <String, List<String>>{
            'urls': <String>['https://verify-example.invalid'],
          },
          'explanation': 'Message urges immediate credential entry.',
          'ai_interpretation': <String, dynamic>{
            'summary': 'High-pressure phishing pattern detected.',
          },
          'recommended_actions': <String>[
            'Do not click the link or share one-time codes.',
          ],
          'created_at': '2026-12-05T10:00:00Z',
        }),
      );
    }
    if (uri.path == '/api/history') {
      return HttpResponseData(
        statusCode: 200,
        body: jsonEncode(<String, dynamic>{
          'items': <Map<String, dynamic>>[],
          'total': 0,
          'limit': 50,
          'offset': 0,
        }),
      );
    }
    if (uri.path == '/api/settings') {
      return HttpResponseData(
        statusCode: 200,
        body: jsonEncode(<String, dynamic>{
          'save_history_by_default': true,
          'external_upload_consent_default': true,
          'external_call_analysis_consent': false,
          'history_retention_days': 30,
          'redact_sensitive_previews': true,
          'preferred_call_monitor_mode': 'unsaved_only',
        }),
      );
    }
    if (uri.path == '/api/training/scenarios') {
      return HttpResponseData(
        statusCode: 200,
        body: jsonEncode(<String, dynamic>{
          'scenarios': <Map<String, dynamic>>[
            <String, dynamic>{
              'id': 'sc-1',
              'category': 'fake_kyc',
              'category_label': 'Fake KYC',
              'title': 'Urgent Account Verification',
              'difficulty': 'beginner',
              'channel': 'SMS',
              'sender_display': 'Unknown',
              'prompt_content': 'Your account will close in 1 hour.',
              'options': <Map<String, dynamic>>[
                <String, dynamic>{
                  'id': 'safe',
                  'label': 'Verify through official banking app',
                },
              ],
            },
          ],
          'total': 1,
          'categories': <String>['fake_kyc'],
        }),
      );
    }
    return const HttpResponseData(statusCode: 404, body: '{"detail":"Not found"}');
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
    return const HttpResponseData(statusCode: 200, body: '{}');
  }
}

class _InMemoryPlatformBridge implements PlatformBridge {
  final Map<String, String> _store = <String, String>{};

  @override
  bool get isWebPlatform => false;

  @override
  bool get isAndroidPlatform => false;

  @override
  Future<String?> readStorage(String key) async => _store[key];

  @override
  Future<void> writeStorage(String key, String value) async {
    _store[key] = value;
  }

  @override
  Future<void> removeStorage(String key) async {
    _store.remove(key);
  }

  @override
  Future<RawPickedFile?> pickFile({
    required List<String> allowedExtensions,
  }) async =>
      null;

  @override
  Stream<RawPickedFile> watchDroppedFiles() =>
      const Stream<RawPickedFile>.empty();

  @override
  Future<String?> exportTextFile({
    required String filename,
    required String content,
    String mimeType = 'application/json',
  }) async =>
      filename;
}

void main() {
  testWidgets('NeuroNix renders Dashboard and analyzes message end-to-end',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1.0;

    try {
      final transport = _FakeHttpTransport();
      final apiService = SecurityApiService(ApiClient(transport: transport));
      final localStorage =
          LocalStorageService(bridge: _InMemoryPlatformBridge());

      await tester.pumpWidget(
        NeuroNixApp(
          apiService: apiService,
          localStorage: localStorage,
          androidIntegrationService:
              const UnsupportedAndroidIntegrationService(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Security Overview'), findsOneWidget);
      expect(find.text('Service Connected'), findsWidgets);

      final analyzeTile = find.text('Analyze Message');
      await tester.ensureVisible(analyzeTile);
      await tester.tap(analyzeTile);
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byType(TextFormField).first,
        'Urgent: verify your KYC at https://verify-example.invalid or lose access.',
      );
      final submitBtn = find.widgetWithText(FilledButton, 'Analyze Message');
      await tester.ensureVisible(submitBtn);
      await tester.tap(submitBtn);
      await tester.pumpAndSettle();

      expect(find.text('High Risk · 82/100'), findsOneWidget);
      expect(
        find.text('Message urges immediate credential entry.'),
        findsOneWidget,
      );

      final trainingNav = find.text('Security Training').first;
      await tester.ensureVisible(trainingNav);
      await tester.tap(trainingNav);
      await tester.pumpAndSettle();
      expect(find.text('Urgent Account Verification'), findsOneWidget);

      // Ensure no provider/tech names appear anywhere in widget tree.
      for (final forbidden in <String>[
        'Gemini',
        'VirusTotal',
        'FastAPI',
        'SQLite',
        '100% safe',
      ]) {
        expect(find.textContaining(forbidden), findsNothing);
      }
    } finally {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    }
  });

  testWidgets(
      'NeuroNix boots cleanly when native channel throws MissingPluginException',
      (WidgetTester tester) async {
    const channel = MethodChannel('com.neuronix.app/android_integrations');
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      channel,
      (MethodCall call) async => throw MissingPluginException(),
    );

    try {
      final transport = _FakeHttpTransport();
      final apiService = SecurityApiService(ApiClient(transport: transport));
      final localStorage =
          LocalStorageService(bridge: _InMemoryPlatformBridge());

      await tester.pumpWidget(
        NeuroNixApp(
          apiService: apiService,
          localStorage: localStorage,
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Service Connected'), findsWidgets);
    } finally {
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        channel,
        null,
      );
    }
  });

  testWidgets('Switching language to Hindi and Marathi updates UI and API calls',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1.0;

    try {
      final transport = _FakeHttpTransport();
      final apiService = SecurityApiService(ApiClient(transport: transport));
      final localStorage =
          LocalStorageService(bridge: _InMemoryPlatformBridge());

      await tester.pumpWidget(
        NeuroNixApp(
          apiService: apiService,
          localStorage: localStorage,
          androidIntegrationService:
              const UnsupportedAndroidIntegrationService(),
        ),
      );
      await tester.pumpAndSettle();

      // Switch to Hindi
      await tester.tap(find.text('हिं'));
      await tester.pumpAndSettle();
      expect(find.text('सुरक्षा अवलोकन'), findsOneWidget);

      // Switch to Marathi
      await tester.tap(find.text('मर'));
      await tester.pumpAndSettle();
      expect(find.text('सुरक्षा आढावा'), findsOneWidget);

      // Navigate to Security Training and verify language=mr query param
      final trainingNav = find.text('सुरक्षा प्रशिक्षण').first;
      await tester.ensureVisible(trainingNav);
      await tester.tap(trainingNav);
      await tester.pumpAndSettle();
      expect(transport.trainingLanguages.contains('mr'), true);
    } finally {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    }
  });
}
