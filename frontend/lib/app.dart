import 'package:flutter/material.dart';

import 'core/constants/app_constants.dart';
import 'core/constants/navigation_items.dart';
import 'core/localization/app_language.dart';
import 'core/localization/app_strings.dart';
import 'core/localization/locale_scope.dart';
import 'core/networking/api_client.dart';
import 'core/theme/app_theme.dart';
import 'core/widgets/responsive_shell.dart';
import 'features/android_integrations/services/android_channel_bridge.dart';
import 'features/android_integrations/services/android_integration_service.dart';
import 'features/call_protection/presentation/call_protection_screen.dart';
import 'features/dashboard/presentation/dashboard_screen.dart';
import 'features/file_scanner/presentation/file_scanner_screen.dart';
import 'features/message_protection/presentation/message_protection_screen.dart';
import 'features/privacy_settings/presentation/privacy_settings_screen.dart';
import 'features/security_history/presentation/security_history_screen.dart';
import 'features/security_training/presentation/security_training_screen.dart';
import 'features/threat_intelligence/presentation/threat_intelligence_screen.dart';
import 'shared/models/app_settings.dart';
import 'shared/models/health_status.dart';
import 'shared/models/history_item.dart';
import 'shared/models/risk_assessment.dart';
import 'shared/services/history_repository.dart';
import 'shared/services/local_storage_service.dart';
import 'shared/services/security_api_service.dart';

class NeuroNixApp extends StatefulWidget {
  const NeuroNixApp({
    this.apiService,
    this.localStorage,
    this.androidIntegrationService,
    super.key,
  });

  final SecurityApiService? apiService;
  final LocalStorageService? localStorage;
  final AndroidIntegrationService? androidIntegrationService;

  @override
  State<NeuroNixApp> createState() => _NeuroNixAppState();
}

class _NeuroNixAppState extends State<NeuroNixApp> {
  late final SecurityApiService _apiService =
      widget.apiService ?? SecurityApiService(ApiClient());
  late final LocalStorageService _localStorage =
      widget.localStorage ?? LocalStorageService();
  late final AndroidIntegrationService _androidIntegration =
      widget.androidIntegrationService ?? createAndroidIntegrationService();
  late final HistoryRepository _historyRepository = HistoryRepository(
    localStorage: _localStorage,
    apiService: _apiService,
  );

  AppSection _currentSection = AppSection.home;
  AppSettings _settings = const AppSettings();
  HealthStatus _health = HealthStatus.disconnected(
    errorMessage: 'Checking security service status...',
  );
  bool _isCheckingHealth = true;
  bool _isSyncingHistory = false;
  List<HistoryItem> _history = const <HistoryItem>[];
  String? _incomingSharedText;
  AndroidReadUriResult? _incomingAndroidFile;

  @override
  void initState() {
    super.initState();
    AndroidChannelBridge.registerIfNeeded();
    _androidIntegration.setIncomingIntentListener(_handleIncomingIntent);
    _bootstrap();
  }

  @override
  void dispose() {
    _androidIntegration.setIncomingIntentListener(null);
    super.dispose();
  }

  Future<void> _bootstrap() async {
    final loadedSettings = await _localStorage.loadSettings();
    _apiService.updateBaseUrl(loadedSettings.apiBaseUrl);
    final localHistory = await _historyRepository.loadLocal();
    if (!mounted) return;
    setState(() {
      _settings = loadedSettings;
      _history = localHistory;
    });
    try {
      final initialIntent = await _androidIntegration.consumeInitialIntent();
      if (initialIntent != null) {
        await _handleIncomingIntent(initialIntent);
      }
    } catch (_) {
      // Ignore native intent lookup failures in test or non-Android runtimes.
    }
    await _refreshHealth();
    if (_health.isConnected) {
      await _syncRemoteSettings();
      if (_settings.syncHistoryToBackend) {
        await _syncHistory();
      }
    }
  }

  Future<void> _handleIncomingIntent(IncomingAndroidIntent intent) async {
    if (intent.kind == IncomingIntentKind.sharedText &&
        intent.sharedText != null &&
        intent.sharedText!.trim().isNotEmpty) {
      if (!mounted) return;
      setState(() {
        _incomingSharedText = intent.sharedText!.trim();
        _currentSection = AppSection.messages;
      });
      return;
    }

    if (intent.kind == IncomingIntentKind.fileIntent &&
        intent.uri != null &&
        intent.uri!.isNotEmpty) {
      try {
        final loaded = await _androidIntegration.readContentUri(intent.uri!);
        if (!mounted) return;
        setState(() {
          _incomingAndroidFile = loaded;
          _currentSection = AppSection.files;
        });
      } catch (_) {
        if (!mounted) return;
        setState(() {
          _currentSection = AppSection.files;
        });
      }
    }
  }

  Future<void> _syncRemoteSettings() async {
    try {
      final synced = await _apiService.fetchSettings(localFallback: _settings);
      await _localStorage.saveSettings(synced);
      if (!mounted) return;
      setState(() => _settings = synced);
    } on ApiException {
      // Keep local settings if service does not expose settings yet.
    }
  }

  Future<void> _refreshHealth() async {
    setState(() => _isCheckingHealth = true);
    final status = await _apiService.checkHealth();
    if (!mounted) return;
    setState(() {
      _health = status;
      _isCheckingHealth = false;
    });
  }

  Future<void> _syncHistory() async {
    setState(() => _isSyncingHistory = true);
    final updated = await _historyRepository.syncWithBackend(
      retentionDays: _settings.retentionDays,
    );
    if (!mounted) return;
    setState(() {
      _history = updated;
      _isSyncingHistory = false;
    });
  }

  Future<void> _recordAssessment(
    RiskAssessment assessment,
    String title,
    bool synced,
  ) async {
    final updated = await _historyRepository.recordAssessment(
      assessment,
      title: title,
      syncedToBackend: synced && _settings.syncHistoryToBackend,
      retentionDays: _settings.retentionDays,
    );
    if (_androidIntegration.isSupportedOnCurrentPlatform &&
        (assessment.riskCategory == RiskCategory.highRisk ||
            assessment.riskCategory == RiskCategory.criticalRisk)) {
      await _androidIntegration.showSecurityNotification(
        title: '${assessment.riskCategory.label}: $title',
        body: assessment.explanation,
      );
    }
    if (!mounted) return;
    setState(() => _history = updated);
  }

  Future<void> _deleteHistoryItem(HistoryItem item) async {
    final updated = await _historyRepository.deleteItem(
      item,
      syncBackend: _settings.syncHistoryToBackend,
    );
    if (!mounted) return;
    setState(() => _history = updated);
  }

  Future<void> _clearHistory() async {
    await _historyRepository.clearAll(
      syncBackend: _settings.syncHistoryToBackend,
    );
    if (!mounted) return;
    setState(() => _history = const <HistoryItem>[]);
  }

  Future<bool> _saveSettings(AppSettings updated) async {
    _apiService.updateBaseUrl(updated.apiBaseUrl);
    var finalSettings = updated;
    var syncedRemote = false;
    try {
      finalSettings = await _apiService.updateSettings(updated);
      syncedRemote = true;
    } on ApiException {
      syncedRemote = false;
    }
    await _localStorage.saveSettings(finalSettings);
    if (!mounted) return syncedRemote;
    setState(() => _settings = finalSettings);
    await _refreshHealth();
    return syncedRemote;
  }

  Future<bool> _testConnection(String baseUrl) async {
    final probe = SecurityApiService(ApiClient(baseUrl: baseUrl));
    final status = await probe.checkHealth();
    return status.isConnected;
  }

  Future<void> _changeLanguage(AppLanguage language) async {
    if (_settings.preferredLanguage == language) return;
    final updated = _settings.copyWith(preferredLanguage: language);
    setState(() => _settings = updated);
    await _localStorage.saveSettings(updated);
    try {
      await _apiService.updateSettings(updated);
    } on ApiException {
      // Local language preference still applies immediately.
    }
  }

  @override
  Widget build(BuildContext context) {
    final lang = _settings.preferredLanguage;
    return AppLocaleScope(
      language: lang,
      strings: AppStrings(lang),
      onLanguageChanged: _changeLanguage,
      child: MaterialApp(
        title: 'NeuroNix Security',
        debugShowCheckedModeBanner: false,
        theme: AppTheme.light(),
        home: ResponsiveShell(
          currentSection: _currentSection,
          onSelectSection: (section) =>
              setState(() => _currentSection = section),
          health: _health,
          isCheckingHealth: _isCheckingHealth,
          onRefreshHealth: _refreshHealth,
          body: _buildSectionBody(),
        ),
      ),
    );
  }

  Widget _buildSectionBody() {
    return switch (_currentSection) {
      AppSection.home => DashboardScreen(
          health: _health,
          isCheckingHealth: _isCheckingHealth,
          apiBaseUrl: _settings.apiBaseUrl,
          history: _history,
          onRefreshHealth: _refreshHealth,
          onNavigate: (section) => setState(() => _currentSection = section),
          onInspectHistoryItem: (_) =>
              setState(() => _currentSection = AppSection.history),
        ),
      AppSection.messages => MessageProtectionScreen(
          apiService: _apiService,
          defaultSaveToHistory:
              _settings.saveHistoryByDefault && _settings.syncHistoryToBackend,
          initialSharedText: _incomingSharedText,
          isAndroid: _androidIntegration.isSupportedOnCurrentPlatform,
          onAssessmentRecorded: _recordAssessment,
        ),
      AppSection.files => FileScannerScreen(
          apiService: _apiService,
          defaultSaveToHistory:
              _settings.saveHistoryByDefault && _settings.syncHistoryToBackend,
          allowExternalUploadWithConsent:
              _settings.allowExternalFileUploadWithConsent,
          androidIntegrationService: _androidIntegration,
          pendingAndroidUri: _incomingAndroidFile,
          onAssessmentRecorded: _recordAssessment,
        ),
      AppSection.calls => CallProtectionScreen(
          apiService: _apiService,
          defaultSaveToHistory:
              _settings.saveHistoryByDefault && _settings.syncHistoryToBackend,
          defaultExternalCallConsent: _settings.externalCallAnalysisConsent,
          androidIntegrationService: _androidIntegration,
          onAssessmentRecorded: _recordAssessment,
        ),
      AppSection.threatIntel => ThreatIntelligenceScreen(
          apiService: _apiService,
          history: _history,
        ),
      AppSection.history => SecurityHistoryScreen(
          history: _history,
          syncEnabled: _settings.syncHistoryToBackend,
          isSyncing: _isSyncingHistory,
          onToggleSync: (val) =>
              _saveSettings(_settings.copyWith(syncHistoryToBackend: val)),
          onSyncNow: _syncHistory,
          onLoadDetail: _historyRepository.loadDetail,
          onDeleteItem: _deleteHistoryItem,
          onClearAll: _clearHistory,
        ),
      AppSection.training => SecurityTrainingScreen(
          apiService: _apiService,
          language: _settings.preferredLanguage.code,
        ),
      AppSection.settings => PrivacySettingsScreen(
          settings: _settings,
          onSaveSettings: _saveSettings,
          onTestConnection: _testConnection,
        ),
    };
  }
}
