import 'package:flutter/material.dart';

import '../../../core/config/app_config.dart';
import '../../../core/localization/app_language.dart';
import '../../../core/localization/locale_scope.dart';
import '../../../core/widgets/section_card.dart';
import '../../../core/widgets/status_banner.dart';
import '../../../shared/models/app_settings.dart';

class PrivacySettingsScreen extends StatefulWidget {
  const PrivacySettingsScreen({
    required this.settings,
    required this.onSaveSettings,
    required this.onTestConnection,
    super.key,
  });

  final AppSettings settings;
  final Future<bool> Function(AppSettings updated) onSaveSettings;
  final Future<bool> Function(String baseUrl) onTestConnection;

  @override
  State<PrivacySettingsScreen> createState() => _PrivacySettingsScreenState();
}

class _PrivacySettingsScreenState extends State<PrivacySettingsScreen> {
  late final TextEditingController _urlCtrl =
      TextEditingController(text: widget.settings.apiBaseUrl);
  late AppSettings _draft = widget.settings;
  bool _isSaving = false;
  bool _isTesting = false;
  String? _connectionMessage;

  @override
  void didUpdateWidget(covariant PrivacySettingsScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.settings.updatedAt != widget.settings.updatedAt ||
        oldWidget.settings.apiBaseUrl != widget.settings.apiBaseUrl) {
      _draft = widget.settings;
      if (_urlCtrl.text != widget.settings.apiBaseUrl) {
        _urlCtrl.text = widget.settings.apiBaseUrl;
      }
    }
  }

  @override
  void dispose() {
    _urlCtrl.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    setState(() => _isSaving = true);
    final entered = _urlCtrl.text.trim();
    final updated = entered.isEmpty || entered == AppConfig.defaultApiBaseUrl
        ? _draft.copyWith(clearCustomApiBaseUrl: true)
        : _draft.copyWith(apiBaseUrl: entered);
    final syncedRemote = await widget.onSaveSettings(updated);
    if (!mounted) return;
    setState(() => _isSaving = false);
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(
          syncedRemote
              ? 'Privacy preferences saved locally and synced with the security service.'
              : 'Privacy preferences saved locally (service unreachable for remote sync).',
        ),
      ),
    );
  }

  Future<void> _test() async {
    setState(() {
      _isTesting = true;
      _connectionMessage = null;
    });
    final ok = await widget.onTestConnection(_urlCtrl.text.trim());
    if (!mounted) return;
    setState(() {
      _isTesting = false;
      _connectionMessage = ok
          ? 'Security service responded successfully.'
          : 'Could not reach the security service at this URL.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    return ListView(
      padding: const EdgeInsets.all(24),
      children: <Widget>[
        SectionCard(
          title: l10n.t('settings_conn_title'),
          subtitle: l10n.t('settings_conn_sub'),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              TextField(
                controller: _urlCtrl,
                decoration: InputDecoration(
                  labelText: l10n.t('settings_url_label'),
                  hintText: AppConfig.defaultApiBaseUrl,
                ),
              ),
              const SizedBox(height: 12),
              Wrap(
                spacing: 10,
                runSpacing: 10,
                children: <Widget>[
                  OutlinedButton.icon(
                    onPressed: _isTesting ? null : _test,
                    icon: const Icon(Icons.network_check, size: 17),
                    label: Text(
                      _isTesting
                          ? l10n.t('status_checking')
                          : l10n.t('test_connection'),
                    ),
                  ),
                  OutlinedButton(
                    onPressed: () {
                      _urlCtrl.text = AppConfig.defaultApiBaseUrl;
                      setState(() {
                        _draft = _draft.copyWith(clearCustomApiBaseUrl: true);
                        _connectionMessage = null;
                      });
                    },
                    child: Text(l10n.t('reset_default')),
                  ),
                ],
              ),
              if (_connectionMessage != null) ...<Widget>[
                const SizedBox(height: 12),
                InfoBanner(message: _connectionMessage!),
              ],
            ],
          ),
        ),
        const SizedBox(height: 16),
        SectionCard(
          title: l10n.t('settings_pref_title'),
          subtitle: l10n.t('settings_pref_sub'),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              DropdownButtonFormField<AppLanguage>(
                initialValue: _draft.preferredLanguage,
                decoration: InputDecoration(
                  labelText: l10n.t('settings_lang_label'),
                ),
                items: AppLanguage.values
                    .map(
                      (lang) => DropdownMenuItem<AppLanguage>(
                        value: lang,
                        child: Text(lang.nativeName),
                      ),
                    )
                    .toList(),
                onChanged: (lang) {
                  if (lang != null) {
                    setState(
                      () => _draft = _draft.copyWith(preferredLanguage: lang),
                    );
                  }
                },
              ),
              const SizedBox(height: 12),
              SwitchListTile.adaptive(
                contentPadding: EdgeInsets.zero,
                value: _draft.syncHistoryToBackend,
                onChanged: (v) => setState(
                  () => _draft = _draft.copyWith(syncHistoryToBackend: v),
                ),
                title: const Text('Sync assessment history with service'),
                subtitle: const Text(
                  'Turn off to keep incident history strictly on this device.',
                ),
              ),
              const Divider(),
              SwitchListTile.adaptive(
                contentPadding: EdgeInsets.zero,
                value: _draft.saveHistoryByDefault,
                onChanged: (v) => setState(
                  () => _draft = _draft.copyWith(saveHistoryByDefault: v),
                ),
                title: const Text('Save new analyses to history by default'),
              ),
              const Divider(),
              SwitchListTile.adaptive(
                contentPadding: EdgeInsets.zero,
                value: _draft.allowExternalFileUploadWithConsent,
                onChanged: (v) => setState(
                  () => _draft = _draft.copyWith(
                    allowExternalFileUploadWithConsent: v,
                  ),
                ),
                title: const Text('Allow external file scanning when consented'),
                subtitle: const Text(
                  'When disabled, file scans stay restricted to hash checks and static inspection.',
                ),
              ),
              const Divider(),
              SwitchListTile.adaptive(
                contentPadding: EdgeInsets.zero,
                value: _draft.externalCallAnalysisConsent,
                onChanged: (v) => setState(
                  () => _draft =
                      _draft.copyWith(externalCallAnalysisConsent: v),
                ),
                title: const Text(
                  'Default consent for call audio transcription & AI analysis',
                ),
                subtitle: const Text(
                  'When off, you are prompted before sending call audio for transcription.',
                ),
              ),
              const Divider(),
              SwitchListTile.adaptive(
                contentPadding: EdgeInsets.zero,
                value: _draft.redactSensitivePreviews,
                onChanged: (v) => setState(
                  () => _draft = _draft.copyWith(redactSensitivePreviews: v),
                ),
                title: const Text('Redact sensitive previews in summaries'),
              ),
              const SizedBox(height: 12),
              DropdownButtonFormField<String>(
                initialValue: _draft.preferredCallMonitorMode,
                decoration: const InputDecoration(
                  labelText: 'Preferred Call Recording Scope (Android)',
                ),
                items: const <DropdownMenuItem<String>>[
                  DropdownMenuItem(
                    value: 'unsaved_only',
                    child: Text('Unsaved numbers only'),
                  ),
                  DropdownMenuItem(
                    value: 'all_calls',
                    child: Text('All recordings in selected folder'),
                  ),
                  DropdownMenuItem(
                    value: 'selected_only',
                    child: Text('Selected numbers only'),
                  ),
                  DropdownMenuItem(
                    value: 'disabled',
                    child: Text('Disabled'),
                  ),
                ],
                onChanged: (mode) {
                  if (mode != null) {
                    setState(
                      () => _draft =
                          _draft.copyWith(preferredCallMonitorMode: mode),
                    );
                  }
                },
              ),
              const SizedBox(height: 14),
              DropdownButtonFormField<int>(
                initialValue: _draft.retentionDays,
                decoration: const InputDecoration(
                  labelText: 'Local History Retention Period',
                ),
                items: const <int>[7, 30, 90, 365]
                    .map(
                      (days) => DropdownMenuItem<int>(
                        value: days,
                        child: Text('$days days'),
                      ),
                    )
                    .toList(),
                onChanged: (days) {
                  if (days != null) {
                    setState(
                      () => _draft = _draft.copyWith(retentionDays: days),
                    );
                  }
                },
              ),
              const SizedBox(height: 18),
              FilledButton.icon(
                onPressed: _isSaving ? null : _save,
                icon: const Icon(Icons.save_outlined, size: 18),
                label: Text(_isSaving ? 'Saving...' : 'Save Preferences'),
              ),
            ],
          ),
        ),
      ],
    );
  }
}
