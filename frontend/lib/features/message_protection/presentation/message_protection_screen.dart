import 'dart:convert';

import 'package:flutter/material.dart';

import '../../../core/constants/app_constants.dart';
import '../../../core/localization/locale_scope.dart';
import '../../../core/networking/api_client.dart';
import '../../../core/utilities/platform_bridge.dart';
import '../../../core/widgets/empty_error_state.dart';
import '../../../core/widgets/section_card.dart';
import '../../../shared/components/assessment_report_view.dart';
import '../../../shared/models/message_analysis_request.dart';
import '../../../shared/models/risk_assessment.dart';
import '../../../shared/services/security_api_service.dart';
import '../../android_integrations/presentation/android_message_integration_card.dart';

class MessageProtectionScreen extends StatefulWidget {
  const MessageProtectionScreen({
    required this.apiService,
    required this.defaultSaveToHistory,
    required this.onAssessmentRecorded,
    this.initialSharedText,
    this.isAndroid = false,
    super.key,
  });

  final SecurityApiService apiService;
  final bool defaultSaveToHistory;
  final String? initialSharedText;
  final bool isAndroid;
  final Future<void> Function(
    RiskAssessment assessment,
    String title,
    bool synced,
  ) onAssessmentRecorded;

  @override
  State<MessageProtectionScreen> createState() =>
      _MessageProtectionScreenState();
}

class _MessageProtectionScreenState extends State<MessageProtectionScreen> {
  final _formKey = GlobalKey<FormState>();
  late final _contentCtrl =
      TextEditingController(text: widget.initialSharedText ?? '');
  final _senderNameCtrl = TextEditingController();
  final _senderPhoneCtrl = TextEditingController();
  final _senderEmailCtrl = TextEditingController();
  final _urlsCtrl = TextEditingController();
  final _contextCtrl = TextEditingController();
  final PlatformBridge _platformBridge = createPlatformBridge();

  String _platform = AppConstants.messagePlatforms.first;
  late bool _saveToHistory = widget.defaultSaveToHistory;
  bool _isAnalyzing = false;
  String? _errorMessage;
  RiskAssessment? _assessment;

  @override
  void didUpdateWidget(covariant MessageProtectionScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.initialSharedText != null &&
        widget.initialSharedText != oldWidget.initialSharedText &&
        widget.initialSharedText!.trim().isNotEmpty) {
      _contentCtrl.text = widget.initialSharedText!;
    }
  }

  @override
  void dispose() {
    _contentCtrl.dispose();
    _senderNameCtrl.dispose();
    _senderPhoneCtrl.dispose();
    _senderEmailCtrl.dispose();
    _urlsCtrl.dispose();
    _contextCtrl.dispose();
    super.dispose();
  }

  List<String> _parseUrls(String raw) {
    return raw
        .split(RegExp(r'[\s,;]+'))
        .map((s) => s.trim())
        .where((s) => s.isNotEmpty)
        .toList();
  }

  Future<void> _analyze() async {
    if (!_formKey.currentState!.validate()) return;
    setState(() {
      _isAnalyzing = true;
      _errorMessage = null;
    });

    final request = MessageAnalysisRequest(
      content: _contentCtrl.text.trim(),
      senderName: _senderNameCtrl.text,
      senderPhone: _senderPhoneCtrl.text,
      senderEmail: _senderEmailCtrl.text,
      sourcePlatform: _platform,
      urls: _parseUrls(_urlsCtrl.text),
      context: _contextCtrl.text,
      saveToHistory: _saveToHistory,
      language: context.appLanguage.code,
    );

    try {
      final result = await widget.apiService.analyzeMessage(request);
      final title = result.title ?? '$_platform Message Assessment';
      await widget.onAssessmentRecorded(result, title, _saveToHistory);
      if (!mounted) return;
      setState(() {
        _assessment = result;
      });
    } on ApiException catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = e.message;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = 'Failed to analyze message: $e';
      });
    } finally {
      if (mounted) {
        setState(() {
          _isAnalyzing = false;
        });
      }
    }
  }

  void _clear() {
    _formKey.currentState?.reset();
    _contentCtrl.clear();
    _senderNameCtrl.clear();
    _senderPhoneCtrl.clear();
    _senderEmailCtrl.clear();
    _urlsCtrl.clear();
    _contextCtrl.clear();
    setState(() {
      _platform = AppConstants.messagePlatforms.first;
      _errorMessage = null;
      _assessment = null;
    });
  }

  Future<void> _exportReport() async {
    final report = _assessment;
    if (report == null) return;
    final jsonContent = _prettyJson(report.toJson());
    final out = await _platformBridge.exportTextFile(
      filename:
          'neuronix_message_report_${DateTime.now().millisecondsSinceEpoch}.json',
      content: jsonContent,
    );
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(
          out != null
              ? 'Report exported ($out).'
              : 'Report ready for export.',
        ),
      ),
    );
  }

  String _prettyJson(Map<String, dynamic> map) {
    return const JsonEncoder.withIndent('  ').convert(map);
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    return ListView(
      padding: const EdgeInsets.all(24),
      children: <Widget>[
        SectionCard(
          title: l10n.t('msg_card_title'),
          subtitle: l10n.t('msg_card_sub'),
          trailing: TextButton(
            onPressed: _isAnalyzing ? null : _clear,
            child: Text(l10n.t('clear')),
          ),
          child: Form(
            key: _formKey,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                TextFormField(
                  controller: _contentCtrl,
                  minLines: 4,
                  maxLines: 8,
                  decoration: InputDecoration(
                    labelText: l10n.t('msg_content_label'),
                    hintText: l10n.t('msg_content_hint'),
                    alignLabelWithHint: true,
                  ),
                  validator: (value) {
                    if (value == null || value.trim().isEmpty) {
                      return l10n.t('msg_content_required');
                    }
                    return null;
                  },
                ),
                const SizedBox(height: 16),
                LayoutBuilder(
                  builder: (context, constraints) {
                    final wide = constraints.maxWidth >= 680;
                    final platformField = DropdownButtonFormField<String>(
                      initialValue: _platform,
                      decoration: InputDecoration(
                        labelText: l10n.t('source_platform'),
                      ),
                      items: AppConstants.messagePlatforms
                          .map(
                            (p) => DropdownMenuItem<String>(
                              value: p,
                              child: Text(p),
                            ),
                          )
                          .toList(),
                      onChanged: _isAnalyzing
                          ? null
                          : (val) {
                              if (val != null) {
                                setState(() => _platform = val);
                              }
                            },
                    );
                    final nameField = TextFormField(
                      controller: _senderNameCtrl,
                      decoration: InputDecoration(
                        labelText: l10n.t('sender_name'),
                        hintText: l10n.t('sender_name_hint'),
                      ),
                    );
                    final phoneField = TextFormField(
                      controller: _senderPhoneCtrl,
                      decoration: InputDecoration(
                        labelText: l10n.t('sender_phone'),
                        hintText: l10n.t('sender_phone_hint'),
                      ),
                    );
                    final emailField = TextFormField(
                      controller: _senderEmailCtrl,
                      decoration: InputDecoration(
                        labelText: l10n.t('sender_email'),
                        hintText: l10n.t('sender_email_hint'),
                      ),
                    );

                    if (wide) {
                      return Column(
                        children: <Widget>[
                          Row(
                            children: <Widget>[
                              Expanded(child: platformField),
                              const SizedBox(width: 14),
                              Expanded(child: nameField),
                            ],
                          ),
                          const SizedBox(height: 14),
                          Row(
                            children: <Widget>[
                              Expanded(child: phoneField),
                              const SizedBox(width: 14),
                              Expanded(child: emailField),
                            ],
                          ),
                        ],
                      );
                    }
                    return Column(
                      children: <Widget>[
                        platformField,
                        const SizedBox(height: 12),
                        nameField,
                        const SizedBox(height: 12),
                        phoneField,
                        const SizedBox(height: 12),
                        emailField,
                      ],
                    );
                  },
                ),
                const SizedBox(height: 14),
                TextFormField(
                  controller: _urlsCtrl,
                  decoration: InputDecoration(
                    labelText: l10n.t('included_urls'),
                    hintText: l10n.t('included_urls_hint'),
                  ),
                ),
                const SizedBox(height: 14),
                TextFormField(
                  controller: _contextCtrl,
                  decoration: InputDecoration(
                    labelText: l10n.t('situation_context'),
                    hintText: l10n.t('situation_context_hint'),
                  ),
                ),
                const SizedBox(height: 12),
                SwitchListTile.adaptive(
                  contentPadding: EdgeInsets.zero,
                  value: _saveToHistory,
                  onChanged: _isAnalyzing
                      ? null
                      : (v) => setState(() => _saveToHistory = v),
                  title: Text(
                    l10n.t('save_msg_history'),
                    style: const TextStyle(
                      fontSize: 14,
                      fontWeight: FontWeight.w500,
                    ),
                  ),
                  subtitle: Text(
                    l10n.t('save_msg_history_sub'),
                    style: const TextStyle(fontSize: 12.5),
                  ),
                ),
                const SizedBox(height: 12),
                Row(
                  children: <Widget>[
                    FilledButton.icon(
                      onPressed: _isAnalyzing ? null : _analyze,
                      icon: _isAnalyzing
                          ? const SizedBox(
                              width: 16,
                              height: 16,
                              child: CircularProgressIndicator(
                                strokeWidth: 2,
                                color: Colors.white,
                              ),
                            )
                          : const Icon(Icons.security_outlined, size: 18),
                      label: Text(
                        _isAnalyzing
                            ? l10n.t('analyzing_message')
                            : l10n.t('analyze_message_btn'),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        if (_errorMessage != null) ...<Widget>[
          const SizedBox(height: 16),
          ErrorStateBanner(
            message: _errorMessage!,
            onRetry: _isAnalyzing ? null : _analyze,
          ),
        ],
        if (_assessment != null) ...<Widget>[
          const SizedBox(height: 20),
          AssessmentReportView(
            assessment: _assessment!,
            onDownloadReport: _exportReport,
          ),
        ],
        if (widget.isAndroid) ...<Widget>[
          const SizedBox(height: 20),
          const AndroidMessageIntegrationCard(),
        ],
      ],
    );
  }
}
