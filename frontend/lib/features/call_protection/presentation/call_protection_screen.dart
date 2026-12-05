import 'dart:convert';

import 'package:flutter/material.dart';

import '../../../core/constants/app_constants.dart';
import '../../../core/networking/api_client.dart';
import '../../../core/theme/app_colors.dart';
import '../../../core/utilities/formatters.dart';
import '../../../core/utilities/platform_bridge.dart';
import '../../../core/utilities/sha256_util.dart';
import '../../../core/widgets/empty_error_state.dart';
import '../../../core/widgets/section_card.dart';
import '../../../core/widgets/status_banner.dart';
import '../../../shared/components/assessment_report_view.dart';
import '../../../shared/models/call_analysis_models.dart';
import '../../../shared/models/file_analysis_models.dart';
import '../../../shared/models/risk_assessment.dart';
import '../../../shared/services/security_api_service.dart';
import '../../android_integrations/presentation/android_call_monitor_card.dart';
import '../../android_integrations/services/android_integration_service.dart';

enum _CallConsentChoice { analyzeWithConsent, metadataOnly, cancel }

class CallProtectionScreen extends StatefulWidget {
  const CallProtectionScreen({
    required this.apiService,
    required this.defaultSaveToHistory,
    required this.defaultExternalCallConsent,
    required this.onAssessmentRecorded,
    this.androidIntegrationService,
    super.key,
  });

  final SecurityApiService apiService;
  final bool defaultSaveToHistory;
  final bool defaultExternalCallConsent;
  final AndroidIntegrationService? androidIntegrationService;
  final Future<void> Function(
    RiskAssessment assessment,
    String title,
    bool synced,
  ) onAssessmentRecorded;

  @override
  State<CallProtectionScreen> createState() => _CallProtectionScreenState();
}

class _CallProtectionScreenState extends State<CallProtectionScreen> {
  final PlatformBridge _platformBridge = createPlatformBridge();
  final _callerPhoneCtrl = TextEditingController();
  final _callerNameCtrl = TextEditingController();
  final _contextCtrl = TextEditingController();

  PickedFileData? _selectedAudio;
  bool _isSavedContact = false;
  late bool _saveToHistory = widget.defaultSaveToHistory;
  bool _isAnalyzing = false;
  String? _errorMessage;
  CallAnalysisResult? _result;

  @override
  void dispose() {
    _callerPhoneCtrl.dispose();
    _callerNameCtrl.dispose();
    _contextCtrl.dispose();
    super.dispose();
  }

  Future<void> _pickAudio() async {
    setState(() => _errorMessage = null);
    try {
      final raw = await _platformBridge.pickFile(
        allowedExtensions: AppConstants.supportedAudioExtensions,
      );
      if (raw == null) return;
      final ext = Formatters.fileExtension(raw.filename);
      if (!AppConstants.supportedAudioExtensions.contains(ext)) {
        setState(() {
          _errorMessage =
              'Unsupported audio format (${ext.isEmpty ? 'unknown' : '.$ext'}). '
              'Supported formats: ${AppConstants.supportedAudioExtensions.map((e) => '.$e').join(', ')}.';
          _selectedAudio = null;
        });
        return;
      }
      if (raw.bytes.isEmpty) {
        setState(() {
          _errorMessage = 'Selected audio file is empty.';
          _selectedAudio = null;
        });
        return;
      }
      if (raw.bytes.length > AppConstants.maxFileSizeBytes) {
        setState(() {
          _errorMessage =
              'Audio file exceeds maximum allowed size of ${Formatters.formatBytes(AppConstants.maxFileSizeBytes)}.';
          _selectedAudio = null;
        });
        return;
      }

      setState(() {
        _selectedAudio = PickedFileData(
          filename: raw.filename,
          bytes: raw.bytes,
          sha256: Sha256Util.hashBytes(raw.bytes),
          mimeType: (raw.mimeType != null && raw.mimeType!.isNotEmpty)
              ? raw.mimeType!
              : Formatters.guessMimeType(raw.filename),
        );
        _result = null;
      });
    } on UnsupportedError catch (e) {
      if (!mounted) return;
      setState(() => _errorMessage = e.message);
    } catch (e) {
      if (!mounted) return;
      setState(() => _errorMessage = 'Could not select audio file: $e');
    }
  }

  Future<void> _analyzeCall() async {
    final audio = _selectedAudio;
    if (audio == null) return;

    var externalConsent = widget.defaultExternalCallConsent;
    if (!externalConsent) {
      final choice = await _showAudioConsentDialog(audio);
      if (!mounted || choice == null || choice == _CallConsentChoice.cancel) {
        return;
      }
      externalConsent = choice == _CallConsentChoice.analyzeWithConsent;
    }

    setState(() {
      _isAnalyzing = true;
      _errorMessage = null;
    });

    try {
      final res = await widget.apiService.analyzeCall(
        audioFile: audio,
        callerPhone: _callerPhoneCtrl.text,
        callerName: _callerNameCtrl.text,
        isSavedContact: _isSavedContact,
        context: _contextCtrl.text,
        externalConsent: externalConsent,
        saveToHistory: _saveToHistory,
      );
      await widget.onAssessmentRecorded(
        res.assessment,
        'Call: ${res.filename}',
        _saveToHistory,
      );
      if (!mounted) return;
      setState(() => _result = res);
    } on ApiException catch (e) {
      if (!mounted) return;
      setState(() => _errorMessage = e.message);
    } catch (e) {
      if (!mounted) return;
      setState(() => _errorMessage = 'Call audio analysis failed: $e');
    } finally {
      if (mounted) {
        setState(() => _isAnalyzing = false);
      }
    }
  }

  Future<_CallConsentChoice?> _showAudioConsentDialog(PickedFileData audio) {
    return showDialog<_CallConsentChoice>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: const Text('Audio Transcription & Analysis Consent'),
        content: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 460),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                'To transcribe and analyze "${audio.filename}" for impersonation, urgency, or credential requests, the audio must be processed by AI Security Analysis.',
                style: const TextStyle(
                  fontSize: 13.5,
                  color: AppColors.textSecondary,
                  height: 1.45,
                ),
              ),
              const SizedBox(height: 10),
              const Text(
                'You can also choose metadata & context inspection only without uploading audio for transcription.',
                style: TextStyle(fontSize: 12.5, color: AppColors.textMuted),
              ),
            ],
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(_CallConsentChoice.cancel),
            child: const Text('Cancel'),
          ),
          OutlinedButton(
            onPressed: () =>
                Navigator.of(ctx).pop(_CallConsentChoice.metadataOnly),
            child: const Text('Metadata Only'),
          ),
          FilledButton(
            onPressed: () =>
                Navigator.of(ctx).pop(_CallConsentChoice.analyzeWithConsent),
            child: const Text('Consent & Analyze Audio'),
          ),
        ],
      ),
    );
  }

  Future<void> _inspectPendingRecording(PendingCallRecording recording) async {
    final integration = widget.androidIntegrationService;
    if (integration == null || !integration.isSupportedOnCurrentPlatform) {
      return;
    }
    setState(() => _errorMessage = null);
    try {
      final loaded = await integration.readContentUri(recording.uri);
      if (!mounted) return;
      setState(() {
        _selectedAudio = loaded.file;
        _result = null;
      });
      await _analyzeCall();
    } catch (e) {
      if (!mounted) return;
      setState(() => _errorMessage = 'Could not inspect recording: $e');
    }
  }

  Future<void> _exportReport() async {
    final res = _result;
    if (res == null) return;
    final content = const JsonEncoder.withIndent('  ').convert(res.toJson());
    final out = await _platformBridge.exportTextFile(
      filename:
          'neuronix_call_report_${DateTime.now().millisecondsSinceEpoch}.json',
      content: content,
    );
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(
          out != null
              ? 'Call assessment exported ($out).'
              : 'Call assessment exported.',
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final audio = _selectedAudio;
    final result = _result;

    return ListView(
      padding: const EdgeInsets.all(24),
      children: <Widget>[
        SectionCard(
          title: 'Call Recording Analysis',
          subtitle:
              'Upload an existing call recording (MP3, WAV, M4A, AAC) to inspect metadata, transcription, and social-engineering tactics.',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              const InfoBanner(
                icon: Icons.mic_none_outlined,
                message:
                    'NeuroNix never records phone calls directly. Voice alone cannot verify caller identity—always confirm financial or urgent requests through an official number.',
              ),
              const SizedBox(height: 16),
              InkWell(
                borderRadius: BorderRadius.circular(12),
                onTap: _isAnalyzing ? null : _pickAudio,
                child: Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 20,
                    vertical: 24,
                  ),
                  decoration: BoxDecoration(
                    color: AppColors.surfaceSubtle,
                    borderRadius: BorderRadius.circular(12),
                    border: Border.all(color: AppColors.borderStrong),
                  ),
                  child: Column(
                    children: <Widget>[
                      const Icon(
                        Icons.audio_file_outlined,
                        size: 30,
                        color: AppColors.accentBlue,
                      ),
                      const SizedBox(height: 10),
                      Text(
                        audio != null
                            ? '${audio.filename} (${Formatters.formatBytes(audio.sizeBytes)})'
                            : 'Select an audio recording (.mp3, .wav, .m4a, .aac)',
                        textAlign: TextAlign.center,
                        style: const TextStyle(
                          fontWeight: FontWeight.w600,
                          color: AppColors.textPrimary,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 16),
              LayoutBuilder(
                builder: (context, constraints) {
                  final wide = constraints.maxWidth >= 680;
                  final phoneField = TextField(
                    controller: _callerPhoneCtrl,
                    decoration: const InputDecoration(
                      labelText: 'Caller Phone Number (optional)',
                      hintText: 'e.g. +1-555-0142',
                    ),
                  );
                  final nameField = TextField(
                    controller: _callerNameCtrl,
                    decoration: const InputDecoration(
                      labelText: 'Claimed Caller / Organization',
                      hintText: 'e.g. Fraud Department, Tax Office',
                    ),
                  );
                  if (wide) {
                    return Row(
                      children: <Widget>[
                        Expanded(child: phoneField),
                        const SizedBox(width: 14),
                        Expanded(child: nameField),
                      ],
                    );
                  }
                  return Column(
                    children: <Widget>[
                      phoneField,
                      const SizedBox(height: 12),
                      nameField,
                    ],
                  );
                },
              ),
              const SizedBox(height: 14),
              TextField(
                controller: _contextCtrl,
                decoration: const InputDecoration(
                  labelText: 'Call Context (optional)',
                  hintText:
                      'e.g. Caller asked to install a remote support app or share an OTP',
                ),
              ),
              const SizedBox(height: 10),
              SwitchListTile.adaptive(
                contentPadding: EdgeInsets.zero,
                value: _isSavedContact,
                onChanged: _isAnalyzing
                    ? null
                    : (v) => setState(() => _isSavedContact = v),
                title: const Text(
                  'Caller is in saved contacts',
                  style: TextStyle(fontSize: 14, fontWeight: FontWeight.w500),
                ),
              ),
              SwitchListTile.adaptive(
                contentPadding: EdgeInsets.zero,
                value: _saveToHistory,
                onChanged: _isAnalyzing
                    ? null
                    : (v) => setState(() => _saveToHistory = v),
                title: const Text(
                  'Save call assessment to Security History',
                  style: TextStyle(fontSize: 14, fontWeight: FontWeight.w500),
                ),
              ),
              const SizedBox(height: 10),
              Wrap(
                spacing: 12,
                children: <Widget>[
                  FilledButton.icon(
                    onPressed:
                        (audio == null || _isAnalyzing) ? null : _analyzeCall,
                    icon: _isAnalyzing
                        ? const SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(
                              strokeWidth: 2,
                              color: Colors.white,
                            ),
                          )
                        : const Icon(Icons.graphic_eq_outlined, size: 18),
                    label: Text(
                      _isAnalyzing ? 'Analyzing Call Audio...' : 'Analyze Recording',
                    ),
                  ),
                  if (audio != null && !_isAnalyzing)
                    OutlinedButton(
                      onPressed: () => setState(() {
                        _selectedAudio = null;
                        _result = null;
                        _errorMessage = null;
                      }),
                      child: const Text('Clear'),
                    ),
                ],
              ),
            ],
          ),
        ),
        if (_errorMessage != null) ...<Widget>[
          const SizedBox(height: 16),
          ErrorStateBanner(
            message: _errorMessage!,
            onRetry: (audio != null && !_isAnalyzing) ? _analyzeCall : null,
          ),
        ],
        if (result != null) ...<Widget>[
          const SizedBox(height: 20),
          InfoBanner(
            isWarning: true,
            icon: Icons.record_voice_over_outlined,
            message: result.voiceIdentityDisclaimer,
          ),
          const SizedBox(height: 16),
          SectionCard(
            title: 'Audio Details & Transcript',
            subtitle:
                'Transcription status: ${_prettyStatus(result.transcriptionStatus)}',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Wrap(
                  spacing: 10,
                  runSpacing: 8,
                  children: <Widget>[
                    if (result.audioMetadata.audioFormat != null)
                      _MetaPill(
                        'Format: ${result.audioMetadata.audioFormat!.toUpperCase()}',
                      ),
                    if (result.audioMetadata.durationSeconds != null)
                      _MetaPill(
                        'Duration: ${result.audioMetadata.durationSeconds!.toStringAsFixed(1)}s',
                      ),
                    if (result.audioMetadata.sampleRateHz != null)
                      _MetaPill('${result.audioMetadata.sampleRateHz} Hz'),
                    if (result.audioMetadata.channels != null)
                      _MetaPill('${result.audioMetadata.channels} ch'),
                    if (result.audioMetadata.fileSize != null)
                      _MetaPill(
                        Formatters.formatBytes(result.audioMetadata.fileSize!),
                      ),
                  ],
                ),
                const SizedBox(height: 14),
                if (result.transcript != null &&
                    result.transcript!.trim().isNotEmpty) ...<Widget>[
                  const Text(
                    'Transcript',
                    style: TextStyle(
                      fontWeight: FontWeight.w600,
                      color: AppColors.textPrimary,
                    ),
                  ),
                  const SizedBox(height: 6),
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(14),
                    decoration: BoxDecoration(
                      color: AppColors.surfaceSubtle,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: AppColors.border),
                    ),
                    child: SelectableText(
                      result.transcript!,
                      style: const TextStyle(
                        fontSize: 13.5,
                        color: AppColors.textSecondary,
                        height: 1.5,
                      ),
                    ),
                  ),
                ] else ...<Widget>[
                  InfoBanner(
                    isWarning: true,
                    message: result.transcriptionError ??
                        result.privacyExplanation ??
                        'Transcript unavailable (${_prettyStatus(result.transcriptionStatus)}). Assessment reflects audio metadata and provided call context.',
                  ),
                ],
                if (result.suspiciousStatements.isNotEmpty) ...<Widget>[
                  const SizedBox(height: 16),
                  const Text(
                    'Suspicious Statements Highlighted',
                    style: TextStyle(
                      fontWeight: FontWeight.w600,
                      color: AppColors.textPrimary,
                    ),
                  ),
                  const SizedBox(height: 8),
                  ...result.suspiciousStatements.map(
                    (stmt) => Padding(
                      padding: const EdgeInsets.only(bottom: 8),
                      child: Container(
                        width: double.infinity,
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: const Color(0xFFFFFBEB),
                          borderRadius: BorderRadius.circular(8),
                          border: Border.all(color: const Color(0xFFFDE68A)),
                        ),
                        child: Text(
                          stmt,
                          style: const TextStyle(
                            fontSize: 13,
                            color: Color(0xFF92400E),
                          ),
                        ),
                      ),
                    ),
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(height: 16),
          AssessmentReportView(
            assessment: result.assessment,
            onDownloadReport: _exportReport,
          ),
        ],
        if (widget.androidIntegrationService != null) ...<Widget>[
          const SizedBox(height: 20),
          AndroidCallMonitorCard(
            integrationService: widget.androidIntegrationService!,
            onInspectPendingRecording: _inspectPendingRecording,
          ),
        ],
      ],
    );
  }

  static String _prettyStatus(String raw) {
    return raw.replaceAll('_', ' ');
  }
}

class _MetaPill extends StatelessWidget {
  const _MetaPill(this.label);

  final String label;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
      decoration: BoxDecoration(
        color: AppColors.surfaceSubtle,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: AppColors.border),
      ),
      child: Text(
        label,
        style: const TextStyle(
          fontSize: 12,
          fontWeight: FontWeight.w500,
          color: AppColors.textSecondary,
        ),
      ),
    );
  }
}
