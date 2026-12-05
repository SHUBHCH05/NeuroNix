import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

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
import '../../../shared/models/file_analysis_models.dart';
import '../../../shared/models/risk_assessment.dart';
import '../../../shared/services/security_api_service.dart';
import '../../android_integrations/presentation/android_file_guard_dialog.dart';
import '../../android_integrations/services/android_integration_service.dart';

enum _ConsentChoice { uploadWithConsent, localInspectionOnly, cancel }

class FileScannerScreen extends StatefulWidget {
  const FileScannerScreen({
    required this.apiService,
    required this.defaultSaveToHistory,
    required this.allowExternalUploadWithConsent,
    required this.onAssessmentRecorded,
    this.androidIntegrationService,
    this.pendingAndroidUri,
    super.key,
  });

  final SecurityApiService apiService;
  final bool defaultSaveToHistory;
  final bool allowExternalUploadWithConsent;
  final AndroidIntegrationService? androidIntegrationService;
  final AndroidReadUriResult? pendingAndroidUri;
  final Future<void> Function(
    RiskAssessment assessment,
    String title,
    bool synced,
  ) onAssessmentRecorded;

  @override
  State<FileScannerScreen> createState() => _FileScannerScreenState();
}

class _FileScannerScreenState extends State<FileScannerScreen> {
  final PlatformBridge _platformBridge = createPlatformBridge();
  StreamSubscription<RawPickedFile>? _dropSubscription;

  PickedFileData? _selectedFile;
  String? _activeAndroidUri;
  late bool _saveToHistory = widget.defaultSaveToHistory;
  bool _isProcessing = false;
  String? _statusStep;
  String? _errorMessage;
  RiskAssessment? _assessment;

  @override
  void initState() {
    super.initState();
    _dropSubscription = _platformBridge.watchDroppedFiles().listen(
      _handleRawFile,
      onError: (Object err) {
        if (!mounted) return;
        setState(() {
          _errorMessage = 'Could not read dropped file: $err';
        });
      },
    );
    final incoming = widget.pendingAndroidUri;
    if (incoming != null) {
      _selectedFile = incoming.file;
      _activeAndroidUri = incoming.uri;
      WidgetsBinding.instance.addPostFrameCallback((_) => _scanFile());
    }
  }

  @override
  void didUpdateWidget(covariant FileScannerScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    final incoming = widget.pendingAndroidUri;
    if (incoming != null &&
        incoming.uri != oldWidget.pendingAndroidUri?.uri) {
      setState(() {
        _selectedFile = incoming.file;
        _activeAndroidUri = incoming.uri;
        _assessment = null;
        _errorMessage = null;
      });
      WidgetsBinding.instance.addPostFrameCallback((_) => _scanFile());
    }
  }

  @override
  void dispose() {
    _dropSubscription?.cancel();
    super.dispose();
  }

  Future<void> _pickFile() async {
    setState(() {
      _errorMessage = null;
    });
    try {
      final raw = await _platformBridge.pickFile(
        allowedExtensions: AppConstants.supportedFileExtensions,
      );
      if (raw == null) return;
      _handleRawFile(raw);
    } on UnsupportedError catch (e) {
      if (!mounted) return;
      setState(() => _errorMessage = e.message);
    } catch (e) {
      if (!mounted) return;
      setState(() => _errorMessage = 'Could not open file picker: $e');
    }
  }

  void _handleRawFile(RawPickedFile raw) {
    final ext = Formatters.fileExtension(raw.filename);
    if (!AppConstants.supportedFileExtensions.contains(ext)) {
      setState(() {
        _errorMessage =
            'Unsupported file format (${ext.isEmpty ? 'unknown' : '.$ext'}). '
            'Supported types: ${AppConstants.supportedFileExtensions.map((e) => '.$e').join(', ')}.';
        _selectedFile = null;
        _assessment = null;
      });
      return;
    }

    if (raw.bytes.isEmpty) {
      setState(() {
        _errorMessage = 'Selected file is empty.';
        _selectedFile = null;
        _assessment = null;
      });
      return;
    }

    if (raw.bytes.length > AppConstants.maxFileSizeBytes) {
      setState(() {
        _errorMessage =
            'File exceeds maximum allowed size of ${Formatters.formatBytes(AppConstants.maxFileSizeBytes)}.';
        _selectedFile = null;
        _assessment = null;
      });
      return;
    }

    final sha256 = Sha256Util.hashBytes(raw.bytes);
    final mime = (raw.mimeType != null && raw.mimeType!.isNotEmpty)
        ? raw.mimeType!
        : Formatters.guessMimeType(raw.filename);

    setState(() {
      _selectedFile = PickedFileData(
        filename: raw.filename,
        bytes: raw.bytes,
        sha256: sha256,
        mimeType: mime,
      );
      _errorMessage = null;
      _assessment = null;
    });
  }

  Future<void> _scanFile() async {
    final file = _selectedFile;
    if (file == null) return;

    setState(() {
      _isProcessing = true;
      _statusStep = 'Checking SHA-256 fingerprint against File Threat Intelligence...';
      _errorMessage = null;
    });

    try {
      final hashResult = await widget.apiService.checkFileHash(
        FileHashCheckRequest(
          sha256: file.sha256,
          filename: file.filename,
          fileSize: file.sizeBytes,
          mimeType: file.mimeType,
        ),
      );

      if (hashResult.knownHash &&
          !hashResult.consentRequired &&
          hashResult.assessment != null) {
        final assessment = hashResult.assessment!;
        await widget.onAssessmentRecorded(
          assessment,
          file.filename,
          _saveToHistory,
        );
        if (!mounted) return;
        setState(() {
          _assessment = assessment;
          _isProcessing = false;
          _statusStep = null;
        });
        if (_activeAndroidUri != null) {
          await _promptAndroidOpenChooser(file: file, assessment: assessment);
        }
        return;
      }

      if (!mounted) return;
      final choice = await _showConsentDialog(
        file: file,
        reason: hashResult.explanation,
      );

      if (!mounted) return;
      if (choice == null || choice == _ConsentChoice.cancel) {
        setState(() {
          _isProcessing = false;
          _statusStep = null;
        });
        return;
      }

      final externalConsent = choice == _ConsentChoice.uploadWithConsent;
      setState(() {
        _statusStep = externalConsent
            ? 'Uploading file for static inspection and File Threat Intelligence...'
            : 'Running local static file inspection without external upload...';
      });

      final assessment = await widget.apiService.analyzeFile(
        file: file,
        externalUploadConsent: externalConsent,
        saveToHistory: _saveToHistory,
      );
      await widget.onAssessmentRecorded(
        assessment,
        file.filename,
        _saveToHistory,
      );
      if (!mounted) return;
      setState(() {
        _assessment = assessment;
      });
      if (_activeAndroidUri != null) {
        await _promptAndroidOpenChooser(file: file, assessment: assessment);
      }
    } on ApiException catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = e.message;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = 'File scan failed: $e';
      });
    } finally {
      if (mounted) {
        setState(() {
          _isProcessing = false;
          _statusStep = null;
        });
      }
    }
  }

  Future<void> _promptAndroidOpenChooser({
    required PickedFileData file,
    required RiskAssessment assessment,
  }) async {
    final uri = _activeAndroidUri;
    final integration = widget.androidIntegrationService;
    if (uri == null ||
        integration == null ||
        !integration.isSupportedOnCurrentPlatform) {
      return;
    }

    final shouldOpen = await showDialog<bool>(
      context: context,
      builder: (_) => AndroidFileGuardDialog(
        filename: file.filename,
        mimeType: file.mimeType,
        assessment: assessment,
      ),
    );
    if (shouldOpen != true || !mounted) return;

    try {
      await integration.openFileWithChooser(
        uri: uri,
        mimeType: file.mimeType,
      );
    } on PlatformException catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = e.message ?? 'Could not open file in an external app.';
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = 'Could not launch external application chooser: $e';
      });
    }
  }

  Future<_ConsentChoice?> _showConsentDialog({
    required PickedFileData file,
    String? reason,
  }) {
    final allowExternal = widget.allowExternalUploadWithConsent;
    return showDialog<_ConsentChoice>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) {
        return AlertDialog(
          title: const Text('External Threat Scan Consent'),
          content: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 460),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  reason?.trim().isNotEmpty == true
                      ? Formatters.sanitizeDisplayLabel(reason!)
                      : 'This file fingerprint was not found in known threat intelligence records.',
                  style: const TextStyle(
                    fontSize: 13.5,
                    color: AppColors.textSecondary,
                    height: 1.45,
                  ),
                ),
                const SizedBox(height: 12),
                Container(
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: AppColors.surfaceSubtle,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: AppColors.border),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        file.filename,
                        style: const TextStyle(fontWeight: FontWeight.w600),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        'Size: ${Formatters.formatBytes(file.sizeBytes)}',
                        style: const TextStyle(
                          fontSize: 12.5,
                          color: AppColors.textMuted,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        'SHA-256: ${file.sha256}',
                        style: const TextStyle(
                          fontSize: 11.5,
                          fontFamily: 'monospace',
                          color: AppColors.textMuted,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 12),
                Text(
                  allowExternal
                      ? 'Choose whether to upload the file for external File Threat Intelligence scanning, or restrict analysis to local static inspection only.'
                      : 'External file uploads are disabled in Privacy Settings. You can still run local static inspection without external upload.',
                  style: const TextStyle(
                    fontSize: 13,
                    color: AppColors.textSecondary,
                  ),
                ),
              ],
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(_ConsentChoice.cancel),
              child: const Text('Cancel'),
            ),
            OutlinedButton(
              onPressed: () =>
                  Navigator.of(ctx).pop(_ConsentChoice.localInspectionOnly),
              child: const Text('Static Inspection Only'),
            ),
            if (allowExternal)
              FilledButton(
                onPressed: () =>
                    Navigator.of(ctx).pop(_ConsentChoice.uploadWithConsent),
                child: const Text('Consent & Scan File'),
              ),
          ],
        );
      },
    );
  }

  Future<void> _exportReport() async {
    final report = _assessment;
    if (report == null) return;
    final content = const JsonEncoder.withIndent('  ').convert(report.toJson());
    final out = await _platformBridge.exportTextFile(
      filename:
          'neuronix_file_report_${DateTime.now().millisecondsSinceEpoch}.json',
      content: content,
    );
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(
          out != null
              ? 'File security report downloaded ($out).'
              : 'Report export completed.',
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final file = _selectedFile;
    return ListView(
      padding: const EdgeInsets.all(24),
      children: <Widget>[
        SectionCard(
          title: 'Privacy-First File Scanner',
          subtitle:
              'Supported formats: PDF, APK, ZIP, DOC/DOCX, XLS/XLSX, PNG, JPG, WEBP (up to 25 MB). Files are hashed locally before any upload.',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              InkWell(
                borderRadius: BorderRadius.circular(12),
                onTap: _isProcessing ? null : _pickFile,
                child: Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 20,
                    vertical: 28,
                  ),
                  decoration: BoxDecoration(
                    color: AppColors.surfaceSubtle,
                    borderRadius: BorderRadius.circular(12),
                    border: Border.all(
                      color: AppColors.borderStrong,
                    ),
                  ),
                  child: const Column(
                    children: <Widget>[
                      Icon(
                        Icons.upload_file_outlined,
                        size: 32,
                        color: AppColors.accentBlue,
                      ),
                      SizedBox(height: 10),
                      Text(
                        kIsWeb
                            ? 'Click to select a file or drag and drop anywhere here'
                            : 'Tap to choose a document, archive, image, or APK',
                        textAlign: TextAlign.center,
                        style: TextStyle(
                          fontWeight: FontWeight.w600,
                          color: AppColors.textPrimary,
                        ),
                      ),
                      SizedBox(height: 6),
                      Text(
                        'SHA-256 fingerprint is computed locally first. Unknown files ask for explicit consent before external scanning.',
                        textAlign: TextAlign.center,
                        style: TextStyle(
                          fontSize: 12.5,
                          color: AppColors.textMuted,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              if (file != null) ...<Widget>[
                const SizedBox(height: 16),
                Container(
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: AppColors.surfaceWhite,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: AppColors.border),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Row(
                        children: <Widget>[
                          const Icon(
                            Icons.description_outlined,
                            color: AppColors.textPrimary,
                            size: 20,
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              file.filename,
                              style: const TextStyle(
                                fontWeight: FontWeight.w600,
                                color: AppColors.textPrimary,
                              ),
                            ),
                          ),
                          Text(
                            Formatters.formatBytes(file.sizeBytes),
                            style: const TextStyle(
                              fontSize: 12.5,
                              color: AppColors.textMuted,
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 8),
                      SelectableText(
                        'SHA-256: ${file.sha256}',
                        style: const TextStyle(
                          fontSize: 12,
                          fontFamily: 'monospace',
                          color: AppColors.textSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
              const SizedBox(height: 12),
              SwitchListTile.adaptive(
                contentPadding: EdgeInsets.zero,
                value: _saveToHistory,
                onChanged: _isProcessing
                    ? null
                    : (v) => setState(() => _saveToHistory = v),
                title: const Text(
                  'Save file scan to Security History',
                  style: TextStyle(fontSize: 14, fontWeight: FontWeight.w500),
                ),
              ),
              const SizedBox(height: 8),
              Wrap(
                spacing: 12,
                runSpacing: 10,
                children: <Widget>[
                  FilledButton.icon(
                    onPressed:
                        (_selectedFile == null || _isProcessing) ? null : _scanFile,
                    icon: _isProcessing
                        ? const SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(
                              strokeWidth: 2,
                              color: Colors.white,
                            ),
                          )
                        : const Icon(Icons.radar_outlined, size: 18),
                    label: Text(
                      _isProcessing ? 'Scanning File...' : 'Check Hash & Scan',
                    ),
                  ),
                  if (_selectedFile != null && !_isProcessing)
                    OutlinedButton(
                      onPressed: () => setState(() {
                        _selectedFile = null;
                        _activeAndroidUri = null;
                        _assessment = null;
                        _errorMessage = null;
                      }),
                      child: const Text('Clear Selection'),
                    ),
                  if (_activeAndroidUri != null &&
                      _selectedFile != null &&
                      _assessment != null)
                    OutlinedButton.icon(
                      onPressed: () => _promptAndroidOpenChooser(
                        file: _selectedFile!,
                        assessment: _assessment!,
                      ),
                      icon: const Icon(Icons.open_in_new, size: 17),
                      label: const Text('Open With App'),
                    ),
                ],
              ),
              if (_statusStep != null) ...<Widget>[
                const SizedBox(height: 14),
                InfoBanner(
                  icon: Icons.hourglass_top,
                  message: _statusStep!,
                ),
              ],
            ],
          ),
        ),
        if (_errorMessage != null) ...<Widget>[
          const SizedBox(height: 16),
          ErrorStateBanner(
            message: _errorMessage!,
            onRetry: (_selectedFile != null && !_isProcessing) ? _scanFile : null,
          ),
        ],
        if (_assessment != null) ...<Widget>[
          const SizedBox(height: 20),
          AssessmentReportView(
            assessment: _assessment!,
            onDownloadReport: _exportReport,
          ),
        ],
      ],
    );
  }
}
