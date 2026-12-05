import 'package:flutter/material.dart';

import '../../../core/constants/app_constants.dart';
import '../../../core/localization/locale_scope.dart';
import '../../../core/theme/app_colors.dart';
import '../../../core/utilities/formatters.dart';
import '../../../core/widgets/risk_badge.dart';
import '../../../core/widgets/status_banner.dart';
import '../../../shared/models/risk_assessment.dart';

/// Risk-tiered gate shown before forwarding a scanned Android file URI to an
/// external compatible app via `Intent.createChooser`.
class AndroidFileGuardDialog extends StatefulWidget {
  const AndroidFileGuardDialog({
    required this.filename,
    required this.mimeType,
    required this.assessment,
    super.key,
  });

  final String filename;
  final String mimeType;
  final RiskAssessment assessment;

  @override
  State<AndroidFileGuardDialog> createState() => _AndroidFileGuardDialogState();
}

class _AndroidFileGuardDialogState extends State<AndroidFileGuardDialog> {
  bool _confirmedRisk = false;

  bool get _isApk =>
      Formatters.fileExtension(widget.filename) == 'apk' ||
      widget.mimeType == 'application/vnd.android.package-archive';

  bool get _requiresExtraConfirm =>
      widget.assessment.riskCategory == RiskCategory.highRisk ||
      widget.assessment.riskCategory == RiskCategory.criticalRisk ||
      widget.assessment.riskCategory == RiskCategory.suspicious ||
      _isApk;

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final category = widget.assessment.riskCategory;
    final highDanger = category == RiskCategory.highRisk ||
        category == RiskCategory.criticalRisk;

    return AlertDialog(
      title: Text(l10n.t('android_guard_title')),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 460),
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                widget.filename,
                style: const TextStyle(
                  fontWeight: FontWeight.w600,
                  fontSize: 14.5,
                  color: AppColors.textPrimary,
                ),
              ),
              const SizedBox(height: 10),
              RiskBadge(
                category: category,
                score: widget.assessment.riskScore,
              ),
              const SizedBox(height: 12),
              Text(
                widget.assessment.explanation,
                style: const TextStyle(
                  fontSize: 13.5,
                  color: AppColors.textSecondary,
                  height: 1.45,
                ),
              ),
              if (_isApk) ...<Widget>[
                const SizedBox(height: 12),
                const InfoBanner(
                  isWarning: true,
                  icon: Icons.android_outlined,
                  message:
                      'Android Package (APK) file detected. NeuroNix never silently installs APKs. Only proceed if you completely trust the publisher.',
                ),
              ],
              if (highDanger) ...<Widget>[
                const SizedBox(height: 12),
                const InfoBanner(
                  isWarning: true,
                  icon: Icons.gpp_bad_outlined,
                  message:
                      'Elevated security risk detected. Opening this file in another app may expose your device or account.',
                ),
              ] else ...<Widget>[
                const SizedBox(height: 12),
                const InfoBanner(
                  message: AppConstants.zeroDetectionDisclaimer,
                ),
              ],
              if (_requiresExtraConfirm) ...<Widget>[
                const SizedBox(height: 12),
                CheckboxListTile(
                  contentPadding: EdgeInsets.zero,
                  value: _confirmedRisk,
                  onChanged: (v) => setState(() => _confirmedRisk = v == true),
                  title: Text(
                    highDanger
                        ? 'I understand the High/Critical Risk warning and choose to open this file.'
                        : 'I want to choose an external application to open this file.',
                    style: const TextStyle(fontSize: 13),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(false),
          child: Text(l10n.t('keep_closed')),
        ),
        FilledButton.icon(
          onPressed: (!_requiresExtraConfirm || _confirmedRisk)
              ? () => Navigator.of(context).pop(true)
              : null,
          icon: const Icon(Icons.open_in_new, size: 17),
          label: Text(l10n.t('choose_app_open')),
        ),
      ],
    );
  }
}
