import 'package:flutter/material.dart';

import '../../core/constants/app_constants.dart';
import '../../core/localization/locale_scope.dart';
import '../../core/theme/app_colors.dart';
import '../../core/utilities/formatters.dart';
import '../../core/widgets/risk_badge.dart';
import '../../core/widgets/section_card.dart';
import '../../core/widgets/status_banner.dart';
import '../models/risk_assessment.dart';
import 'indicator_chip_list.dart';

class AssessmentReportView extends StatelessWidget {
  const AssessmentReportView({
    required this.assessment,
    this.onDownloadReport,
    super.key,
  });

  final RiskAssessment assessment;
  final VoidCallback? onDownloadReport;

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final palette = AppColors.paletteFor(assessment.riskCategory);
    final showInconclusive =
        assessment.riskCategory == RiskCategory.inconclusive;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        SectionCard(
          title: assessment.title ?? l10n.t('report_default_title'),
          subtitle: l10n.t('report_assessed_meta', <String, String>{
            'time': Formatters.formatTimestamp(assessment.createdAt),
            'confidence': assessment.confidence,
          }),
          trailing: onDownloadReport != null
              ? OutlinedButton.icon(
                  onPressed: onDownloadReport,
                  icon: const Icon(Icons.download_outlined, size: 17),
                  label: Text(l10n.t('export_report')),
                )
              : null,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Wrap(
                spacing: 10,
                runSpacing: 10,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: <Widget>[
                  RiskBadge(
                    category: assessment.riskCategory,
                    score: assessment.riskScore,
                  ),
                  if (assessment.sha256 != null &&
                      assessment.sha256!.isNotEmpty)
                    Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 5,
                      ),
                      decoration: BoxDecoration(
                        color: AppColors.surfaceSubtle,
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(color: AppColors.border),
                      ),
                      child: SelectableText(
                        'SHA-256: ${_shortHash(assessment.sha256!)}',
                        style: const TextStyle(
                          fontSize: 12,
                          fontFamily: 'monospace',
                          color: AppColors.textSecondary,
                        ),
                      ),
                    ),
                ],
              ),
              const SizedBox(height: 14),
              ClipRRect(
                borderRadius: BorderRadius.circular(999),
                child: LinearProgressIndicator(
                  minHeight: 8,
                  value: assessment.riskScore / 100.0,
                  backgroundColor: AppColors.surfaceMuted,
                  color: palette.foreground,
                ),
              ),
              const SizedBox(height: 14),
              InfoBanner(
                isWarning: showInconclusive,
                icon: showInconclusive
                    ? Icons.help_outline
                    : Icons.verified_outlined,
                message: showInconclusive
                    ? l10n.t('inconclusive_disclaimer')
                    : l10n.t('zero_detection_disclaimer'),
              ),
              const SizedBox(height: 16),
              Text(l10n.t('threat_explanation'), style: theme.textTheme.titleSmall),
              const SizedBox(height: 6),
              Text(assessment.explanation, style: theme.textTheme.bodyMedium),
              if (assessment.aiInterpretation.isNotEmpty) ...<Widget>[
                const SizedBox(height: 14),
                Text(
                  l10n.t('ai_security_analysis'),
                  style: theme.textTheme.titleSmall,
                ),
                const SizedBox(height: 6),
                Text(
                  assessment.aiInterpretation,
                  style: theme.textTheme.bodyMedium,
                ),
              ],
            ],
          ),
        ),
        const SizedBox(height: 16),
        LayoutBuilder(
          builder: (context, constraints) {
            final twoColumns = constraints.maxWidth >= 720;
            final confirmedCard = SectionCard(
              title: l10n.t('confirmed_findings'),
              subtitle: l10n.t('confirmed_findings_sub'),
              child: assessment.confirmedIndicators.isEmpty
                  ? Text(
                      l10n.t('no_confirmed'),
                      style: const TextStyle(
                        color: AppColors.textMuted,
                        fontSize: 13,
                      ),
                    )
                  : _BulletList(
                      items: assessment.confirmedIndicators,
                      icon: Icons.gpp_bad_outlined,
                      iconColor: const Color(0xFF991B1B),
                    ),
            );
            final suspiciousCard = SectionCard(
              title: l10n.t('suspicious_signals'),
              subtitle: l10n.t('suspicious_signals_sub'),
              child: assessment.suspiciousIndicators.isEmpty &&
                      assessment.warningSigns.isEmpty
                  ? Text(
                      l10n.t('no_suspicious'),
                      style: const TextStyle(
                        color: AppColors.textMuted,
                        fontSize: 13,
                      ),
                    )
                  : _BulletList(
                      items: <String>{
                        ...assessment.confirmedIndicators.isEmpty
                            ? assessment.warningSigns
                            : assessment.warningSigns,
                        ...assessment.suspiciousIndicators,
                      }.toList(),
                      icon: Icons.warning_amber_rounded,
                      iconColor: const Color(0xFF92400E),
                    ),
            );

            if (twoColumns) {
              return Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Expanded(child: confirmedCard),
                  const SizedBox(width: 16),
                  Expanded(child: suspiciousCard),
                ],
              );
            }
            return Column(
              children: <Widget>[
                confirmedCard,
                const SizedBox(height: 16),
                suspiciousCard,
              ],
            );
          },
        ),
        if (assessment.extractedIndicators.isNotEmpty) ...<Widget>[
          const SizedBox(height: 16),
          SectionCard(
            title: l10n.t('extracted_indicators'),
            subtitle: l10n.t('extracted_indicators_sub'),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: assessment.extractedIndicators.entries.map((entry) {
                return Padding(
                  padding: const EdgeInsets.only(bottom: 12),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        _prettyKey(entry.key),
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                          color: AppColors.textMuted,
                        ),
                      ),
                      const SizedBox(height: 6),
                      IndicatorChipList(items: entry.value),
                    ],
                  ),
                );
              }).toList(),
            ),
          ),
        ],
        if (assessment.scannerFindings.isNotEmpty ||
            assessment.fileMetadata.isNotEmpty) ...<Widget>[
          const SizedBox(height: 16),
          SectionCard(
            title: l10n.t('file_intel_inspection'),
            subtitle: l10n.t('file_intel_inspection_sub'),
            child: _KeyValueSummary(
              entries: <String, dynamic>{
                ...assessment.fileMetadata,
                ...assessment.scannerFindings,
              },
            ),
          ),
        ],
        if (assessment.recommendedActions.isNotEmpty) ...<Widget>[
          const SizedBox(height: 16),
          SectionCard(
            title: l10n.t('recommended_next_steps'),
            child: _BulletList(
              items: assessment.recommendedActions,
              icon: Icons.check_circle_outline,
              iconColor: AppColors.accentBlue,
            ),
          ),
        ],
      ],
    );
  }

  static String _shortHash(String hash) {
    if (hash.length <= 20) return hash;
    return '${hash.substring(0, 12)}...${hash.substring(hash.length - 8)}';
  }

  static String _prettyKey(String raw) {
    return raw
        .replaceAll('_', ' ')
        .split(' ')
        .where((w) => w.isNotEmpty)
        .map((w) => '${w[0].toUpperCase()}${w.substring(1)}')
        .join(' ');
  }
}

class _BulletList extends StatelessWidget {
  const _BulletList({
    required this.items,
    required this.icon,
    required this.iconColor,
  });

  final List<String> items;
  final IconData icon;
  final Color iconColor;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: items.map((item) {
        return Padding(
          padding: const EdgeInsets.only(bottom: 8),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Padding(
                padding: const EdgeInsets.only(top: 2),
                child: Icon(icon, size: 16, color: iconColor),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  item,
                  style: const TextStyle(
                    fontSize: 13.5,
                    color: AppColors.textSecondary,
                    height: 1.4,
                  ),
                ),
              ),
            ],
          ),
        );
      }).toList(),
    );
  }
}

class _KeyValueSummary extends StatelessWidget {
  const _KeyValueSummary({required this.entries});

  final Map<String, dynamic> entries;

  @override
  Widget build(BuildContext context) {
    final items = entries.entries
        .where((e) => e.value != null && e.value.toString().trim().isNotEmpty)
        .toList();
    if (items.isEmpty) {
      return const Text(
        'No additional inspection details available.',
        style: TextStyle(color: AppColors.textMuted, fontSize: 13),
      );
    }

    return Column(
      children: items.map((entry) {
        final valueText = Formatters.sanitizeDisplayLabel(
          entry.value is List
              ? (entry.value as List).join(', ')
              : entry.value.toString(),
        );
        return Padding(
          padding: const EdgeInsets.only(bottom: 8),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              SizedBox(
                width: 150,
                child: Text(
                  AssessmentReportView._prettyKey(entry.key),
                  style: const TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w600,
                    color: AppColors.textMuted,
                  ),
                ),
              ),
              Expanded(
                child: SelectableText(
                  valueText,
                  style: const TextStyle(
                    fontSize: 13,
                    color: AppColors.textPrimary,
                  ),
                ),
              ),
            ],
          ),
        );
      }).toList(),
    );
  }
}
