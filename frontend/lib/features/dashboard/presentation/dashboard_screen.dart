import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../../../core/constants/app_constants.dart';
import '../../../core/constants/navigation_items.dart';
import '../../../core/theme/app_colors.dart';
import '../../../core/utilities/formatters.dart';
import '../../../core/widgets/empty_error_state.dart';
import '../../../core/widgets/risk_badge.dart';
import '../../../core/widgets/section_card.dart';
import '../../../core/widgets/status_banner.dart';
import '../../../shared/models/health_status.dart';
import '../../../shared/models/history_item.dart';

class DashboardScreen extends StatelessWidget {
  const DashboardScreen({
    required this.health,
    required this.isCheckingHealth,
    required this.apiBaseUrl,
    required this.history,
    required this.onRefreshHealth,
    required this.onNavigate,
    required this.onInspectHistoryItem,
    super.key,
  });

  final HealthStatus health;
  final bool isCheckingHealth;
  final String apiBaseUrl;
  final List<HistoryItem> history;
  final VoidCallback onRefreshHealth;
  final ValueChanged<AppSection> onNavigate;
  final ValueChanged<HistoryItem> onInspectHistoryItem;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final highAlertCount = history
        .where(
          (item) =>
              item.riskCategory == RiskCategory.highRisk ||
              item.riskCategory == RiskCategory.criticalRisk,
        )
        .length;
    final suspiciousCount = history
        .where((item) => item.riskCategory == RiskCategory.suspicious)
        .length;
    final recentItems = history.take(5).toList();

    return ListView(
      padding: const EdgeInsets.all(24),
      children: <Widget>[
        Text(
          'Security Overview',
          style: theme.textTheme.headlineSmall,
        ),
        const SizedBox(height: 6),
        Text(
          'Inspect suspicious messages, files, and links with transparent risk scoring and local-first history.',
          style: theme.textTheme.bodyMedium,
        ),
        const SizedBox(height: 20),
        LayoutBuilder(
          builder: (context, constraints) {
            final isWide = constraints.maxWidth >= 760;
            final cards = <Widget>[
              _MetricCard(
                label: 'Total Assessments',
                value: '${history.length}',
                icon: Icons.fact_check_outlined,
              ),
              _MetricCard(
                label: 'High / Critical Alerts',
                value: '$highAlertCount',
                icon: Icons.gpp_bad_outlined,
              ),
              _MetricCard(
                label: 'Suspicious Items',
                value: '$suspiciousCount',
                icon: Icons.warning_amber_rounded,
              ),
            ];
            if (isWide) {
              return Row(
                children: <Widget>[
                  Expanded(child: cards[0]),
                  const SizedBox(width: 14),
                  Expanded(child: cards[1]),
                  const SizedBox(width: 14),
                  Expanded(child: cards[2]),
                ],
              );
            }
            return Column(
              children: <Widget>[
                cards[0],
                const SizedBox(height: 12),
                cards[1],
                const SizedBox(height: 12),
                cards[2],
              ],
            );
          },
        ),
        const SizedBox(height: 20),
        SectionCard(
          title: 'Quick Protection Actions',
          subtitle: 'Choose an inspection workflow to verify suspicious content',
          child: Wrap(
            spacing: 12,
            runSpacing: 12,
            children: <Widget>[
              _ActionTile(
                icon: Icons.mark_chat_unread_outlined,
                title: 'Analyze Message',
                description:
                    'Check SMS, chat, or email text for fraud patterns and links.',
                onTap: () => onNavigate(AppSection.messages),
              ),
              _ActionTile(
                icon: Icons.insert_drive_file_outlined,
                title: 'Scan File',
                description:
                    'Compute SHA-256 locally and check threat intelligence before upload.',
                onTap: () => onNavigate(AppSection.files),
              ),
              _ActionTile(
                icon: Icons.phone_in_talk_outlined,
                title: 'Analyze Call Recording',
                description:
                    'Inspect uploaded call audio for impersonation and urgency tactics.',
                onTap: () => onNavigate(AppSection.calls),
              ),
              _ActionTile(
                icon: Icons.history_outlined,
                title: 'Review History',
                description:
                    'Browse past local and synced security assessments.',
                onTap: () => onNavigate(AppSection.history),
              ),
              _ActionTile(
                icon: Icons.tune_outlined,
                title: 'Privacy Settings',
                description:
                    'Manage consent defaults, retention, and service URL.',
                onTap: () => onNavigate(AppSection.settings),
              ),
            ],
          ),
        ),
        const SizedBox(height: 20),
        SectionCard(
          title: 'Security Service Status',
          subtitle: 'Endpoint: $apiBaseUrl',
          trailing: OutlinedButton.icon(
            onPressed: isCheckingHealth ? null : onRefreshHealth,
            icon: const Icon(Icons.refresh, size: 16),
            label: const Text('Check Health'),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Wrap(
                spacing: 12,
                runSpacing: 8,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: <Widget>[
                  ServiceStatusPill(
                    health: health,
                    isChecking: isCheckingHealth,
                    onRefresh: onRefreshHealth,
                  ),
                  if (health.version != null)
                    Text(
                      'Service version ${health.version}',
                      style: theme.textTheme.bodySmall,
                    ),
                ],
              ),
              if (!health.isConnected && health.errorMessage != null) ...<Widget>[
                const SizedBox(height: 12),
                ErrorStateBanner(
                  message: health.errorMessage!,
                  onRetry: onRefreshHealth,
                ),
              ],
              const SizedBox(height: 14),
              const InfoBanner(
                icon: kIsWeb ? Icons.language : Icons.phone_android,
                message: kIsWeb
                    ? 'Running in Web mode. Message analysis, file scanning, local history, and report export are active. Device-level Android file-opening and folder monitoring are available on Android builds only.'
                    : 'Running on mobile/desktop. Assessments rely on security indicators and never claim absolute safety.',
              ),
            ],
          ),
        ),
        const SizedBox(height: 20),
        SectionCard(
          title: 'Recent Assessments',
          subtitle: 'Latest local and synced incident records',
          trailing: history.isNotEmpty
              ? TextButton(
                  onPressed: () => onNavigate(AppSection.history),
                  child: const Text('View All'),
                )
              : null,
          child: recentItems.isEmpty
              ? EmptyStateView(
                  icon: Icons.shield_outlined,
                  title: 'No assessments recorded yet',
                  message:
                      'Analyze a suspicious message or scan a file to build your local security timeline.',
                  action: FilledButton(
                    onPressed: () => onNavigate(AppSection.messages),
                    child: const Text('Analyze First Message'),
                  ),
                )
              : Column(
                  children: recentItems.map((item) {
                    return Padding(
                      padding: const EdgeInsets.only(bottom: 10),
                      child: InkWell(
                        borderRadius: BorderRadius.circular(10),
                        onTap: () => onInspectHistoryItem(item),
                        child: Container(
                          padding: const EdgeInsets.all(14),
                          decoration: BoxDecoration(
                            color: AppColors.surfaceSubtle,
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(color: AppColors.border),
                          ),
                          child: Row(
                            children: <Widget>[
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: <Widget>[
                                    Text(
                                      item.title,
                                      style: const TextStyle(
                                        fontWeight: FontWeight.w600,
                                        color: AppColors.textPrimary,
                                      ),
                                    ),
                                    const SizedBox(height: 4),
                                    Text(
                                      '${item.sourceType.toUpperCase()} · ${Formatters.formatTimestamp(item.createdAt)}',
                                      style: theme.textTheme.bodySmall,
                                    ),
                                  ],
                                ),
                              ),
                              const SizedBox(width: 12),
                              RiskBadge(
                                category: item.riskCategory,
                                score: item.riskScore,
                                compact: true,
                              ),
                            ],
                          ),
                        ),
                      ),
                    );
                  }).toList(),
                ),
        ),
      ],
    );
  }
}

class _MetricCard extends StatelessWidget {
  const _MetricCard({
    required this.label,
    required this.value,
    required this.icon,
  });

  final String label;
  final String value;
  final IconData icon;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: AppColors.surfaceWhite,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: AppColors.border),
      ),
      child: Row(
        children: <Widget>[
          Container(
            width: 42,
            height: 42,
            decoration: BoxDecoration(
              color: AppColors.surfaceSubtle,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: AppColors.border),
            ),
            child: Icon(icon, size: 20, color: AppColors.textPrimary),
          ),
          const SizedBox(width: 14),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  value,
                  style: const TextStyle(
                    fontSize: 22,
                    fontWeight: FontWeight.w700,
                    color: AppColors.textPrimary,
                  ),
                ),
                Text(
                  label,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 12.5,
                    color: AppColors.textMuted,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _ActionTile extends StatelessWidget {
  const _ActionTile({
    required this.icon,
    required this.title,
    required this.description,
    required this.onTap,
  });

  final IconData icon;
  final String title;
  final String description;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      width: 240,
      child: Material(
        color: AppColors.surfaceSubtle,
        borderRadius: BorderRadius.circular(10),
        child: InkWell(
          borderRadius: BorderRadius.circular(10),
          onTap: onTap,
          child: Container(
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: AppColors.border),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Icon(icon, size: 22, color: AppColors.accentBlue),
                const SizedBox(height: 10),
                Text(
                  title,
                  style: const TextStyle(
                    fontWeight: FontWeight.w600,
                    fontSize: 14.5,
                    color: AppColors.textPrimary,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  description,
                  style: const TextStyle(
                    fontSize: 12.5,
                    color: AppColors.textMuted,
                    height: 1.35,
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
