import 'package:flutter/material.dart';

import '../../shared/models/health_status.dart';
import '../localization/locale_scope.dart';
import '../theme/app_colors.dart';

class ServiceStatusPill extends StatelessWidget {
  const ServiceStatusPill({
    required this.health,
    required this.isChecking,
    required this.onRefresh,
    super.key,
  });

  final HealthStatus health;
  final bool isChecking;
  final VoidCallback onRefresh;

  @override
  Widget build(BuildContext context) {
    final connected = health.isConnected;
    final bg =
        connected ? AppColors.statusOnlineBg : AppColors.statusOfflineBg;
    final border = connected
        ? AppColors.statusOnlineBorder
        : AppColors.statusOfflineBorder;
    final fg =
        connected ? AppColors.statusOnlineText : AppColors.statusOfflineText;

    return Tooltip(
      message: connected
          ? 'Security Service connected${health.version != null ? ' (v${health.version})' : ''}'
          : (health.errorMessage ?? 'Security Service offline'),
      child: InkWell(
        borderRadius: BorderRadius.circular(999),
        onTap: isChecking ? null : onRefresh,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
          decoration: BoxDecoration(
            color: bg,
            borderRadius: BorderRadius.circular(999),
            border: Border.all(color: border),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              if (isChecking)
                SizedBox(
                  width: 10,
                  height: 10,
                  child: CircularProgressIndicator(
                    strokeWidth: 1.8,
                    color: fg,
                  ),
                )
              else
                Container(
                  width: 8,
                  height: 8,
                  decoration: BoxDecoration(
                    color: fg,
                    shape: BoxShape.circle,
                  ),
                ),
              const SizedBox(width: 7),
              Text(
                isChecking
                    ? context.l10n.t('status_checking')
                    : (connected
                        ? context.l10n.t('status_connected')
                        : context.l10n.t('status_offline')),
                style: TextStyle(
                  color: fg,
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(width: 4),
              Icon(Icons.refresh, size: 14, color: fg),
            ],
          ),
        ),
      ),
    );
  }
}

class InfoBanner extends StatelessWidget {
  const InfoBanner({
    required this.message,
    this.icon = Icons.info_outline,
    this.isWarning = false,
    this.action,
    super.key,
  });

  final String message;
  final IconData icon;
  final bool isWarning;
  final Widget? action;

  @override
  Widget build(BuildContext context) {
    final bg =
        isWarning ? const Color(0xFFFFFBEB) : AppColors.surfaceSubtle;
    final border = isWarning ? const Color(0xFFFDE68A) : AppColors.border;
    final fg =
        isWarning ? const Color(0xFF92400E) : AppColors.textSecondary;

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: border),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(icon, size: 18, color: fg),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              message,
              style: TextStyle(color: fg, fontSize: 13, height: 1.4),
            ),
          ),
          if (action != null) ...<Widget>[
            const SizedBox(width: 10),
            action!,
          ],
        ],
      ),
    );
  }
}
