import 'package:flutter/material.dart';

import '../constants/app_constants.dart';
import '../localization/locale_scope.dart';
import '../theme/app_colors.dart';

class RiskBadge extends StatelessWidget {
  const RiskBadge({
    required this.category,
    this.score,
    this.compact = false,
    super.key,
  });

  final RiskCategory category;
  final int? score;
  final bool compact;

  IconData get _icon {
    return switch (category) {
      RiskCategory.lowRisk => Icons.verified_user_outlined,
      RiskCategory.suspicious => Icons.warning_amber_rounded,
      RiskCategory.highRisk => Icons.gpp_maybe_outlined,
      RiskCategory.criticalRisk => Icons.gpp_bad_outlined,
      RiskCategory.inconclusive => Icons.help_outline_rounded,
    };
  }

  @override
  Widget build(BuildContext context) {
    final palette = AppColors.paletteFor(category);
    final displayLabel = category.localizedLabel(context.appLanguage);
    return AnimatedContainer(
      duration: const Duration(milliseconds: 200),
      padding: EdgeInsets.symmetric(
        horizontal: compact ? 8 : 11,
        vertical: compact ? 4 : 6,
      ),
      decoration: BoxDecoration(
        color: palette.background,
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: palette.border),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Icon(_icon, size: compact ? 14 : 16, color: palette.foreground),
          const SizedBox(width: 6),
          Text(
            score != null ? '$displayLabel · $score/100' : displayLabel,
            style: TextStyle(
              color: palette.foreground,
              fontSize: compact ? 12 : 13,
              fontWeight: FontWeight.w600,
            ),
          ),
        ],
      ),
    );
  }
}
