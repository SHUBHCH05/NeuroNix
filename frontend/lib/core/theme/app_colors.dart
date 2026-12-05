import 'package:flutter/material.dart';

import '../constants/app_constants.dart';

/// Minimalist light/white surface palette with semantic risk colors.
class AppColors {
  const AppColors._();

  static const Color surfaceWhite = Color(0xFFFFFFFF);
  static const Color surfaceSubtle = Color(0xFFF8FAFC);
  static const Color surfaceMuted = Color(0xFFF1F5F9);
  static const Color border = Color(0xFFE2E8F0);
  static const Color borderStrong = Color(0xFFCBD5E1);

  static const Color textPrimary = Color(0xFF0F172A);
  static const Color textSecondary = Color(0xFF334155);
  static const Color textMuted = Color(0xFF64748B);

  static const Color accentPrimary = Color(0xFF0F172A);
  static const Color accentBlue = Color(0xFF1D4ED8);
  static const Color accentBlueSoft = Color(0xFFEFF6FF);
  static const Color accentBlueBorder = Color(0xFFBFDBFE);

  static const Color statusOnlineBg = Color(0xFFECFDF5);
  static const Color statusOnlineBorder = Color(0xFFA7F3D0);
  static const Color statusOnlineText = Color(0xFF065F46);

  static const Color statusOfflineBg = Color(0xFFFEF2F2);
  static const Color statusOfflineBorder = Color(0xFFFECACA);
  static const Color statusOfflineText = Color(0xFF991B1B);

  static RiskPalette paletteFor(RiskCategory category) {
    return switch (category) {
      RiskCategory.lowRisk => const RiskPalette(
          background: Color(0xFFECFDF5),
          border: Color(0xFFA7F3D0),
          foreground: Color(0xFF065F46),
        ),
      RiskCategory.suspicious => const RiskPalette(
          background: Color(0xFFFFFBEB),
          border: Color(0xFFFDE68A),
          foreground: Color(0xFF92400E),
        ),
      RiskCategory.highRisk => const RiskPalette(
          background: Color(0xFFFFF7ED),
          border: Color(0xFFFDBA74),
          foreground: Color(0xFF9A3412),
        ),
      RiskCategory.criticalRisk => const RiskPalette(
          background: Color(0xFFFEF2F2),
          border: Color(0xFFFECACA),
          foreground: Color(0xFF991B1B),
        ),
      RiskCategory.inconclusive => const RiskPalette(
          background: Color(0xFFF1F5F9),
          border: Color(0xFFCBD5E1),
          foreground: Color(0xFF334155),
        ),
    };
  }
}

class RiskPalette {
  const RiskPalette({
    required this.background,
    required this.border,
    required this.foreground,
  });

  final Color background;
  final Color border;
  final Color foreground;
}
