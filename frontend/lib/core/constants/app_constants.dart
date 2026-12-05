import '../localization/app_language.dart';

/// Product-wide constants, risk classifications, and supported file types.
class AppConstants {
  const AppConstants._();

  static const String appName = 'NeuroNix';
  static const String appSubtitle = 'Personal Digital Security Assistant';

  static const int maxFileSizeBytes = 25 * 1024 * 1024; // 25 MB client guard

  static const List<String> supportedFileExtensions = <String>[
    'pdf',
    'apk',
    'zip',
    'doc',
    'docx',
    'xls',
    'xlsx',
    'png',
    'jpg',
    'jpeg',
    'webp',
  ];

  static const List<String> supportedAudioExtensions = <String>[
    'mp3',
    'wav',
    'm4a',
    'aac',
  ];

  static const List<String> messagePlatforms = <String>[
    'SMS',
    'WhatsApp',
    'Telegram',
    'Email',
    'Social Media',
    'Other',
  ];

  static const String zeroDetectionDisclaimer =
      'Zero detections or a Low Risk rating do not guarantee a message, call, '
      'or file is safe. Always verify requests independently through official channels.';

  static const String inconclusiveDisclaimer =
      'Assessment is Inconclusive because full verification could not be completed. '
      'Exercise caution until you confirm authenticity independently.';
}

/// Exact risk categories returned by security assessments.
enum RiskCategory {
  lowRisk('Low Risk'),
  suspicious('Suspicious'),
  highRisk('High Risk'),
  criticalRisk('Critical Risk'),
  inconclusive('Inconclusive');

  const RiskCategory(this.label);

  final String label;

  String localizedLabel(AppLanguage language) {
    if (language == AppLanguage.en) return label;
    if (language == AppLanguage.hi) {
      return switch (this) {
        RiskCategory.lowRisk => 'कम जोखिम',
        RiskCategory.suspicious => 'संदिग्ध',
        RiskCategory.highRisk => 'उच्च जोखिम',
        RiskCategory.criticalRisk => 'अत्यंत गंभीर जोखिम',
        RiskCategory.inconclusive => 'अनिर्णित',
      };
    }
    return switch (this) {
      RiskCategory.lowRisk => 'कमी धोका',
      RiskCategory.suspicious => 'संशयास्पद',
      RiskCategory.highRisk => 'जास्त धोका',
      RiskCategory.criticalRisk => 'अतिगंभीर धोका',
      RiskCategory.inconclusive => 'अनिर्णित',
    };
  }

  static RiskCategory fromString(String? raw) {
    final normalized = (raw ?? '').trim().toLowerCase();
    return switch (normalized) {
      'low risk' || 'low' => RiskCategory.lowRisk,
      'suspicious' || 'medium' || 'medium risk' => RiskCategory.suspicious,
      'high risk' || 'high' => RiskCategory.highRisk,
      'critical risk' || 'critical' => RiskCategory.criticalRisk,
      'inconclusive' || 'unknown' => RiskCategory.inconclusive,
      _ => RiskCategory.inconclusive,
    };
  }
}
