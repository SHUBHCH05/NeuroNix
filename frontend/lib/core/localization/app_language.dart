/// Supported UI and security analysis languages.
enum AppLanguage {
  en('en', 'English', 'EN'),
  hi('hi', 'हिन्दी', 'हिं'),
  mr('mr', 'मराठी', 'मर');

  const AppLanguage(this.code, this.nativeName, this.shortCode);

  final String code;
  final String nativeName;
  final String shortCode;

  static AppLanguage fromCode(String? raw) {
    final normalized = (raw ?? '').trim().toLowerCase();
    if (normalized == 'hi' || normalized.startsWith('hi-') || normalized.startsWith('hi_')) {
      return AppLanguage.hi;
    }
    if (normalized == 'mr' || normalized.startsWith('mr-') || normalized.startsWith('mr_')) {
      return AppLanguage.mr;
    }
    return AppLanguage.en;
  }
}
