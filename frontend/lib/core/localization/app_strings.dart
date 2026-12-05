import 'app_language.dart';
import 'strings_en.dart';
import 'strings_hi.dart';
import 'strings_mr.dart';

/// Modular localization lookup with safe English fallback.
class AppStrings {
  const AppStrings(this.language);

  final AppLanguage language;

  static const Map<AppLanguage, Map<String, String>> _tables =
      <AppLanguage, Map<String, String>>{
    AppLanguage.en: enStrings,
    AppLanguage.hi: hiStrings,
    AppLanguage.mr: mrStrings,
  };

  static Map<String, String> tableFor(AppLanguage language) =>
      _tables[language] ?? enStrings;

  String t(String key, [Map<String, String> params = const <String, String>{}]) {
    var value = tableFor(language)[key] ?? enStrings[key] ?? key;
    params.forEach((paramKey, paramValue) {
      value = value.replaceAll('{$paramKey}', paramValue);
    });
    return value;
  }
}
