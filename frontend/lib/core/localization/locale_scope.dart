import 'package:flutter/material.dart';

import 'app_language.dart';
import 'app_strings.dart';

/// Inherited localization provider so every widget reacts cleanly when the
/// user switches between English, Hindi, and Marathi.
class AppLocaleScope extends InheritedWidget {
  const AppLocaleScope({
    required this.language,
    required this.strings,
    required this.onLanguageChanged,
    required super.child,
    super.key,
  });

  final AppLanguage language;
  final AppStrings strings;
  final ValueChanged<AppLanguage> onLanguageChanged;

  static AppLocaleScope? maybeOf(BuildContext context) {
    return context.dependOnInheritedWidgetOfExactType<AppLocaleScope>();
  }

  static AppLocaleScope of(BuildContext context) {
    final scope = maybeOf(context);
    if (scope != null) return scope;
    return AppLocaleScope(
      language: AppLanguage.en,
      strings: const AppStrings(AppLanguage.en),
      onLanguageChanged: (_) {},
      child: const SizedBox.shrink(),
    );
  }

  @override
  bool updateShouldNotify(covariant AppLocaleScope oldWidget) {
    return language != oldWidget.language;
  }
}

extension AppLocalizationContext on BuildContext {
  AppLanguage get appLanguage =>
      AppLocaleScope.maybeOf(this)?.language ?? AppLanguage.en;

  AppStrings get l10n =>
      AppLocaleScope.maybeOf(this)?.strings ?? const AppStrings(AppLanguage.en);
}
