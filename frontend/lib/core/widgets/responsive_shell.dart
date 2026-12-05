import 'package:flutter/material.dart';

import '../../shared/models/health_status.dart';
import '../constants/app_constants.dart';
import '../constants/navigation_items.dart';
import '../localization/app_language.dart';
import '../localization/locale_scope.dart';
import '../theme/app_colors.dart';
import 'status_banner.dart';

/// Responsive desktop sidebar / mobile drawer + bottom navigation shell.
class ResponsiveShell extends StatelessWidget {
  const ResponsiveShell({
    required this.currentSection,
    required this.onSelectSection,
    required this.health,
    required this.isCheckingHealth,
    required this.onRefreshHealth,
    required this.body,
    super.key,
  });

  final AppSection currentSection;
  final ValueChanged<AppSection> onSelectSection;
  final HealthStatus health;
  final bool isCheckingHealth;
  final VoidCallback onRefreshHealth;
  final Widget body;

  static const double _desktopBreakpoint = 920;

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final width = MediaQuery.sizeOf(context).width;
    final isDesktop = width >= _desktopBreakpoint;

    if (isDesktop) {
      return Scaffold(
        backgroundColor: AppColors.surfaceSubtle,
        body: Row(
          children: <Widget>[
            _DesktopSidebar(
              currentSection: currentSection,
              onSelectSection: onSelectSection,
            ),
            Expanded(
              child: Column(
                children: <Widget>[
                  _TopHeader(
                    title: currentSection.localizedLabel(l10n),
                    health: health,
                    isCheckingHealth: isCheckingHealth,
                    onRefreshHealth: onRefreshHealth,
                  ),
                  Expanded(
                    child: Align(
                      alignment: Alignment.topCenter,
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(maxWidth: 1120),
                        child: AnimatedSwitcher(
                          duration: const Duration(milliseconds: 180),
                          child: KeyedSubtree(
                            key: ValueKey<AppSection>(currentSection),
                            child: body,
                          ),
                        ),
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      );
    }

    const mobilePrimary = <AppSection>[
      AppSection.home,
      AppSection.messages,
      AppSection.files,
      AppSection.history,
    ];
    final navIndex = mobilePrimary.indexOf(currentSection);

    return Scaffold(
      backgroundColor: AppColors.surfaceSubtle,
      appBar: AppBar(
        title: Text(
          currentSection.localizedLabel(l10n),
          style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w600),
        ),
        actions: <Widget>[
          const _LanguageSwitcher(),
          const SizedBox(width: 8),
          Padding(
            padding: const EdgeInsets.only(right: 12),
            child: ServiceStatusPill(
              health: health,
              isChecking: isCheckingHealth,
              onRefresh: onRefreshHealth,
            ),
          ),
        ],
      ),
      drawer: Drawer(
        backgroundColor: AppColors.surfaceWhite,
        child: SafeArea(
          child: _NavList(
            currentSection: currentSection,
            onSelectSection: (section) {
              Navigator.of(context).pop();
              onSelectSection(section);
            },
          ),
        ),
      ),
      body: AnimatedSwitcher(
        duration: const Duration(milliseconds: 180),
        child: KeyedSubtree(
          key: ValueKey<AppSection>(currentSection),
          child: body,
        ),
      ),
      bottomNavigationBar: Container(
        decoration: const BoxDecoration(
          border: Border(top: BorderSide(color: AppColors.border)),
        ),
        child: NavigationBar(
          selectedIndex: navIndex >= 0 ? navIndex : 0,
          onDestinationSelected: (idx) => onSelectSection(mobilePrimary[idx]),
          destinations: mobilePrimary
              .map(
                (s) => NavigationDestination(
                  icon: Icon(s.icon),
                  selectedIcon: Icon(s.selectedIcon),
                  label: s.localizedShortLabel(l10n),
                ),
              )
              .toList(),
        ),
      ),
    );
  }
}

class _LanguageSwitcher extends StatelessWidget {
  const _LanguageSwitcher();

  @override
  Widget build(BuildContext context) {
    final scope = AppLocaleScope.of(context);
    final current = scope.language;
    return Container(
      padding: const EdgeInsets.all(2),
      decoration: BoxDecoration(
        color: AppColors.surfaceSubtle,
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: AppColors.border),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: AppLanguage.values.map((lang) {
          final selected = lang == current;
          return InkWell(
            borderRadius: BorderRadius.circular(999),
            onTap: selected ? null : () => scope.onLanguageChanged(lang),
            child: AnimatedContainer(
              duration: const Duration(milliseconds: 150),
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
              decoration: BoxDecoration(
                color: selected ? AppColors.accentPrimary : Colors.transparent,
                borderRadius: BorderRadius.circular(999),
              ),
              child: Text(
                lang.shortCode,
                style: TextStyle(
                  fontSize: 11.5,
                  fontWeight: FontWeight.w600,
                  color: selected ? Colors.white : AppColors.textSecondary,
                ),
              ),
            ),
          );
        }).toList(),
      ),
    );
  }
}

class _DesktopSidebar extends StatelessWidget {
  const _DesktopSidebar({
    required this.currentSection,
    required this.onSelectSection,
  });

  final AppSection currentSection;
  final ValueChanged<AppSection> onSelectSection;

  @override
  Widget build(BuildContext context) {
    return Container(
      width: 256,
      decoration: const BoxDecoration(
        color: AppColors.surfaceWhite,
        border: Border(right: BorderSide(color: AppColors.border)),
      ),
      child: _NavList(
        currentSection: currentSection,
        onSelectSection: onSelectSection,
      ),
    );
  }
}

class _NavList extends StatelessWidget {
  const _NavList({
    required this.currentSection,
    required this.onSelectSection,
  });

  final AppSection currentSection;
  final ValueChanged<AppSection> onSelectSection;

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Padding(
          padding: const EdgeInsets.fromLTRB(20, 20, 20, 16),
          child: Row(
            children: <Widget>[
              Container(
                width: 34,
                height: 34,
                decoration: BoxDecoration(
                  color: AppColors.accentPrimary,
                  borderRadius: BorderRadius.circular(9),
                ),
                child: const Icon(
                  Icons.shield_outlined,
                  color: Colors.white,
                  size: 19,
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    const Text(
                      AppConstants.appName,
                      style: TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.w700,
                        color: AppColors.textPrimary,
                      ),
                    ),
                    Text(
                      l10n.t('app_tagline'),
                      style: const TextStyle(
                        fontSize: 11,
                        color: AppColors.textMuted,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
        const Divider(),
        Expanded(
          child: ListView(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 12),
            children: AppSection.values.map((section) {
              final selected = section == currentSection;
              return Padding(
                padding: const EdgeInsets.only(bottom: 4),
                child: Material(
                  color: selected
                      ? AppColors.surfaceMuted
                      : Colors.transparent,
                  borderRadius: BorderRadius.circular(9),
                  child: InkWell(
                    borderRadius: BorderRadius.circular(9),
                    onTap: () => onSelectSection(section),
                    child: Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 10,
                      ),
                      child: Row(
                        children: <Widget>[
                          Icon(
                            selected ? section.selectedIcon : section.icon,
                            size: 19,
                            color: selected
                                ? AppColors.textPrimary
                                : AppColors.textMuted,
                          ),
                          const SizedBox(width: 11),
                          Expanded(
                            child: Text(
                              section.localizedLabel(l10n),
                              style: TextStyle(
                                fontSize: 13.5,
                                fontWeight: selected
                                    ? FontWeight.w600
                                    : FontWeight.w500,
                                color: selected
                                    ? AppColors.textPrimary
                                    : AppColors.textSecondary,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              );
            }).toList(),
          ),
        ),
        const Divider(),
        Padding(
          padding: const EdgeInsets.all(16),
          child: Text(
            l10n.t('footer_disclaimer'),
            style: const TextStyle(fontSize: 11.5, color: AppColors.textMuted),
          ),
        ),
      ],
    );
  }
}

class _TopHeader extends StatelessWidget {
  const _TopHeader({
    required this.title,
    required this.health,
    required this.isCheckingHealth,
    required this.onRefreshHealth,
  });

  final String title;
  final HealthStatus health;
  final bool isCheckingHealth;
  final VoidCallback onRefreshHealth;

  @override
  Widget build(BuildContext context) {
    return Container(
      height: 64,
      padding: const EdgeInsets.symmetric(horizontal: 24),
      decoration: const BoxDecoration(
        color: AppColors.surfaceWhite,
        border: Border(bottom: BorderSide(color: AppColors.border)),
      ),
      child: Row(
        children: <Widget>[
          Text(
            title,
            style: const TextStyle(
              fontSize: 18,
              fontWeight: FontWeight.w700,
              color: AppColors.textPrimary,
            ),
          ),
          const Spacer(),
          const _LanguageSwitcher(),
          const SizedBox(width: 12),
          ServiceStatusPill(
            health: health,
            isChecking: isCheckingHealth,
            onRefresh: onRefreshHealth,
          ),
        ],
      ),
    );
  }
}
