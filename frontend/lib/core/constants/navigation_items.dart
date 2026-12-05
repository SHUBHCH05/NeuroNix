import 'package:flutter/material.dart';

import '../localization/app_strings.dart';

/// Eight primary navigation sections of NeuroNix.
enum AppSection {
  home(
    label: 'Home',
    shortLabel: 'Home',
    icon: Icons.shield_outlined,
    selectedIcon: Icons.shield,
  ),
  messages(
    label: 'Message Protection',
    shortLabel: 'Messages',
    icon: Icons.mark_chat_unread_outlined,
    selectedIcon: Icons.mark_chat_unread,
  ),
  files(
    label: 'File Scanner',
    shortLabel: 'Files',
    icon: Icons.insert_drive_file_outlined,
    selectedIcon: Icons.insert_drive_file,
  ),
  calls(
    label: 'Call Protection',
    shortLabel: 'Calls',
    icon: Icons.phone_in_talk_outlined,
    selectedIcon: Icons.phone_in_talk,
  ),
  threatIntel(
    label: 'Threat Intelligence',
    shortLabel: 'Intel',
    icon: Icons.hub_outlined,
    selectedIcon: Icons.hub,
  ),
  history(
    label: 'Security History',
    shortLabel: 'History',
    icon: Icons.history_outlined,
    selectedIcon: Icons.history,
  ),
  training(
    label: 'Security Training',
    shortLabel: 'Training',
    icon: Icons.school_outlined,
    selectedIcon: Icons.school,
  ),
  settings(
    label: 'Privacy Settings',
    shortLabel: 'Privacy',
    icon: Icons.tune_outlined,
    selectedIcon: Icons.tune,
  );

  const AppSection({
    required this.label,
    required this.shortLabel,
    required this.icon,
    required this.selectedIcon,
  });

  final String label;
  final String shortLabel;
  final IconData icon;
  final IconData selectedIcon;

  String localizedLabel(AppStrings s) {
    return switch (this) {
      AppSection.home => s.t('nav_home'),
      AppSection.messages => s.t('nav_messages'),
      AppSection.files => s.t('nav_files'),
      AppSection.calls => s.t('nav_calls'),
      AppSection.threatIntel => s.t('nav_threat_intel'),
      AppSection.history => s.t('nav_history'),
      AppSection.training => s.t('nav_training'),
      AppSection.settings => s.t('nav_settings'),
    };
  }

  String localizedShortLabel(AppStrings s) {
    return switch (this) {
      AppSection.home => s.t('nav_home_short'),
      AppSection.messages => s.t('nav_messages_short'),
      AppSection.files => s.t('nav_files_short'),
      AppSection.calls => s.t('nav_calls_short'),
      AppSection.threatIntel => s.t('nav_threat_intel_short'),
      AppSection.history => s.t('nav_history_short'),
      AppSection.training => s.t('nav_training_short'),
      AppSection.settings => s.t('nav_settings_short'),
    };
  }
}
