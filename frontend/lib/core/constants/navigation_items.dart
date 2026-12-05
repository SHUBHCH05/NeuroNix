import 'package:flutter/material.dart';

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
}
