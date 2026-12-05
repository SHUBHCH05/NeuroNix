import 'dart:convert';

import 'package:flutter/material.dart';

import '../../../core/theme/app_colors.dart';
import '../../../core/utilities/formatters.dart';
import '../../../core/utilities/platform_bridge.dart';
import '../../../core/widgets/empty_error_state.dart';
import '../../../core/widgets/risk_badge.dart';
import '../../../core/widgets/section_card.dart';
import '../../../shared/components/assessment_report_view.dart';
import '../../../shared/models/history_item.dart';

class SecurityHistoryScreen extends StatefulWidget {
  const SecurityHistoryScreen({
    required this.history,
    required this.syncEnabled,
    required this.isSyncing,
    required this.onToggleSync,
    required this.onSyncNow,
    required this.onLoadDetail,
    required this.onDeleteItem,
    required this.onClearAll,
    super.key,
  });

  final List<HistoryItem> history;
  final bool syncEnabled;
  final bool isSyncing;
  final ValueChanged<bool> onToggleSync;
  final Future<void> Function() onSyncNow;
  final Future<HistoryItem?> Function(HistoryItem item) onLoadDetail;
  final Future<void> Function(HistoryItem item) onDeleteItem;
  final Future<void> Function() onClearAll;

  @override
  State<SecurityHistoryScreen> createState() => _SecurityHistoryScreenState();
}

class _SecurityHistoryScreenState extends State<SecurityHistoryScreen> {
  final TextEditingController _searchCtrl = TextEditingController();
  final PlatformBridge _platformBridge = createPlatformBridge();
  String _typeFilter = 'all';
  HistoryItem? _selectedItem;

  @override
  void dispose() {
    _searchCtrl.dispose();
    super.dispose();
  }

  List<HistoryItem> get _filtered {
    final query = _searchCtrl.text.trim().toLowerCase();
    return widget.history.where((item) {
      if (_typeFilter != 'all' &&
          item.sourceType.toLowerCase() != _typeFilter) {
        return false;
      }
      if (query.isEmpty) return true;
      return item.title.toLowerCase().contains(query) ||
          item.summary.toLowerCase().contains(query) ||
          item.riskCategory.label.toLowerCase().contains(query);
    }).toList();
  }

  Future<void> _openItem(HistoryItem item) async {
    final detailed = await widget.onLoadDetail(item);
    if (!mounted) return;
    setState(() {
      _selectedItem = detailed ?? item;
    });
  }

  Future<void> _confirmClearAll() async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Clear Security History'),
        content: const Text(
          'This removes all locally stored assessments (and synced service history when enabled). This action cannot be undone.',
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('Clear All'),
          ),
        ],
      ),
    );
    if (confirmed == true) {
      await widget.onClearAll();
      if (mounted) {
        setState(() => _selectedItem = null);
      }
    }
  }

  Future<void> _exportSelected(HistoryItem item) async {
    final payload = item.assessment?.toJson() ?? item.toJson();
    final content = const JsonEncoder.withIndent('  ').convert(payload);
    final out = await _platformBridge.exportTextFile(
      filename: 'neuronix_history_${item.id}.json',
      content: content,
    );
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(
          out != null ? 'Report exported ($out).' : 'Report exported.',
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final selected = _selectedItem;
    if (selected != null) {
      return ListView(
        padding: const EdgeInsets.all(24),
        children: <Widget>[
          Row(
            children: <Widget>[
              OutlinedButton.icon(
                onPressed: () => setState(() => _selectedItem = null),
                icon: const Icon(Icons.arrow_back, size: 17),
                label: const Text('Back to History'),
              ),
              const Spacer(),
              OutlinedButton.icon(
                onPressed: () async {
                  await widget.onDeleteItem(selected);
                  if (mounted) {
                    setState(() => _selectedItem = null);
                  }
                },
                icon: const Icon(Icons.delete_outline, size: 17),
                label: const Text('Delete Record'),
              ),
            ],
          ),
          const SizedBox(height: 16),
          if (selected.assessment != null)
            AssessmentReportView(
              assessment: selected.assessment!,
              onDownloadReport: () => _exportSelected(selected),
            )
          else
            SectionCard(
              title: selected.title,
              subtitle: Formatters.formatTimestamp(selected.createdAt),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  RiskBadge(
                    category: selected.riskCategory,
                    score: selected.riskScore,
                  ),
                  const SizedBox(height: 12),
                  Text(selected.summary),
                ],
              ),
            ),
        ],
      );
    }

    final items = _filtered;

    return ListView(
      padding: const EdgeInsets.all(24),
      children: <Widget>[
        SectionCard(
          title: 'Local-First Security History',
          subtitle:
              'Assessments are persisted on your device first and optionally synchronized with the security service.',
          trailing: Wrap(
            spacing: 8,
            children: <Widget>[
              OutlinedButton.icon(
                onPressed: widget.isSyncing ? null : widget.onSyncNow,
                icon: widget.isSyncing
                    ? const SizedBox(
                        width: 14,
                        height: 14,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Icon(Icons.sync, size: 17),
                label: const Text('Sync'),
              ),
              if (widget.history.isNotEmpty)
                OutlinedButton.icon(
                  onPressed: _confirmClearAll,
                  icon: const Icon(Icons.delete_sweep_outlined, size: 17),
                  label: const Text('Clear All'),
                ),
            ],
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              SwitchListTile.adaptive(
                contentPadding: EdgeInsets.zero,
                value: widget.syncEnabled,
                onChanged: widget.onToggleSync,
                title: const Text(
                  'Sync assessments with security service',
                  style: TextStyle(fontSize: 14, fontWeight: FontWeight.w500),
                ),
                subtitle: const Text(
                  'When disabled, history remains strictly local on this browser or device.',
                  style: TextStyle(fontSize: 12.5),
                ),
              ),
              const SizedBox(height: 12),
              LayoutBuilder(
                builder: (context, constraints) {
                  final wide = constraints.maxWidth >= 600;
                  final searchField = TextField(
                    controller: _searchCtrl,
                    onChanged: (_) => setState(() {}),
                    decoration: const InputDecoration(
                      prefixIcon: Icon(Icons.search, size: 18),
                      hintText: 'Filter by title, summary, or risk level...',
                    ),
                  );
                  final filterChips = Wrap(
                    spacing: 8,
                    children: <String>['all', 'message', 'file', 'call'].map((t) {
                      final selectedFilter = _typeFilter == t;
                      return ChoiceChip(
                        label: Text(
                          '${t[0].toUpperCase()}${t.substring(1)}',
                        ),
                        selected: selectedFilter,
                        onSelected: (_) => setState(() => _typeFilter = t),
                      );
                    }).toList(),
                  );

                  if (wide) {
                    return Row(
                      children: <Widget>[
                        Expanded(child: searchField),
                        const SizedBox(width: 14),
                        filterChips,
                      ],
                    );
                  }
                  return Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      searchField,
                      const SizedBox(height: 10),
                      filterChips,
                    ],
                  );
                },
              ),
            ],
          ),
        ),
        const SizedBox(height: 16),
        if (items.isEmpty)
          const EmptyStateView(
            icon: Icons.history_outlined,
            title: 'No matching security records',
            message:
                'Run a message check or file scan, or adjust your search filters.',
          )
        else
          ...items.map((item) {
            return Padding(
              padding: const EdgeInsets.only(bottom: 10),
              child: Container(
                decoration: BoxDecoration(
                  color: AppColors.surfaceWhite,
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: AppColors.border),
                ),
                child: InkWell(
                  borderRadius: BorderRadius.circular(12),
                  onTap: () => _openItem(item),
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Container(
                          width: 38,
                          height: 38,
                          decoration: BoxDecoration(
                            color: AppColors.surfaceSubtle,
                            borderRadius: BorderRadius.circular(9),
                            border: Border.all(color: AppColors.border),
                          ),
                          child: Icon(
                            switch (item.sourceType) {
                              'file' => Icons.insert_drive_file_outlined,
                              'call' => Icons.phone_in_talk_outlined,
                              _ => Icons.mark_chat_unread_outlined,
                            },
                            size: 19,
                            color: AppColors.textPrimary,
                          ),
                        ),
                        const SizedBox(width: 14),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Row(
                                children: <Widget>[
                                  Expanded(
                                    child: Text(
                                      item.title,
                                      style: const TextStyle(
                                        fontWeight: FontWeight.w600,
                                        fontSize: 14.5,
                                        color: AppColors.textPrimary,
                                      ),
                                    ),
                                  ),
                                  RiskBadge(
                                    category: item.riskCategory,
                                    score: item.riskScore,
                                    compact: true,
                                  ),
                                ],
                              ),
                              const SizedBox(height: 6),
                              Text(
                                item.summary,
                                maxLines: 2,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontSize: 13,
                                  color: AppColors.textSecondary,
                                ),
                              ),
                              const SizedBox(height: 8),
                              Row(
                                children: <Widget>[
                                  Text(
                                    '${Formatters.formatTimestamp(item.createdAt)} · ${item.syncedToBackend ? 'Synced' : 'Local only'}',
                                    style: const TextStyle(
                                      fontSize: 12,
                                      color: AppColors.textMuted,
                                    ),
                                  ),
                                  const Spacer(),
                                  IconButton(
                                    tooltip: 'Delete item',
                                    icon: const Icon(
                                      Icons.delete_outline,
                                      size: 18,
                                      color: AppColors.textMuted,
                                    ),
                                    onPressed: () => widget.onDeleteItem(item),
                                  ),
                                ],
                              ),
                            ],
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            );
          }),
      ],
    );
  }
}
