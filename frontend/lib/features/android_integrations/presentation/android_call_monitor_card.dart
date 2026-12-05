import 'package:flutter/material.dart';

import '../../../core/theme/app_colors.dart';
import '../../../core/utilities/formatters.dart';
import '../../../core/widgets/section_card.dart';
import '../../../core/widgets/status_banner.dart';
import '../services/android_integration_service.dart';

/// Android SAF Call Recording Directory Monitor configuration & pending queue.
class AndroidCallMonitorCard extends StatefulWidget {
  const AndroidCallMonitorCard({
    required this.integrationService,
    required this.onInspectPendingRecording,
    super.key,
  });

  final AndroidIntegrationService integrationService;
  final Future<void> Function(PendingCallRecording recording)
      onInspectPendingRecording;

  @override
  State<AndroidCallMonitorCard> createState() => _AndroidCallMonitorCardState();
}

class _AndroidCallMonitorCardState extends State<AndroidCallMonitorCard> {
  CallMonitorState _state = const CallMonitorState();
  final _selectedCtrl = TextEditingController();
  final _excludedCtrl = TextEditingController();
  bool _loading = true;
  bool _saving = false;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _selectedCtrl.dispose();
    _excludedCtrl.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    final s = await widget.integrationService.getCallMonitorState();
    if (!mounted) return;
    setState(() {
      _state = s;
      _selectedCtrl.text = s.selectedNumbers;
      _excludedCtrl.text = s.excludedNumbers;
      _loading = false;
    });
  }

  Future<void> _pickFolder() async {
    setState(() {
      _saving = true;
      _statusMessage = null;
    });
    try {
      final updated = await widget.integrationService.pickSafCallFolder();
      if (!mounted) return;
      if (updated != null) {
        setState(() {
          _state = updated;
          _statusMessage =
              'Folder access persisted. Background periodic scan scheduled.';
        });
      }
    } catch (e) {
      if (!mounted) return;
      setState(() => _statusMessage = 'Could not select folder: $e');
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  Future<void> _saveRules({
    String? mode,
    bool? requireConfirmation,
    bool? deleteTempCopies,
  }) async {
    setState(() {
      _saving = true;
      _statusMessage = null;
    });
    final updated = await widget.integrationService.updateCallMonitorRules(
      mode: mode ?? _state.mode,
      requireConfirmation: requireConfirmation ?? _state.requireConfirmation,
      deleteTempCopies: deleteTempCopies ?? _state.deleteTempCopies,
      selectedNumbers: _selectedCtrl.text.trim(),
      excludedNumbers: _excludedCtrl.text.trim(),
    );
    if (!mounted) return;
    setState(() {
      _state = updated;
      _saving = false;
      _statusMessage = 'Folder monitoring rules updated.';
    });
  }

  Future<void> _scanNow() async {
    setState(() {
      _saving = true;
      _statusMessage = null;
    });
    final updated = await widget.integrationService.scanSafFolderNow();
    if (!mounted) return;
    setState(() {
      _state = updated;
      _saving = false;
      _statusMessage =
          'Folder check complete (${updated.pendingRecordings.length} pending item(s)).';
    });
  }

  @override
  Widget build(BuildContext context) {
    if (!widget.integrationService.isSupportedOnCurrentPlatform) {
      return const SectionCard(
        title: 'Android Call Recording Folder Monitor',
        subtitle: 'Available on Android devices only',
        child: InfoBanner(
          icon: Icons.phone_android,
          message:
              'Storage Access Framework folder monitoring runs on Android builds only. On Web, use manual audio upload above.',
        ),
      );
    }

    return SectionCard(
      title: 'Call Recording Folder Monitor (Android)',
      subtitle:
          'Monitor a user-selected folder where your call recorder saves audio files, using Storage Access Framework.',
      trailing: _loading
          ? const SizedBox(
              width: 18,
              height: 18,
              child: CircularProgressIndicator(strokeWidth: 2),
            )
          : OutlinedButton.icon(
              onPressed: _saving ? null : _pickFolder,
              icon: const Icon(Icons.folder_open_outlined, size: 17),
              label: Text(
                _state.folderUri == null ? 'Select Folder' : 'Change Folder',
              ),
            ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const InfoBanner(
            isWarning: true,
            icon: Icons.info_outline,
            message:
                'Platform limitation: NeuroNix never records calls directly and cannot guarantee real-time scanning. Periodic background checks depend on your recorder saving audio to the selected folder and device battery settings.',
          ),
          const SizedBox(height: 14),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: AppColors.surfaceSubtle,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: AppColors.border),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  _state.folderUri ?? 'No SAF recording folder selected yet',
                  style: const TextStyle(
                    fontSize: 12.5,
                    color: AppColors.textPrimary,
                    fontWeight: FontWeight.w500,
                  ),
                ),
                if (_state.lastScanMs > 0) ...<Widget>[
                  const SizedBox(height: 4),
                  Text(
                    'Last folder check: ${Formatters.formatTimestamp(DateTime.fromMillisecondsSinceEpoch(_state.lastScanMs))}',
                    style: const TextStyle(
                      fontSize: 12,
                      color: AppColors.textMuted,
                    ),
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(height: 14),
          DropdownButtonFormField<String>(
            initialValue: _state.mode,
            decoration: const InputDecoration(
              labelText: 'Monitoring Rule',
            ),
            items: const <DropdownMenuItem<String>>[
              DropdownMenuItem(
                value: 'unsaved_only',
                child: Text('Unsaved numbers only'),
              ),
              DropdownMenuItem(
                value: 'all_calls',
                child: Text('All audio files in folder'),
              ),
              DropdownMenuItem(
                value: 'selected_only',
                child: Text('Selected numbers only'),
              ),
              DropdownMenuItem(
                value: 'disabled',
                child: Text('Disabled'),
              ),
            ],
            onChanged: _saving
                ? null
                : (mode) {
                    if (mode != null) _saveRules(mode: mode);
                  },
          ),
          const SizedBox(height: 10),
          SwitchListTile.adaptive(
            contentPadding: EdgeInsets.zero,
            value: _state.requireConfirmation,
            onChanged: _saving
                ? null
                : (v) => _saveRules(requireConfirmation: v),
            title: const Text(
              'Require confirmation before analyzing discovered audio',
              style: TextStyle(fontSize: 13.5),
            ),
          ),
          SwitchListTile.adaptive(
            contentPadding: EdgeInsets.zero,
            value: _state.deleteTempCopies,
            onChanged:
                _saving ? null : (v) => _saveRules(deleteTempCopies: v),
            title: const Text(
              'Delete temporary inspection copies immediately',
              style: TextStyle(fontSize: 13.5),
            ),
          ),
          const SizedBox(height: 8),
          TextField(
            controller: _selectedCtrl,
            decoration: const InputDecoration(
              labelText: 'Selected Numbers (comma-separated, optional)',
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _excludedCtrl,
            decoration: const InputDecoration(
              labelText: 'Excluded Numbers (comma-separated, optional)',
            ),
          ),
          const SizedBox(height: 12),
          Wrap(
            spacing: 10,
            runSpacing: 10,
            children: <Widget>[
              OutlinedButton.icon(
                onPressed: _saving ? null : () => _saveRules(),
                icon: const Icon(Icons.save_outlined, size: 17),
                label: const Text('Save Rules'),
              ),
              if (_state.folderUri != null)
                FilledButton.icon(
                  onPressed: _saving ? null : _scanNow,
                  icon: const Icon(Icons.refresh, size: 17),
                  label: const Text('Check Folder Now'),
                ),
            ],
          ),
          if (_statusMessage != null) ...<Widget>[
            const SizedBox(height: 12),
            InfoBanner(message: _statusMessage!),
          ],
          if (_state.pendingRecordings.isNotEmpty) ...<Widget>[
            const SizedBox(height: 16),
            const Text(
              'Discovered Recordings Pending Review',
              style: TextStyle(
                fontWeight: FontWeight.w600,
                color: AppColors.textPrimary,
              ),
            ),
            const SizedBox(height: 8),
            ..._state.pendingRecordings.map(
              (rec) => Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Container(
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: AppColors.surfaceSubtle,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: AppColors.border),
                  ),
                  child: Row(
                    children: <Widget>[
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              rec.name,
                              style: const TextStyle(
                                fontWeight: FontWeight.w600,
                                fontSize: 13.5,
                              ),
                            ),
                            Text(
                              Formatters.formatBytes(rec.sizeBytes),
                              style: const TextStyle(
                                fontSize: 12,
                                color: AppColors.textMuted,
                              ),
                            ),
                          ],
                        ),
                      ),
                      FilledButton(
                        onPressed: () => widget.onInspectPendingRecording(rec),
                        child: const Text('Inspect'),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}
