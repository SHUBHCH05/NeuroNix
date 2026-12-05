import 'package:flutter/material.dart';

import '../../../core/networking/api_client.dart';
import '../../../core/theme/app_colors.dart';
import '../../../core/utilities/formatters.dart';
import '../../../core/widgets/empty_error_state.dart';
import '../../../core/widgets/risk_badge.dart';
import '../../../core/widgets/section_card.dart';
import '../../../core/widgets/status_banner.dart';
import '../../../shared/components/indicator_chip_list.dart';
import '../../../shared/models/history_item.dart';
import '../../../shared/models/threat_intelligence_models.dart';
import '../../../shared/services/security_api_service.dart';

class ThreatIntelligenceScreen extends StatefulWidget {
  const ThreatIntelligenceScreen({
    required this.apiService,
    required this.history,
    this.initialIncidentId,
    super.key,
  });

  final SecurityApiService apiService;
  final List<HistoryItem> history;
  final String? initialIncidentId;

  @override
  State<ThreatIntelligenceScreen> createState() =>
      _ThreatIntelligenceScreenState();
}

class _ThreatIntelligenceScreenState extends State<ThreatIntelligenceScreen> {
  final _phonesCtrl = TextEditingController();
  final _urlsCtrl = TextEditingController();
  final _domainsCtrl = TextEditingController();
  final _emailsCtrl = TextEditingController();
  final _hashesCtrl = TextEditingController();
  final _orgsCtrl = TextEditingController();
  final _textCtrl = TextEditingController();

  String? _selectedIncidentId;
  bool _isCorrelating = false;
  String? _errorMessage;
  ThreatCorrelationResult? _result;

  @override
  void initState() {
    super.initState();
    if (widget.initialIncidentId != null &&
        widget.initialIncidentId!.isNotEmpty) {
      _selectedIncidentId = widget.initialIncidentId;
      WidgetsBinding.instance.addPostFrameCallback((_) => _correlate());
    }
  }

  @override
  void dispose() {
    _phonesCtrl.dispose();
    _urlsCtrl.dispose();
    _domainsCtrl.dispose();
    _emailsCtrl.dispose();
    _hashesCtrl.dispose();
    _orgsCtrl.dispose();
    _textCtrl.dispose();
    super.dispose();
  }

  List<String> _splitValues(String raw) {
    return raw
        .split(RegExp(r'[\s,;]+'))
        .map((s) => s.trim())
        .where((s) => s.isNotEmpty)
        .toList();
  }

  Future<void> _correlate() async {
    final phones = _splitValues(_phonesCtrl.text);
    final urls = _splitValues(_urlsCtrl.text);
    final domains = _splitValues(_domainsCtrl.text);
    final emails = _splitValues(_emailsCtrl.text);
    final hashes = _splitValues(_hashesCtrl.text);
    final orgs = _orgsCtrl.text
        .split(RegExp(r'[,;\n]+'))
        .map((s) => s.trim())
        .where((s) => s.isNotEmpty)
        .toList();
    final text = _textCtrl.text.trim();

    if ((_selectedIncidentId == null || _selectedIncidentId!.isEmpty) &&
        phones.isEmpty &&
        urls.isEmpty &&
        domains.isEmpty &&
        emails.isEmpty &&
        hashes.isEmpty &&
        orgs.isEmpty &&
        text.isEmpty) {
      setState(() {
        _errorMessage =
            'Select a recorded incident or enter at least one indicator or text snippet to correlate.';
      });
      return;
    }

    setState(() {
      _isCorrelating = true;
      _errorMessage = null;
    });

    try {
      final res = await widget.apiService.correlateThreatIntelligence(
        ThreatCorrelationRequest(
          incidentId: _selectedIncidentId,
          phoneNumbers: phones,
          urls: urls,
          domains: domains,
          emails: emails,
          hashes: hashes,
          impersonatedOrgs: orgs,
          text: text,
        ),
      );
      if (!mounted) return;
      setState(() => _result = res);
    } on ApiException catch (e) {
      if (!mounted) return;
      setState(() => _errorMessage = e.message);
    } catch (e) {
      if (!mounted) return;
      setState(() => _errorMessage = 'Correlation failed: $e');
    } finally {
      if (mounted) setState(() => _isCorrelating = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final syncedHistory = widget.history
        .where((h) => h.syncedToBackend && !h.id.startsWith('local-'))
        .toList();
    final result = _result;

    return ListView(
      padding: const EdgeInsets.all(24),
      children: <Widget>[
        SectionCard(
          title: 'Cross-Incident Threat Correlation',
          subtitle:
              'Find shared phone numbers, links, domains, hashes, emails, and impersonated organizations across past incidents.',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              const InfoBanner(
                icon: Icons.hub_outlined,
                message:
                    'Correlation surfaces shared technical indicators and evidence timelines. Shared wording or formatting never proves two incidents come from the same actor.',
              ),
              const SizedBox(height: 16),
              if (syncedHistory.isNotEmpty) ...<Widget>[
                DropdownButtonFormField<String?>(
                  initialValue: syncedHistory.any((h) => h.id == _selectedIncidentId)
                      ? _selectedIncidentId
                      : null,
                  decoration: const InputDecoration(
                    labelText: 'Correlate From Recorded Incident (optional)',
                  ),
                  items: <DropdownMenuItem<String?>>[
                    const DropdownMenuItem<String?>(
                      value: null,
                      child: Text('Manual indicator query'),
                    ),
                    ...syncedHistory.map(
                      (item) => DropdownMenuItem<String?>(
                        value: item.id,
                        child: Text(
                          '${item.title} (${item.riskCategory.label})',
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                    ),
                  ],
                  onChanged: _isCorrelating
                      ? null
                      : (id) => setState(() => _selectedIncidentId = id),
                ),
                const SizedBox(height: 14),
              ],
              LayoutBuilder(
                builder: (context, constraints) {
                  final wide = constraints.maxWidth >= 680;
                  final phoneField = TextField(
                    controller: _phonesCtrl,
                    decoration: const InputDecoration(
                      labelText: 'Phone Numbers',
                      hintText: 'e.g. +1-555-0199',
                    ),
                  );
                  final urlField = TextField(
                    controller: _urlsCtrl,
                    decoration: const InputDecoration(
                      labelText: 'URLs',
                      hintText: 'e.g. https://verify-example.invalid',
                    ),
                  );
                  final domainField = TextField(
                    controller: _domainsCtrl,
                    decoration: const InputDecoration(
                      labelText: 'Domains',
                      hintText: 'e.g. verify-example.invalid',
                    ),
                  );
                  final emailField = TextField(
                    controller: _emailsCtrl,
                    decoration: const InputDecoration(
                      labelText: 'Emails',
                      hintText: 'e.g. support@example.invalid',
                    ),
                  );
                  if (wide) {
                    return Column(
                      children: <Widget>[
                        Row(
                          children: <Widget>[
                            Expanded(child: phoneField),
                            const SizedBox(width: 14),
                            Expanded(child: urlField),
                          ],
                        ),
                        const SizedBox(height: 12),
                        Row(
                          children: <Widget>[
                            Expanded(child: domainField),
                            const SizedBox(width: 14),
                            Expanded(child: emailField),
                          ],
                        ),
                      ],
                    );
                  }
                  return Column(
                    children: <Widget>[
                      phoneField,
                      const SizedBox(height: 12),
                      urlField,
                      const SizedBox(height: 12),
                      domainField,
                      const SizedBox(height: 12),
                      emailField,
                    ],
                  );
                },
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _hashesCtrl,
                decoration: const InputDecoration(
                  labelText: 'File SHA-256 Hashes (optional)',
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _orgsCtrl,
                decoration: const InputDecoration(
                  labelText: 'Impersonated Organizations (comma-separated)',
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _textCtrl,
                minLines: 2,
                maxLines: 4,
                decoration: const InputDecoration(
                  labelText: 'Message / Call Excerpt (optional)',
                  hintText:
                      'Paste suspicious text to extract and correlate indicators automatically.',
                ),
              ),
              const SizedBox(height: 16),
              Wrap(
                spacing: 12,
                children: <Widget>[
                  FilledButton.icon(
                    onPressed: _isCorrelating ? null : _correlate,
                    icon: _isCorrelating
                        ? const SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(
                              strokeWidth: 2,
                              color: Colors.white,
                            ),
                          )
                        : const Icon(Icons.search, size: 18),
                    label: Text(
                      _isCorrelating ? 'Correlating...' : 'Correlate Indicators',
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
        if (_errorMessage != null) ...<Widget>[
          const SizedBox(height: 16),
          ErrorStateBanner(
            message: _errorMessage!,
            onRetry: _isCorrelating ? null : _correlate,
          ),
        ],
        if (result != null) ...<Widget>[
          const SizedBox(height: 20),
          InfoBanner(
            isWarning: true,
            icon: Icons.policy_outlined,
            message: result.attributionDisclaimer,
          ),
          const SizedBox(height: 16),
          SectionCard(
            title: 'Correlation Summary',
            subtitle:
                'Overall similarity: ${result.overallSimilarity} · Related incidents: ${result.totalRelated}',
            child: result.sharedIndicatorSummary.isEmpty
                ? const Text(
                    'No overlapping technical indicators were found across stored incidents.',
                    style: TextStyle(color: AppColors.textMuted, fontSize: 13),
                  )
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: result.sharedIndicatorSummary.entries.map((entry) {
                      return Padding(
                        padding: const EdgeInsets.only(bottom: 10),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              entry.key.replaceAll('_', ' ').toUpperCase(),
                              style: const TextStyle(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w600,
                                color: AppColors.textMuted,
                              ),
                            ),
                            const SizedBox(height: 6),
                            IndicatorChipList(items: entry.value),
                          ],
                        ),
                      );
                    }).toList(),
                  ),
          ),
          const SizedBox(height: 16),
          SectionCard(
            title: 'Related Incidents',
            child: result.relatedIncidents.isEmpty
                ? const EmptyStateView(
                    icon: Icons.hub_outlined,
                    title: 'No matching incidents found',
                    message:
                        'Analyze additional messages, files, or calls to build cross-incident indicator coverage.',
                  )
                : Column(
                    children: result.relatedIncidents.map((inc) {
                      return Padding(
                        padding: const EdgeInsets.only(bottom: 12),
                        child: Container(
                          padding: const EdgeInsets.all(14),
                          decoration: BoxDecoration(
                            color: AppColors.surfaceSubtle,
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(color: AppColors.border),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Row(
                                children: <Widget>[
                                  Expanded(
                                    child: Text(
                                      inc.title,
                                      style: const TextStyle(
                                        fontWeight: FontWeight.w600,
                                        color: AppColors.textPrimary,
                                      ),
                                    ),
                                  ),
                                  RiskBadge(
                                    category: inc.riskCategory,
                                    score: inc.riskScore,
                                    compact: true,
                                  ),
                                ],
                              ),
                              const SizedBox(height: 6),
                              Text(
                                'Similarity: ${inc.similarityLevel} · ${inc.analysisType.toUpperCase()} · ${Formatters.formatTimestamp(inc.createdAt)}',
                                style: const TextStyle(
                                  fontSize: 12,
                                  color: AppColors.textMuted,
                                ),
                              ),
                              if (inc.evidence.isNotEmpty) ...<Widget>[
                                const SizedBox(height: 8),
                                ...inc.evidence.map(
                                  (ev) => Padding(
                                    padding: const EdgeInsets.only(bottom: 4),
                                    child: Text(
                                      '• $ev',
                                      style: const TextStyle(
                                        fontSize: 13,
                                        color: AppColors.textSecondary,
                                      ),
                                    ),
                                  ),
                                ),
                              ],
                            ],
                          ),
                        ),
                      );
                    }).toList(),
                  ),
          ),
          if (result.timeline.isNotEmpty) ...<Widget>[
            const SizedBox(height: 16),
            SectionCard(
              title: 'Indicator Timeline',
              subtitle: 'Chronological view of matched incidents',
              child: Column(
                children: result.timeline.map((entry) {
                  return Padding(
                    padding: const EdgeInsets.only(bottom: 10),
                    child: Container(
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: AppColors.surfaceWhite,
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(color: AppColors.border),
                      ),
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: <Widget>[
                                Text(
                                  entry.title,
                                  style: const TextStyle(
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                const SizedBox(height: 4),
                                Text(
                                  Formatters.formatTimestamp(entry.createdAt),
                                  style: const TextStyle(
                                    fontSize: 12,
                                    color: AppColors.textMuted,
                                  ),
                                ),
                                if (entry.matchedIndicators.isNotEmpty) ...<Widget>[
                                  const SizedBox(height: 6),
                                  IndicatorChipList(
                                    items: entry.matchedIndicators,
                                  ),
                                ],
                              ],
                            ),
                          ),
                          const SizedBox(width: 10),
                          RiskBadge(
                            category: entry.riskCategory,
                            compact: true,
                          ),
                        ],
                      ),
                    ),
                  );
                }).toList(),
              ),
            ),
          ],
        ],
      ],
    );
  }
}
