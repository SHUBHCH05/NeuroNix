import 'package:flutter/material.dart';

import '../../../core/localization/locale_scope.dart';
import '../../../core/networking/api_client.dart';
import '../../../core/theme/app_colors.dart';
import '../../../core/widgets/empty_error_state.dart';
import '../../../core/widgets/section_card.dart';
import '../../../core/widgets/status_banner.dart';
import '../../../shared/models/training_models.dart';
import '../../../shared/services/security_api_service.dart';

class SecurityTrainingScreen extends StatefulWidget {
  const SecurityTrainingScreen({
    required this.apiService,
    this.language = 'en',
    super.key,
  });

  final SecurityApiService apiService;
  final String language;

  @override
  State<SecurityTrainingScreen> createState() => _SecurityTrainingScreenState();
}

class _SecurityTrainingScreenState extends State<SecurityTrainingScreen> {
  List<TrainingScenario> _scenarios = const <TrainingScenario>[];
  List<String> _categories = const <String>[];
  String? _selectedCategory;
  int _currentIndex = 0;
  String? _selectedOptionId;
  TrainingSubmissionResult? _submission;
  final Map<String, TrainingSubmissionResult> _completedById =
      <String, TrainingSubmissionResult>{};

  bool _isLoading = true;
  bool _isSubmitting = false;
  String? _errorMessage;

  @override
  void initState() {
    super.initState();
    _loadScenarios();
  }

  @override
  void didUpdateWidget(covariant SecurityTrainingScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.language != widget.language) {
      _loadScenarios(category: _selectedCategory);
    }
  }

  Future<void> _loadScenarios({String? category}) async {
    setState(() {
      _isLoading = true;
      _errorMessage = null;
      _selectedCategory = category;
    });
    try {
      final result = await widget.apiService.fetchTrainingScenarios(
        category: category,
        language: widget.language,
      );
      if (!mounted) return;
      setState(() {
        _scenarios = result.scenarios;
        if (result.categories.isNotEmpty) {
          _categories = result.categories;
        }
        _currentIndex = 0;
        _selectedOptionId = null;
        _submission = null;
        _isLoading = false;
      });
    } on ApiException catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = e.message;
        _isLoading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = 'Failed to load training scenarios: $e';
        _isLoading = false;
      });
    }
  }

  Future<void> _submitAnswer(TrainingScenario scenario) async {
    final optionId = _selectedOptionId;
    if (optionId == null) return;
    setState(() {
      _isSubmitting = true;
      _errorMessage = null;
    });
    try {
      final res = await widget.apiService.submitTrainingAnswer(
        scenarioId: scenario.id,
        selectedOptionId: optionId,
        language: widget.language,
      );
      if (!mounted) return;
      setState(() {
        _submission = res;
        _completedById[scenario.id] = res;
        _isSubmitting = false;
      });
    } on ApiException catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = e.message;
        _isSubmitting = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = 'Could not submit answer: $e';
        _isSubmitting = false;
      });
    }
  }

  int get _totalScore => _completedById.values
      .fold<int>(0, (sum, item) => sum + item.scoreAwarded);

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final scenario =
        (_scenarios.isNotEmpty && _currentIndex < _scenarios.length)
            ? _scenarios[_currentIndex]
            : null;

    return ListView(
      padding: const EdgeInsets.all(24),
      children: <Widget>[
        SectionCard(
          title: l10n.t('training_title'),
          subtitle: l10n.t('training_sub'),
          trailing: Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
            decoration: BoxDecoration(
              color: AppColors.surfaceSubtle,
              borderRadius: BorderRadius.circular(999),
              border: Border.all(color: AppColors.border),
            ),
            child: Text(
              l10n.t('training_score', <String, String>{
                'done': '${_completedById.length}',
                'score': '$_totalScore',
              }),
              style: const TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w600,
                color: AppColors.textPrimary,
              ),
            ),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              if (_categories.isNotEmpty)
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: <Widget>[
                    ChoiceChip(
                      label: Text(l10n.t('all_categories')),
                      selected: _selectedCategory == null,
                      onSelected: (_) => _loadScenarios(),
                    ),
                    ..._categories.map(
                      (cat) => ChoiceChip(
                        label: Text(cat.replaceAll('_', ' ')),
                        selected: _selectedCategory == cat,
                        onSelected: (_) => _loadScenarios(category: cat),
                      ),
                    ),
                  ],
                ),
            ],
          ),
        ),
        const SizedBox(height: 16),
        if (_isLoading)
          const SectionCard(
            child: Center(
              child: Padding(
                padding: EdgeInsets.all(24),
                child: CircularProgressIndicator(),
              ),
            ),
          )
        else if (_errorMessage != null)
          ErrorStateBanner(
            message: _errorMessage!,
            onRetry: () => _loadScenarios(category: _selectedCategory),
          )
        else if (scenario == null)
          EmptyStateView(
            icon: Icons.school_outlined,
            title: 'No training scenarios available',
            message:
                'Connect to the NeuroNix security service to load interactive defense scenarios.',
            action: OutlinedButton(
              onPressed: () => _loadScenarios(category: _selectedCategory),
              child: const Text('Reload Scenarios'),
            ),
          )
        else
          SectionCard(
            title: scenario.title,
            subtitle:
                'Scenario ${_currentIndex + 1} of ${_scenarios.length} · ${scenario.categoryLabel} · ${scenario.difficulty}',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: AppColors.surfaceSubtle,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: AppColors.border),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        '${scenario.channel} · From: ${scenario.senderDisplay}',
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                          color: AppColors.textMuted,
                        ),
                      ),
                      const SizedBox(height: 8),
                      SelectableText(
                        scenario.promptContent,
                        style: const TextStyle(
                          fontSize: 14,
                          color: AppColors.textPrimary,
                          height: 1.5,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 16),
                const Text(
                  'Choose the safest response:',
                  style: TextStyle(
                    fontWeight: FontWeight.w600,
                    color: AppColors.textPrimary,
                  ),
                ),
                const SizedBox(height: 10),
                ...scenario.options.map((opt) {
                  final selected = _selectedOptionId == opt.id;
                  final sub = _submission;
                  final isCorrectOpt = sub != null && opt.id == sub.correctOptionId;
                  final isWrongSelection =
                      sub != null && selected && !sub.isCorrect;

                  Color border = selected
                      ? AppColors.accentBlue
                      : AppColors.border;
                  Color bg = selected
                      ? AppColors.accentBlueSoft
                      : AppColors.surfaceWhite;
                  if (isCorrectOpt) {
                    border = const Color(0xFF10B981);
                    bg = const Color(0xFFECFDF5);
                  } else if (isWrongSelection) {
                    border = const Color(0xFFEF4444);
                    bg = const Color(0xFFFEF2F2);
                  }

                  return Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: InkWell(
                      borderRadius: BorderRadius.circular(10),
                      onTap: _submission != null || _isSubmitting
                          ? null
                          : () => setState(() => _selectedOptionId = opt.id),
                      child: Container(
                        width: double.infinity,
                        padding: const EdgeInsets.all(14),
                        decoration: BoxDecoration(
                          color: bg,
                          borderRadius: BorderRadius.circular(10),
                          border: Border.all(color: border),
                        ),
                        child: Text(
                          opt.label,
                          style: const TextStyle(
                            fontSize: 13.5,
                            color: AppColors.textPrimary,
                            fontWeight: FontWeight.w500,
                          ),
                        ),
                      ),
                    ),
                  );
                }),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 10,
                  runSpacing: 10,
                  children: <Widget>[
                    FilledButton(
                      onPressed: (_selectedOptionId == null ||
                              _submission != null ||
                              _isSubmitting)
                          ? null
                          : () => _submitAnswer(scenario),
                      child: Text(
                        _isSubmitting ? 'Checking...' : 'Check Answer',
                      ),
                    ),
                    if (_currentIndex > 0)
                      OutlinedButton(
                        onPressed: () => setState(() {
                          _currentIndex--;
                          _selectedOptionId = null;
                          _submission = _completedById[_scenarios[_currentIndex].id];
                        }),
                        child: const Text('Previous'),
                      ),
                    if (_currentIndex < _scenarios.length - 1)
                      OutlinedButton(
                        onPressed: () => setState(() {
                          _currentIndex++;
                          _selectedOptionId = null;
                          _submission = _completedById[_scenarios[_currentIndex].id];
                        }),
                        child: const Text('Next Scenario'),
                      ),
                  ],
                ),
                if (_submission != null) ...<Widget>[
                  const SizedBox(height: 18),
                  InfoBanner(
                    isWarning: !_submission!.isCorrect,
                    icon: _submission!.isCorrect
                        ? Icons.check_circle_outline
                        : Icons.info_outline,
                    message: _submission!.isCorrect
                        ? 'Correct (+${_submission!.scoreAwarded} pts): ${_submission!.explanation}'
                        : 'Needs review: ${_submission!.explanation}',
                  ),
                  if (_submission!.redFlags.isNotEmpty) ...<Widget>[
                    const SizedBox(height: 12),
                    const Text(
                      'Red Flags to Notice',
                      style: TextStyle(fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 6),
                    ..._submission!.redFlags.map(
                      (flag) => Padding(
                        padding: const EdgeInsets.only(bottom: 4),
                        child: Text(
                          '• $flag',
                          style: const TextStyle(
                            fontSize: 13,
                            color: AppColors.textSecondary,
                          ),
                        ),
                      ),
                    ),
                  ],
                  if (_submission!.safetyTakeaway.isNotEmpty) ...<Widget>[
                    const SizedBox(height: 10),
                    Text(
                      'Key takeaway: ${_submission!.safetyTakeaway}',
                      style: const TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w600,
                        color: AppColors.textPrimary,
                      ),
                    ),
                  ],
                ],
              ],
            ),
          ),
      ],
    );
  }
}
