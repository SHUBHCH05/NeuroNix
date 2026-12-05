import '../../core/utilities/formatters.dart';

class TrainingOption {
  const TrainingOption({
    required this.id,
    required this.label,
  });

  factory TrainingOption.fromJson(Map<String, dynamic> json) {
    return TrainingOption(
      id: (json['id'] ?? '').toString(),
      label: Formatters.sanitizeDisplayLabel((json['label'] ?? '').toString()),
    );
  }

  final String id;
  final String label;
}

class TrainingScenario {
  const TrainingScenario({
    required this.id,
    required this.category,
    required this.categoryLabel,
    required this.title,
    required this.difficulty,
    required this.channel,
    required this.senderDisplay,
    required this.promptContent,
    required this.options,
  });

  factory TrainingScenario.fromJson(Map<String, dynamic> json) {
    final rawOptions = json['options'];
    final options = rawOptions is List
        ? rawOptions
            .whereType<Map<dynamic, dynamic>>()
            .map((m) => TrainingOption.fromJson(Map<String, dynamic>.from(m)))
            .toList()
        : const <TrainingOption>[];

    return TrainingScenario(
      id: (json['id'] ?? '').toString(),
      category: (json['category'] ?? '').toString(),
      categoryLabel: Formatters.sanitizeDisplayLabel(
        (json['category_label'] ?? json['category'] ?? 'Scenario').toString(),
      ),
      title: Formatters.sanitizeDisplayLabel(
        (json['title'] ?? 'Security Scenario').toString(),
      ),
      difficulty: (json['difficulty'] ?? 'standard').toString(),
      channel: (json['channel'] ?? 'Message').toString(),
      senderDisplay: Formatters.sanitizeDisplayLabel(
        (json['sender_display'] ?? 'Unknown Sender').toString(),
      ),
      promptContent: Formatters.sanitizeDisplayLabel(
        (json['prompt_content'] ?? '').toString(),
      ),
      options: options,
    );
  }

  final String id;
  final String category;
  final String categoryLabel;
  final String title;
  final String difficulty;
  final String channel;
  final String senderDisplay;
  final String promptContent;
  final List<TrainingOption> options;
}

class TrainingScenarioListResult {
  const TrainingScenarioListResult({
    required this.scenarios,
    required this.total,
    required this.categories,
  });

  factory TrainingScenarioListResult.fromJson(Map<String, dynamic> json) {
    final rawScenarios = json['scenarios'];
    final scenarios = rawScenarios is List
        ? rawScenarios
            .whereType<Map<dynamic, dynamic>>()
            .map(
              (m) => TrainingScenario.fromJson(Map<String, dynamic>.from(m)),
            )
            .toList()
        : const <TrainingScenario>[];

    final rawCategories = json['categories'];
    final categories = rawCategories is List
        ? rawCategories
            .map((e) => e.toString().trim())
            .where((e) => e.isNotEmpty)
            .toList()
        : const <String>[];

    return TrainingScenarioListResult(
      scenarios: scenarios,
      total: json['total'] is num
          ? (json['total'] as num).round()
          : scenarios.length,
      categories: categories,
    );
  }

  final List<TrainingScenario> scenarios;
  final int total;
  final List<String> categories;
}

class TrainingSubmissionResult {
  const TrainingSubmissionResult({
    required this.scenarioId,
    required this.category,
    required this.isCorrect,
    required this.selectedOptionId,
    required this.correctOptionId,
    required this.scoreAwarded,
    required this.explanation,
    required this.redFlags,
    required this.safetyTakeaway,
  });

  factory TrainingSubmissionResult.fromJson(Map<String, dynamic> json) {
    final rawFlags = json['red_flags'];
    final flags = rawFlags is List
        ? rawFlags
            .map((e) => Formatters.sanitizeDisplayLabel(e.toString().trim()))
            .where((e) => e.isNotEmpty)
            .toList()
        : const <String>[];

    return TrainingSubmissionResult(
      scenarioId: (json['scenario_id'] ?? '').toString(),
      category: (json['category'] ?? '').toString(),
      isCorrect: json['is_correct'] == true,
      selectedOptionId: (json['selected_option_id'] ?? '').toString(),
      correctOptionId: (json['correct_option_id'] ?? '').toString(),
      scoreAwarded: json['score_awarded'] is num
          ? (json['score_awarded'] as num).round()
          : 0,
      explanation: Formatters.sanitizeDisplayLabel(
        (json['explanation'] ?? '').toString(),
      ),
      redFlags: flags,
      safetyTakeaway: Formatters.sanitizeDisplayLabel(
        (json['safety_takeaway'] ?? '').toString(),
      ),
    );
  }

  final String scenarioId;
  final String category;
  final bool isCorrect;
  final String selectedOptionId;
  final String correctOptionId;
  final int scoreAwarded;
  final String explanation;
  final List<String> redFlags;
  final String safetyTakeaway;
}
