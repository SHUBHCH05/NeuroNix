import '../../core/constants/app_constants.dart';
import '../../core/utilities/formatters.dart';
import 'risk_assessment.dart';

/// Local-first & backend-synced security history record.
class HistoryItem {
  const HistoryItem({
    required this.id,
    required this.sourceType,
    required this.title,
    required this.summary,
    required this.riskCategory,
    required this.riskScore,
    required this.createdAt,
    required this.syncedToBackend,
    this.assessment,
  });

  factory HistoryItem.fromAssessment(
    RiskAssessment assessment, {
    required String title,
    bool syncedToBackend = false,
  }) {
    final generatedId = assessment.incidentId.isNotEmpty
        ? assessment.incidentId
        : 'local-${assessment.createdAt.microsecondsSinceEpoch}';
    return HistoryItem(
      id: generatedId,
      sourceType: assessment.sourceType,
      title: title,
      summary: assessment.explanation,
      riskCategory: assessment.riskCategory,
      riskScore: assessment.riskScore,
      createdAt: assessment.createdAt,
      syncedToBackend: syncedToBackend,
      assessment: assessment,
    );
  }

  factory HistoryItem.fromJson(Map<String, dynamic> json) {
    final rawAssessment = json['assessment'];
    final parsedAssessment = rawAssessment is Map
        ? RiskAssessment.fromJson(Map<String, dynamic>.from(rawAssessment))
        : (json['warning_signs'] != null ||
                json['explanation'] != null ||
                json['scanner_findings'] != null)
            ? RiskAssessment.fromJson(json)
            : null;

    final id = (json['id'] ?? json['incident_id'] ?? '').toString();
    final type = (json['analysis_type'] ??
            json['source_type'] ??
            json['type'] ??
            'message')
        .toString();
    final title = (json['title'] ??
            json['filename'] ??
            json['sender_name'] ??
            '${type[0].toUpperCase()}${type.substring(1)} Scan')
        .toString();

    return HistoryItem(
      id: id,
      sourceType: type,
      title: Formatters.sanitizeDisplayLabel(title),
      summary: Formatters.sanitizeDisplayLabel(
        (json['summary'] ??
                json['explanation'] ??
                parsedAssessment?.explanation ??
                'Recorded ${type.toLowerCase()} assessment.')
            .toString(),
      ),
      riskCategory: RiskCategory.fromString(
        (json['risk_category'] ?? parsedAssessment?.riskCategory.label)
            ?.toString(),
      ),
      riskScore: json['risk_score'] is num
          ? (json['risk_score'] as num).round().clamp(0, 100)
          : (parsedAssessment?.riskScore ?? 0),
      createdAt: DateTime.tryParse(json['created_at']?.toString() ?? '') ??
          DateTime.now(),
      syncedToBackend: json['synced_to_backend'] == true ||
          (json['incident_id'] != null && json['synced_to_backend'] == null),
      assessment: parsedAssessment,
    );
  }

  final String id;
  final String sourceType;
  final String title;
  final String summary;
  final RiskCategory riskCategory;
  final int riskScore;
  final DateTime createdAt;
  final bool syncedToBackend;
  final RiskAssessment? assessment;

  Map<String, dynamic> toJson() {
    return <String, dynamic>{
      'id': id,
      'source_type': sourceType,
      'title': title,
      'summary': summary,
      'risk_category': riskCategory.label,
      'risk_score': riskScore,
      'created_at': createdAt.toIso8601String(),
      'synced_to_backend': syncedToBackend,
      if (assessment != null) 'assessment': assessment!.toJson(),
    };
  }
}
