import '../../core/constants/app_constants.dart';
import '../../core/utilities/formatters.dart';

/// Unified security assessment model returned by message, file, and call analyses.
class RiskAssessment {
  const RiskAssessment({
    required this.incidentId,
    required this.sourceType,
    required this.riskCategory,
    required this.riskScore,
    required this.confidence,
    required this.warningSigns,
    required this.suspiciousIndicators,
    required this.confirmedIndicators,
    required this.extractedIndicators,
    required this.explanation,
    required this.scannerFindings,
    required this.aiInterpretation,
    required this.recommendedActions,
    required this.createdAt,
    this.title,
    this.fileMetadata = const <String, dynamic>{},
    this.consentRequired = false,
    this.consentReason,
    this.sha256,
  });

  factory RiskAssessment.fromJson(
    Map<String, dynamic> json, {
    String fallbackSourceType = 'message',
    String? fallbackTitle,
  }) {
    final rawScore = json['risk_score'];
    final parsedScore = rawScore is num
        ? rawScore.round().clamp(0, 100)
        : (int.tryParse(rawScore?.toString() ?? '') ?? 0).clamp(0, 100);

    final inspection = _readMap(
      json['file_inspection'] ??
          json['file_metadata'] ??
          json['static_inspection'],
    );
    final mergedMetadata = <String, dynamic>{
      if (json['filename'] != null) 'filename': json['filename'],
      if (json['file_type'] != null) 'file_type': json['file_type'],
      if (json['mime_type'] != null) 'mime_type': json['mime_type'],
      if (json['file_size'] != null)
        'file_size': json['file_size'] is int
            ? Formatters.formatBytes(json['file_size'] as int)
            : json['file_size'],
      ...inspection,
    };

    return RiskAssessment(
      incidentId: (json['incident_id'] ?? json['id'] ?? '').toString(),
      sourceType: (json['analysis_type'] ??
              json['source_type'] ??
              json['type'] ??
              fallbackSourceType)
          .toString(),
      riskCategory: RiskCategory.fromString(json['risk_category']?.toString()),
      riskScore: parsedScore,
      confidence: _formatConfidence(json['confidence']),
      warningSigns: _readStringList(json['warning_signs']),
      suspiciousIndicators: _readStringList(json['suspicious_indicators']),
      confirmedIndicators: _readStringList(json['confirmed_indicators']),
      extractedIndicators: _readIndicatorsMap(json['extracted_indicators']),
      explanation: Formatters.sanitizeDisplayLabel(
        (json['explanation'] ??
                json['privacy_explanation'] ??
                'Security assessment completed. Review the indicators and guidance below.')
            .toString(),
      ),
      scannerFindings: _sanitizeMap(_readMap(json['scanner_findings'])),
      aiInterpretation: _readInterpretation(json['ai_interpretation']),
      recommendedActions: _readStringList(json['recommended_actions']),
      createdAt: DateTime.tryParse(json['created_at']?.toString() ?? '') ??
          DateTime.now(),
      title: (json['title'] ?? json['filename'] ?? fallbackTitle)?.toString(),
      fileMetadata: _sanitizeMap(mergedMetadata),
      consentRequired: json['consent_required'] == true,
      consentReason:
          (json['privacy_explanation'] ?? json['consent_reason'])?.toString(),
      sha256: (json['sha256'] ?? json['file_sha256'])?.toString(),
    );
  }

  final String incidentId;
  final String sourceType;
  final RiskCategory riskCategory;
  final int riskScore;
  final String confidence;
  final List<String> warningSigns;
  final List<String> suspiciousIndicators;
  final List<String> confirmedIndicators;
  final Map<String, List<String>> extractedIndicators;
  final String explanation;
  final Map<String, dynamic> scannerFindings;
  final String aiInterpretation;
  final List<String> recommendedActions;
  final DateTime createdAt;
  final String? title;
  final Map<String, dynamic> fileMetadata;
  final bool consentRequired;
  final String? consentReason;
  final String? sha256;

  Map<String, dynamic> toJson() {
    return <String, dynamic>{
      'incident_id': incidentId,
      'source_type': sourceType,
      'risk_category': riskCategory.label,
      'risk_score': riskScore,
      'confidence': confidence,
      'warning_signs': warningSigns,
      'suspicious_indicators': suspiciousIndicators,
      'confirmed_indicators': confirmedIndicators,
      'extracted_indicators': extractedIndicators,
      'explanation': explanation,
      'scanner_findings': scannerFindings,
      'ai_interpretation': aiInterpretation,
      'recommended_actions': recommendedActions,
      'created_at': createdAt.toIso8601String(),
      if (title != null) 'title': title,
      if (fileMetadata.isNotEmpty) 'file_metadata': fileMetadata,
      'consent_required': consentRequired,
      if (consentReason != null) 'consent_reason': consentReason,
      if (sha256 != null) 'sha256': sha256,
    };
  }

  static String _formatConfidence(Object? raw) {
    if (raw == null) return 'moderate';
    if (raw is num) {
      final pct = raw <= 1.0 ? (raw * 100).round() : raw.round();
      return '${pct.clamp(0, 100)}%';
    }
    return Formatters.sanitizeDisplayLabel(raw.toString());
  }

  static List<String> _readStringList(Object? value) {
    if (value is! List) return const <String>[];
    return value
        .map((item) {
          if (item is Map) {
            final label = item['label'] ??
                item['title'] ??
                item['description'] ??
                item['detail'];
            if (label != null) {
              return Formatters.sanitizeDisplayLabel(label.toString());
            }
          }
          return Formatters.sanitizeDisplayLabel(item.toString());
        })
        .where((s) => s.trim().isNotEmpty)
        .toList();
  }

  static Map<String, dynamic> _readMap(Object? value) {
    if (value is Map<String, dynamic>) return value;
    if (value is Map) return Map<String, dynamic>.from(value);
    return const <String, dynamic>{};
  }

  static Map<String, dynamic> _sanitizeMap(Map<String, dynamic> input) {
    final out = <String, dynamic>{};
    input.forEach((key, value) {
      if (value == null) return;
      if (value is String) {
        out[key] = Formatters.sanitizeDisplayLabel(value);
      } else if (value is List) {
        out[key] = value
            .map((e) => Formatters.sanitizeDisplayLabel(e.toString()))
            .toList();
      } else {
        out[key] = value;
      }
    });
    return out;
  }

  static Map<String, List<String>> _readIndicatorsMap(Object? value) {
    if (value is! Map) return const <String, List<String>>{};
    final result = <String, List<String>>{};
    value.forEach((key, val) {
      if (val is List) {
        final items = val
            .map((e) => Formatters.sanitizeDisplayLabel(e.toString().trim()))
            .where((e) => e.isNotEmpty)
            .toList();
        if (items.isNotEmpty) {
          result[key.toString()] = items;
        }
      } else if (val != null && val.toString().trim().isNotEmpty) {
        result[key.toString()] = <String>[
          Formatters.sanitizeDisplayLabel(val.toString().trim()),
        ];
      }
    });
    return result;
  }

  static String _readInterpretation(Object? value) {
    if (value == null) return '';
    if (value is String) return Formatters.sanitizeDisplayLabel(value);
    if (value is Map) {
      final summary = value['summary'] ??
          value['explanation'] ??
          value['assessment'] ??
          value['analysis'];
      final reasoning = value['reasoning'];
      final tactics = value['detected_tactics'];
      final parts = <String>[
        if (summary != null && summary.toString().trim().isNotEmpty)
          Formatters.sanitizeDisplayLabel(summary.toString().trim()),
        if (reasoning != null &&
            reasoning.toString().trim().isNotEmpty &&
            reasoning.toString().trim() != summary?.toString().trim())
          Formatters.sanitizeDisplayLabel(reasoning.toString().trim()),
        if (tactics is List && tactics.isNotEmpty)
          'Detected tactics: ${tactics.map((t) => Formatters.sanitizeDisplayLabel(t.toString())).join(', ')}',
      ];
      if (parts.isNotEmpty) return parts.join('\n');
      return Formatters.sanitizeDisplayLabel(value.toString());
    }
    return Formatters.sanitizeDisplayLabel(value.toString());
  }
}
