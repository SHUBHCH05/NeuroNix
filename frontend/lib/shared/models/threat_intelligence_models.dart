import '../../core/constants/app_constants.dart';
import '../../core/utilities/formatters.dart';

/// Request payload for `POST /api/threat-intelligence/correlate`.
class ThreatCorrelationRequest {
  const ThreatCorrelationRequest({
    this.incidentId,
    this.phoneNumbers = const <String>[],
    this.urls = const <String>[],
    this.domains = const <String>[],
    this.hashes = const <String>[],
    this.emails = const <String>[],
    this.paymentIds = const <String>[],
    this.impersonatedOrgs = const <String>[],
    this.text,
    this.language = 'en',
  });

  final String? incidentId;
  final List<String> phoneNumbers;
  final List<String> urls;
  final List<String> domains;
  final List<String> hashes;
  final List<String> emails;
  final List<String> paymentIds;
  final List<String> impersonatedOrgs;
  final String? text;
  final String language;

  Map<String, dynamic> toJson() {
    return <String, dynamic>{
      if (incidentId != null && incidentId!.trim().isNotEmpty)
        'incident_id': incidentId!.trim(),
      if (phoneNumbers.isNotEmpty) 'phone_numbers': phoneNumbers,
      if (urls.isNotEmpty) 'urls': urls,
      if (domains.isNotEmpty) 'domains': domains,
      if (hashes.isNotEmpty) 'hashes': hashes,
      if (emails.isNotEmpty) 'emails': emails,
      if (paymentIds.isNotEmpty) 'payment_ids': paymentIds,
      if (impersonatedOrgs.isNotEmpty) 'impersonated_orgs': impersonatedOrgs,
      if (text != null && text!.trim().isNotEmpty) 'text': text!.trim(),
      'language': language,
    };
  }
}

class RelatedIncident {
  const RelatedIncident({
    required this.incidentId,
    required this.title,
    required this.analysisType,
    required this.riskCategory,
    required this.riskScore,
    required this.similarityLevel,
    required this.sharedIndicators,
    required this.evidence,
    required this.createdAt,
  });

  factory RelatedIncident.fromJson(Map<String, dynamic> json) {
    return RelatedIncident(
      incidentId: (json['incident_id'] ?? '').toString(),
      title: Formatters.sanitizeDisplayLabel(
        (json['title'] ?? 'Related Incident').toString(),
      ),
      analysisType: (json['analysis_type'] ?? 'message').toString(),
      riskCategory: RiskCategory.fromString(json['risk_category']?.toString()),
      riskScore: json['risk_score'] is num
          ? (json['risk_score'] as num).round().clamp(0, 100)
          : 0,
      similarityLevel: (json['similarity_level'] ?? 'Low').toString(),
      sharedIndicators: _parseIndicatorMap(json['shared_indicators']),
      evidence: _parseStringList(json['evidence']),
      createdAt: DateTime.tryParse(json['created_at']?.toString() ?? '') ??
          DateTime.now(),
    );
  }

  final String incidentId;
  final String title;
  final String analysisType;
  final RiskCategory riskCategory;
  final int riskScore;
  final String similarityLevel;
  final Map<String, List<String>> sharedIndicators;
  final List<String> evidence;
  final DateTime createdAt;
}

class CorrelationTimelineEntry {
  const CorrelationTimelineEntry({
    required this.incidentId,
    required this.title,
    required this.analysisType,
    required this.riskCategory,
    required this.riskScore,
    required this.matchedIndicators,
    required this.createdAt,
  });

  factory CorrelationTimelineEntry.fromJson(Map<String, dynamic> json) {
    return CorrelationTimelineEntry(
      incidentId: (json['incident_id'] ?? '').toString(),
      title: Formatters.sanitizeDisplayLabel(
        (json['title'] ?? 'Incident').toString(),
      ),
      analysisType: (json['analysis_type'] ?? 'message').toString(),
      riskCategory: RiskCategory.fromString(json['risk_category']?.toString()),
      riskScore: json['risk_score'] is num
          ? (json['risk_score'] as num).round().clamp(0, 100)
          : 0,
      matchedIndicators: _parseStringList(json['matched_indicators']),
      createdAt: DateTime.tryParse(json['created_at']?.toString() ?? '') ??
          DateTime.now(),
    );
  }

  final String incidentId;
  final String title;
  final String analysisType;
  final RiskCategory riskCategory;
  final int riskScore;
  final List<String> matchedIndicators;
  final DateTime createdAt;
}

class ThreatCorrelationResult {
  const ThreatCorrelationResult({
    required this.queryIndicators,
    required this.totalRelated,
    required this.overallSimilarity,
    required this.relatedIncidents,
    required this.sharedIndicatorSummary,
    required this.timeline,
    required this.attributionDisclaimer,
  });

  factory ThreatCorrelationResult.fromJson(Map<String, dynamic> json) {
    final relatedRaw = json['related_incidents'];
    final related = relatedRaw is List
        ? relatedRaw
            .whereType<Map<dynamic, dynamic>>()
            .map((m) => RelatedIncident.fromJson(Map<String, dynamic>.from(m)))
            .toList()
        : const <RelatedIncident>[];

    final timelineRaw = json['timeline'];
    final timeline = timelineRaw is List
        ? timelineRaw
            .whereType<Map<dynamic, dynamic>>()
            .map(
              (m) => CorrelationTimelineEntry.fromJson(
                Map<String, dynamic>.from(m),
              ),
            )
            .toList()
        : const <CorrelationTimelineEntry>[];

    return ThreatCorrelationResult(
      queryIndicators: _parseIndicatorMap(json['query_indicators']),
      totalRelated: json['total_related'] is num
          ? (json['total_related'] as num).round()
          : related.length,
      overallSimilarity: (json['overall_similarity'] ?? 'None').toString(),
      relatedIncidents: related,
      sharedIndicatorSummary:
          _parseIndicatorMap(json['shared_indicator_summary']),
      timeline: timeline,
      attributionDisclaimer: Formatters.sanitizeDisplayLabel(
        (json['attribution_disclaimer'] ??
                'Shared indicators or wording similarity highlight related patterns only and do not prove the same sender or actor.')
            .toString(),
      ),
    );
  }

  final Map<String, List<String>> queryIndicators;
  final int totalRelated;
  final String overallSimilarity;
  final List<RelatedIncident> relatedIncidents;
  final Map<String, List<String>> sharedIndicatorSummary;
  final List<CorrelationTimelineEntry> timeline;
  final String attributionDisclaimer;
}

Map<String, List<String>> _parseIndicatorMap(Object? raw) {
  if (raw is! Map) return const <String, List<String>>{};
  final result = <String, List<String>>{};
  raw.forEach((key, val) {
    if (val is List) {
      final items = val
          .map((e) => Formatters.sanitizeDisplayLabel(e.toString().trim()))
          .where((e) => e.isNotEmpty)
          .toList();
      if (items.isNotEmpty) {
        result[key.toString()] = items;
      }
    }
  });
  return result;
}

List<String> _parseStringList(Object? raw) {
  if (raw is! List) return const <String>[];
  return raw
      .map((e) => Formatters.sanitizeDisplayLabel(e.toString().trim()))
      .where((e) => e.isNotEmpty)
      .toList();
}
