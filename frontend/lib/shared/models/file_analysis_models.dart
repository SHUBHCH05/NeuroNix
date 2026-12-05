import 'dart:typed_data';

import 'risk_assessment.dart';

/// Client-side selected file container before hash-check and analysis.
class PickedFileData {
  const PickedFileData({
    required this.filename,
    required this.bytes,
    required this.sha256,
    required this.mimeType,
  });

  final String filename;
  final Uint8List bytes;
  final String sha256;
  final String mimeType;

  int get sizeBytes => bytes.length;
}

/// Request payload for `POST /api/analyze/file/hash-check`.
class FileHashCheckRequest {
  const FileHashCheckRequest({
    required this.sha256,
    required this.filename,
    required this.fileSize,
    required this.mimeType,
    this.saveToHistory = false,
    this.language = 'en',
  });

  final String sha256;
  final String filename;
  final int fileSize;
  final String mimeType;
  final bool saveToHistory;
  final String language;

  Map<String, dynamic> toJson() {
    return <String, dynamic>{
      'sha256': sha256,
      'filename': filename,
      'file_size': fileSize,
      'mime_type': mimeType,
      'save_to_history': saveToHistory,
      'language': language,
    };
  }
}

/// Response from `POST /api/analyze/file/hash-check`.
class FileHashCheckResult {
  const FileHashCheckResult({
    required this.knownHash,
    required this.consentRequired,
    this.explanation,
    this.assessment,
  });

  factory FileHashCheckResult.fromJson(
    Map<String, dynamic> json, {
    required String filename,
    required String sha256,
  }) {
    final consentRequired = json['consent_required'] == true;
    final known = json['known_threat'] == true ||
        json['known'] == true ||
        json['found'] == true ||
        (json['risk_category'] != null && !consentRequired);

    RiskAssessment? assessment;
    if (json['assessment'] is Map) {
      assessment = RiskAssessment.fromJson(
        Map<String, dynamic>.from(json['assessment'] as Map),
        fallbackSourceType: 'file',
        fallbackTitle: filename,
      );
    } else if (json['risk_category'] != null && !consentRequired) {
      assessment = RiskAssessment.fromJson(
        <String, dynamic>{...json, 'sha256': json['sha256'] ?? sha256},
        fallbackSourceType: 'file',
        fallbackTitle: filename,
      );
    }

    return FileHashCheckResult(
      knownHash: known,
      consentRequired: consentRequired,
      explanation:
          (json['privacy_explanation'] ?? json['explanation'] ?? json['message'])
              ?.toString(),
      assessment: assessment,
    );
  }

  final bool knownHash;
  final bool consentRequired;
  final String? explanation;
  final RiskAssessment? assessment;
}
