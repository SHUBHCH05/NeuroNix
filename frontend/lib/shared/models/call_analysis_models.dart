import '../../core/utilities/formatters.dart';
import 'risk_assessment.dart';

/// Audio metadata extracted for an analyzed call recording.
class AudioMetadata {
  const AudioMetadata({
    this.audioFormat,
    this.durationSeconds,
    this.sampleRateHz,
    this.channels,
    this.bitrateKbps,
    this.fileSize,
  });

  factory AudioMetadata.fromJson(Map<String, dynamic> json) {
    return AudioMetadata(
      audioFormat: json['audio_format']?.toString(),
      durationSeconds: json['duration_seconds'] is num
          ? (json['duration_seconds'] as num).toDouble()
          : double.tryParse(json['duration_seconds']?.toString() ?? ''),
      sampleRateHz: json['sample_rate_hz'] is num
          ? (json['sample_rate_hz'] as num).round()
          : int.tryParse(json['sample_rate_hz']?.toString() ?? ''),
      channels: json['channels'] is num
          ? (json['channels'] as num).round()
          : int.tryParse(json['channels']?.toString() ?? ''),
      bitrateKbps: json['bitrate_kbps'] is num
          ? (json['bitrate_kbps'] as num).round()
          : int.tryParse(json['bitrate_kbps']?.toString() ?? ''),
      fileSize: json['file_size'] is num
          ? (json['file_size'] as num).round()
          : int.tryParse(json['file_size']?.toString() ?? ''),
    );
  }

  final String? audioFormat;
  final double? durationSeconds;
  final int? sampleRateHz;
  final int? channels;
  final int? bitrateKbps;
  final int? fileSize;

  Map<String, dynamic> toJson() {
    return <String, dynamic>{
      if (audioFormat != null) 'audio_format': audioFormat,
      if (durationSeconds != null) 'duration_seconds': durationSeconds,
      if (sampleRateHz != null) 'sample_rate_hz': sampleRateHz,
      if (channels != null) 'channels': channels,
      if (bitrateKbps != null) 'bitrate_kbps': bitrateKbps,
      if (fileSize != null) 'file_size': fileSize,
    };
  }
}

/// Structured result returned by `POST /api/analyze/call`.
class CallAnalysisResult {
  const CallAnalysisResult({
    required this.assessment,
    required this.filename,
    required this.isSavedContact,
    required this.consentRequired,
    required this.transcriptionStatus,
    required this.suspiciousStatements,
    required this.voiceIdentityDisclaimer,
    required this.audioMetadata,
    this.callerPhone,
    this.callerName,
    this.privacyExplanation,
    this.transcript,
    this.transcriptionError,
  });

  factory CallAnalysisResult.fromJson(
    Map<String, dynamic> json, {
    String? fallbackFilename,
  }) {
    final filename = (json['filename'] ?? fallbackFilename ?? 'call_audio')
        .toString();
    final assessment = RiskAssessment.fromJson(
      <String, dynamic>{
        ...json,
        'analysis_type': 'call',
        'title': json['title'] ?? 'Call Analysis: $filename',
      },
      fallbackSourceType: 'call',
      fallbackTitle: 'Call Analysis: $filename',
    );

    final rawStatements = json['suspicious_statements'];
    final statements = rawStatements is List
        ? rawStatements
            .map((e) {
              if (e is Map) {
                final quote = e['statement'] ?? e['quote'] ?? e['text'];
                final reason = e['reason'] ?? e['category'] ?? e['detail'];
                if (quote != null && reason != null) {
                  return '${Formatters.sanitizeDisplayLabel(quote.toString())} — ${Formatters.sanitizeDisplayLabel(reason.toString())}';
                }
                if (quote != null) {
                  return Formatters.sanitizeDisplayLabel(quote.toString());
                }
              }
              return Formatters.sanitizeDisplayLabel(e.toString());
            })
            .where((s) => s.trim().isNotEmpty)
            .toList()
        : const <String>[];

    final rawMeta = json['audio_metadata'];
    final metadata = rawMeta is Map
        ? AudioMetadata.fromJson(Map<String, dynamic>.from(rawMeta))
        : const AudioMetadata();

    final disclaimer = Formatters.sanitizeDisplayLabel(
      (json['voice_identity_disclaimer'] ??
              'Voice characteristics alone cannot verify caller identity. Always confirm sensitive requests through an independent official number.')
          .toString(),
    );

    return CallAnalysisResult(
      assessment: assessment,
      filename: filename,
      callerPhone: json['caller_phone']?.toString(),
      callerName: json['caller_name']?.toString(),
      isSavedContact: json['is_saved_contact'] == true,
      consentRequired: json['consent_required'] == true,
      privacyExplanation: json['privacy_explanation']?.toString(),
      audioMetadata: metadata,
      transcriptionStatus:
          (json['transcription_status'] ?? 'unavailable').toString(),
      transcript: json['transcript']?.toString(),
      transcriptionError: json['transcription_error'] != null
          ? Formatters.sanitizeDisplayLabel(
              json['transcription_error'].toString(),
            )
          : null,
      suspiciousStatements: statements,
      voiceIdentityDisclaimer: disclaimer,
    );
  }

  final RiskAssessment assessment;
  final String filename;
  final String? callerPhone;
  final String? callerName;
  final bool isSavedContact;
  final bool consentRequired;
  final String? privacyExplanation;
  final AudioMetadata audioMetadata;
  final String transcriptionStatus;
  final String? transcript;
  final String? transcriptionError;
  final List<String> suspiciousStatements;
  final String voiceIdentityDisclaimer;

  Map<String, dynamic> toJson() {
    return <String, dynamic>{
      ...assessment.toJson(),
      'filename': filename,
      if (callerPhone != null) 'caller_phone': callerPhone,
      if (callerName != null) 'caller_name': callerName,
      'is_saved_contact': isSavedContact,
      'consent_required': consentRequired,
      if (privacyExplanation != null) 'privacy_explanation': privacyExplanation,
      'audio_metadata': audioMetadata.toJson(),
      'transcription_status': transcriptionStatus,
      if (transcript != null) 'transcript': transcript,
      if (transcriptionError != null) 'transcription_error': transcriptionError,
      'suspicious_statements': suspiciousStatements,
      'voice_identity_disclaimer': voiceIdentityDisclaimer,
    };
  }
}
