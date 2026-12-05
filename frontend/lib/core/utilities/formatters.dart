/// Formatting and sanitization helpers for UI display.
class Formatters {
  const Formatters._();

  static String formatBytes(int bytes) {
    if (bytes < 1024) return '$bytes B';
    if (bytes < 1024 * 1024) {
      return '${(bytes / 1024).toStringAsFixed(1)} KB';
    }
    if (bytes < 1024 * 1024 * 1024) {
      return '${(bytes / (1024 * 1024)).toStringAsFixed(2)} MB';
    }
    return '${(bytes / (1024 * 1024 * 1024)).toStringAsFixed(2)} GB';
  }

  static String formatTimestamp(DateTime? dt) {
    if (dt == null) return 'Unknown time';
    final local = dt.toLocal();
    final y = local.year.toString().padLeft(4, '0');
    final m = local.month.toString().padLeft(2, '0');
    final d = local.day.toString().padLeft(2, '0');
    final hh = local.hour.toString().padLeft(2, '0');
    final mm = local.minute.toString().padLeft(2, '0');
    return '$y-$m-$d $hh:$mm';
  }

  static String fileExtension(String filename) {
    final idx = filename.lastIndexOf('.');
    if (idx < 0 || idx == filename.length - 1) return '';
    return filename.substring(idx + 1).toLowerCase();
  }

  static String guessMimeType(String filename) {
    return switch (fileExtension(filename)) {
      'pdf' => 'application/pdf',
      'apk' => 'application/vnd.android.package-archive',
      'zip' => 'application/zip',
      'doc' => 'application/msword',
      'docx' =>
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      'xls' => 'application/vnd.ms-excel',
      'xlsx' =>
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      'png' => 'image/png',
      'jpg' || 'jpeg' => 'image/jpeg',
      'webp' => 'image/webp',
      'mp3' => 'audio/mpeg',
      'wav' => 'audio/wav',
      'm4a' => 'audio/mp4',
      'aac' => 'audio/aac',
      _ => 'application/octet-stream',
    };
  }

  /// Strips internal/provider names if ever returned in raw backend text so
  /// user-facing strings use neutral terminology.
  static String sanitizeDisplayLabel(String input) {
    return input
        .replaceAll(
          RegExp(r'gemini[^\s,;]*', caseSensitive: false),
          'AI Security Analysis',
        )
        .replaceAll(
          RegExp(r'virustotal[^\s,;]*', caseSensitive: false),
          'File Threat Intelligence',
        )
        .replaceAll(
          RegExp(r'\bFastAPI\b', caseSensitive: false),
          'Security Service',
        )
        .replaceAll(
          RegExp(r'\bSQLite\b', caseSensitive: false),
          'Local Database',
        );
  }
}
