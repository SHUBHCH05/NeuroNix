/// Runtime configuration for NeuroNix frontend.
class AppConfig {
  const AppConfig._();

  static const String _envApiBaseUrl = String.fromEnvironment('API_BASE_URL');
  static const bool _isWebEnv =
      bool.fromEnvironment('dart.library.js_interop') ||
      bool.fromEnvironment('dart.library.html');

  static const String defaultCloudRunApiBaseUrl =
      'https://neuronix-869078600313.asia-south1.run.app';
  static const String localFallbackApiBaseUrl = 'http://127.0.0.1:8000';

  /// Default API base URL:
  /// 1. Explicit `--dart-define=API_BASE_URL=...` if provided.
  /// 2. On Web hosted outside localhost/127.0.0.1, `Uri.base.origin`.
  /// 3. Otherwise the production Cloud Run service URL for Android and local Web.
  static String get defaultApiBaseUrl => resolveDefaultApiBaseUrl(
        baseUri: Uri.base,
        isWeb: _isWebEnv,
        definedUrl: _envApiBaseUrl,
      );

  static String resolveDefaultApiBaseUrl({
    required Uri baseUri,
    required bool isWeb,
    String definedUrl = '',
  }) {
    final trimmedDefined = definedUrl.trim();
    if (trimmedDefined.isNotEmpty) {
      return trimmedDefined;
    }
    if (isWeb && (baseUri.scheme == 'http' || baseUri.scheme == 'https')) {
      final host = baseUri.host.toLowerCase();
      if (host.isNotEmpty &&
          host != 'localhost' &&
          host != '127.0.0.1' &&
          host != '::1') {
        return baseUri.origin;
      }
    }
    return defaultCloudRunApiBaseUrl;
  }

  static const Duration requestTimeout = Duration(seconds: 30);
  static const Duration uploadTimeout = Duration(seconds: 90);
}
