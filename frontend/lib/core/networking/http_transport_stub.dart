import 'dart:typed_data';

import 'http_transport.dart';

HttpTransport createPlatformHttpTransport() => _StubHttpTransport();

class _StubHttpTransport implements HttpTransport {
  @override
  Future<HttpResponseData> request({
    required String method,
    required Uri uri,
    Map<String, String>? headers,
    String? body,
    Duration timeout = const Duration(seconds: 30),
  }) {
    throw const HttpTransportException(
      'HTTP transport is unavailable on this platform.',
    );
  }

  @override
  Future<HttpResponseData> postMultipart({
    required String fileFieldName,
    required Uri uri,
    required String filename,
    required Uint8List bytes,
    required String mimeType,
    Map<String, String> fields = const <String, String>{},
    Duration timeout = const Duration(seconds: 90),
  }) {
    throw const HttpTransportException(
      'Multipart upload is unavailable on this platform.',
    );
  }
}
