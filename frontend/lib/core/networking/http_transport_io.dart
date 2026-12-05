import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'http_transport.dart';

HttpTransport createPlatformHttpTransport() => _IoHttpTransport();

class _IoHttpTransport implements HttpTransport {
  final HttpClient _client = HttpClient();

  @override
  Future<HttpResponseData> request({
    required String method,
    required Uri uri,
    Map<String, String>? headers,
    String? body,
    Duration timeout = const Duration(seconds: 30),
  }) async {
    try {
      _client.connectionTimeout = timeout;
      final req = await _client.openUrl(method, uri).timeout(timeout);
      headers?.forEach((k, v) => req.headers.set(k, v));
      if (body != null) {
        final encoded = utf8.encode(body);
        req.headers.contentType = ContentType.json;
        req.add(encoded);
      }
      final res = await req.close().timeout(timeout);
      final responseBody = await res.transform(utf8.decoder).join().timeout(timeout);
      return HttpResponseData(statusCode: res.statusCode, body: responseBody);
    } on TimeoutException {
      throw const HttpTransportException(
        'Request timed out while contacting the security service.',
      );
    } on SocketException {
      throw const HttpTransportException(
        'Cannot reach the security service. Check that it is running and reachable.',
      );
    } on HttpException catch (e) {
      throw HttpTransportException('Network error: ${e.message}');
    }
  }

  @override
  Future<HttpResponseData> postMultipart({
    required Uri uri,
    required String fileFieldName,
    required String filename,
    required Uint8List bytes,
    required String mimeType,
    Map<String, String> fields = const <String, String>{},
    Duration timeout = const Duration(seconds: 90),
  }) async {
    try {
      _client.connectionTimeout = timeout;
      final boundary =
          '----NeuroNixBoundary${DateTime.now().microsecondsSinceEpoch}';
      final req = await _client.postUrl(uri).timeout(timeout);
      req.headers.set(
        HttpHeaders.contentTypeHeader,
        'multipart/form-data; boundary=$boundary',
      );

      final builder = BytesBuilder(copy: false);
      fields.forEach((key, value) {
        builder.add(utf8.encode('--$boundary\r\n'));
        builder.add(
          utf8.encode(
            'Content-Disposition: form-data; name="${_escape(key)}"\r\n\r\n',
          ),
        );
        builder.add(utf8.encode('$value\r\n'));
      });

      builder.add(utf8.encode('--$boundary\r\n'));
      builder.add(
        utf8.encode(
          'Content-Disposition: form-data; name="${_escape(fileFieldName)}"; '
          'filename="${_escape(filename)}"\r\n',
        ),
      );
      builder.add(utf8.encode('Content-Type: $mimeType\r\n\r\n'));
      builder.add(bytes);
      builder.add(utf8.encode('\r\n--$boundary--\r\n'));

      final payload = builder.takeBytes();
      req.contentLength = payload.length;
      req.add(payload);

      final res = await req.close().timeout(timeout);
      final responseBody = await res.transform(utf8.decoder).join().timeout(timeout);
      return HttpResponseData(statusCode: res.statusCode, body: responseBody);
    } on TimeoutException {
      throw const HttpTransportException(
        'File upload timed out while waiting for the security service.',
      );
    } on SocketException {
      throw const HttpTransportException(
        'Cannot reach the security service for file scanning.',
      );
    } on HttpException catch (e) {
      throw HttpTransportException('Upload failed: ${e.message}');
    }
  }

  String _escape(String value) =>
      value.replaceAll('"', '_').replaceAll('\r', '').replaceAll('\n', '');
}
