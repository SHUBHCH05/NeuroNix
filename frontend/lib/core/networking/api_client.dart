import 'dart:convert';
import 'dart:typed_data';

import '../config/app_config.dart';
import '../utilities/formatters.dart';
import 'http_transport.dart';

class ApiException implements Exception {
  const ApiException(this.message, {this.statusCode});

  final String message;
  final int? statusCode;

  @override
  String toString() => message;
}

/// REST client wrapping JSON and multipart calls to the NeuroNix backend.
class ApiClient {
  ApiClient({
    String? baseUrl,
    HttpTransport? transport,
  })  : _baseUrl = _normalizeBaseUrl(baseUrl ?? AppConfig.defaultApiBaseUrl),
        _transport = transport ?? createHttpTransport();

  String _baseUrl;
  final HttpTransport _transport;

  String get baseUrl => _baseUrl;

  void updateBaseUrl(String newBaseUrl) {
    _baseUrl = _normalizeBaseUrl(newBaseUrl);
  }

  static String _normalizeBaseUrl(String url) {
    final trimmed = url.trim();
    if (trimmed.isEmpty) return AppConfig.defaultApiBaseUrl;
    return trimmed.endsWith('/')
        ? trimmed.substring(0, trimmed.length - 1)
        : trimmed;
  }

  Uri _uri(String path, [Map<String, String>? queryParams]) {
    final normalizedPath = path.startsWith('/') ? path : '/$path';
    final parsed = Uri.parse('$_baseUrl$normalizedPath');
    if (queryParams == null || queryParams.isEmpty) return parsed;
    return parsed.replace(queryParameters: queryParams);
  }

  Future<dynamic> getJson(
    String path, {
    Map<String, String>? queryParams,
    Duration timeout = AppConfig.requestTimeout,
  }) async {
    final res = await _send(
      () => _transport.request(
        method: 'GET',
        uri: _uri(path, queryParams),
        headers: const <String, String>{'Accept': 'application/json'},
        timeout: timeout,
      ),
    );
    return _decodeResponse(res);
  }

  Future<dynamic> postJson(
    String path,
    Map<String, dynamic> payload, {
    Duration timeout = AppConfig.requestTimeout,
  }) async {
    final res = await _send(
      () => _transport.request(
        method: 'POST',
        uri: _uri(path),
        headers: const <String, String>{
          'Content-Type': 'application/json',
          'Accept': 'application/json',
        },
        body: jsonEncode(payload),
        timeout: timeout,
      ),
    );
    return _decodeResponse(res);
  }

  Future<dynamic> putJson(
    String path,
    Map<String, dynamic> payload, {
    Duration timeout = AppConfig.requestTimeout,
  }) async {
    final res = await _send(
      () => _transport.request(
        method: 'PUT',
        uri: _uri(path),
        headers: const <String, String>{
          'Content-Type': 'application/json',
          'Accept': 'application/json',
        },
        body: jsonEncode(payload),
        timeout: timeout,
      ),
    );
    return _decodeResponse(res);
  }

  Future<dynamic> deleteJson(
    String path, {
    Duration timeout = AppConfig.requestTimeout,
  }) async {
    final res = await _send(
      () => _transport.request(
        method: 'DELETE',
        uri: _uri(path),
        headers: const <String, String>{'Accept': 'application/json'},
        timeout: timeout,
      ),
    );
    return _decodeResponse(res);
  }

  Future<dynamic> postMultipart(
    String path, {
    required String fileFieldName,
    required String filename,
    required Uint8List bytes,
    required String mimeType,
    Map<String, String> fields = const <String, String>{},
    Duration timeout = AppConfig.uploadTimeout,
  }) async {
    final res = await _send(
      () => _transport.postMultipart(
        uri: _uri(path),
        fileFieldName: fileFieldName,
        filename: filename,
        bytes: bytes,
        mimeType: mimeType,
        fields: fields,
        timeout: timeout,
      ),
    );
    return _decodeResponse(res);
  }

  Future<HttpResponseData> _send(Future<HttpResponseData> Function() fn) async {
    try {
      return await fn();
    } on HttpTransportException catch (e) {
      throw ApiException(
        Formatters.sanitizeDisplayLabel(e.message),
        statusCode: e.statusCode,
      );
    }
  }

  dynamic _decodeResponse(HttpResponseData res) {
    dynamic decoded;
    if (res.body.trim().isNotEmpty) {
      try {
        decoded = jsonDecode(res.body);
      } catch (_) {
        decoded = res.body;
      }
    }

    if (res.statusCode >= 200 && res.statusCode < 300) {
      return decoded ?? <String, dynamic>{};
    }

    var message = 'Request failed with status ${res.statusCode}.';
    if (decoded is Map) {
      final detail = decoded['detail'] ?? decoded['message'] ?? decoded['error'];
      if (detail != null) {
        message = detail.toString();
      }
    } else if (decoded is String && decoded.trim().isNotEmpty) {
      message = decoded.trim();
    }
    throw ApiException(
      Formatters.sanitizeDisplayLabel(message),
      statusCode: res.statusCode,
    );
  }
}
