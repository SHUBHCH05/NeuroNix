import 'dart:typed_data';

import 'http_transport_stub.dart'
    if (dart.library.io) 'http_transport_io.dart'
    if (dart.library.js_interop) 'http_transport_web.dart' as impl;

class HttpResponseData {
  const HttpResponseData({
    required this.statusCode,
    required this.body,
  });

  final int statusCode;
  final String body;
}

class HttpTransportException implements Exception {
  const HttpTransportException(this.message, {this.statusCode});

  final String message;
  final int? statusCode;

  @override
  String toString() => message;
}

abstract class HttpTransport {
  Future<HttpResponseData> request({
    required String method,
    required Uri uri,
    Map<String, String>? headers,
    String? body,
    Duration timeout = const Duration(seconds: 30),
  });

  Future<HttpResponseData> postMultipart({
    required Uri uri,
    required String fileFieldName,
    required String filename,
    required Uint8List bytes,
    required String mimeType,
    Map<String, String> fields = const <String, String>{},
    Duration timeout = const Duration(seconds: 90),
  });
}

HttpTransport createHttpTransport() => impl.createPlatformHttpTransport();
