import 'dart:async';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';

import 'http_transport.dart';

HttpTransport createPlatformHttpTransport() => _WebHttpTransport();

class _WebHttpTransport implements HttpTransport {
  @override
  Future<HttpResponseData> request({
    required String method,
    required Uri uri,
    Map<String, String>? headers,
    String? body,
    Duration timeout = const Duration(seconds: 30),
  }) async {
    try {
      final options = JSObject();
      options.setProperty('method'.toJS, method.toJS);

      if (headers != null && headers.isNotEmpty) {
        final jsHeaders = JSObject();
        headers.forEach((k, v) => jsHeaders.setProperty(k.toJS, v.toJS));
        options.setProperty('headers'.toJS, jsHeaders);
      }
      if (body != null) {
        options.setProperty('body'.toJS, body.toJS);
      }

      final promise = globalContext.callMethod<JSPromise<JSObject>>(
        'fetch'.toJS,
        uri.toString().toJS,
        options,
      );
      final response = await promise.toDart.timeout(timeout);
      final status = response.getProperty<JSNumber>('status'.toJS).toDartInt;
      final textPromise = response.callMethod<JSPromise<JSString>>('text'.toJS);
      final responseBody = (await textPromise.toDart.timeout(timeout)).toDart;
      return HttpResponseData(statusCode: status, body: responseBody);
    } on TimeoutException {
      throw const HttpTransportException(
        'Request timed out while contacting the security service.',
      );
    } catch (e) {
      throw HttpTransportException(
        'Unable to reach the security service from the browser ($e).',
      );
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
      final formDataCtor = globalContext.getProperty<JSFunction>('FormData'.toJS);
      final formData = formDataCtor.callAsConstructor<JSObject>();

      fields.forEach((key, value) {
        formData.callMethod<JSAny?>('append'.toJS, key.toJS, value.toJS);
      });

      final blobCtor = globalContext.getProperty<JSFunction>('Blob'.toJS);
      final blobOptions = JSObject();
      blobOptions.setProperty('type'.toJS, mimeType.toJS);
      final parts = <JSAny>[bytes.toJS].toJS;
      final blob = blobCtor.callAsConstructor<JSObject>(parts, blobOptions);

      formData.callMethod<JSAny?>(
        'append'.toJS,
        fileFieldName.toJS,
        blob,
        filename.toJS,
      );

      final options = JSObject();
      options.setProperty('method'.toJS, 'POST'.toJS);
      options.setProperty('body'.toJS, formData);

      final promise = globalContext.callMethod<JSPromise<JSObject>>(
        'fetch'.toJS,
        uri.toString().toJS,
        options,
      );
      final response = await promise.toDart.timeout(timeout);
      final status = response.getProperty<JSNumber>('status'.toJS).toDartInt;
      final textPromise = response.callMethod<JSPromise<JSString>>('text'.toJS);
      final responseBody = (await textPromise.toDart.timeout(timeout)).toDart;
      return HttpResponseData(statusCode: status, body: responseBody);
    } on TimeoutException {
      throw const HttpTransportException(
        'File upload timed out while waiting for the security service.',
      );
    } catch (e) {
      throw HttpTransportException(
        'Unable to upload file to the security service ($e).',
      );
    }
  }
}
