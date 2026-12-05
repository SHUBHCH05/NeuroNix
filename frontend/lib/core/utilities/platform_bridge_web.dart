import 'dart:async';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';

import 'platform_bridge.dart';

PlatformBridge createPlatformBridgeImpl() => _WebPlatformBridge();

class _WebPlatformBridge implements PlatformBridge {
  JSObject get _localStorage =>
      globalContext.getProperty<JSObject>('localStorage'.toJS);

  JSObject get _document =>
      globalContext.getProperty<JSObject>('document'.toJS);

  @override
  bool get isWebPlatform => true;

  @override
  bool get isAndroidPlatform => false;

  @override
  Future<String?> readStorage(String key) async {
    try {
      final result = _localStorage.callMethod<JSString?>(
        'getItem'.toJS,
        key.toJS,
      );
      return result?.toDart;
    } catch (_) {
      return null;
    }
  }

  @override
  Future<void> writeStorage(String key, String value) async {
    try {
      _localStorage.callMethod<JSAny?>('setItem'.toJS, key.toJS, value.toJS);
    } catch (_) {
      // Ignore storage quota issues in restricted browser contexts.
    }
  }

  @override
  Future<void> removeStorage(String key) async {
    try {
      _localStorage.callMethod<JSAny?>('removeItem'.toJS, key.toJS);
    } catch (_) {
      // Ignore storage access errors.
    }
  }

  @override
  Future<RawPickedFile?> pickFile({
    required List<String> allowedExtensions,
  }) {
    final completer = Completer<RawPickedFile?>();
    final input =
        _document.callMethod<JSObject>('createElement'.toJS, 'input'.toJS);
    input.setProperty('type'.toJS, 'file'.toJS);
    if (allowedExtensions.isNotEmpty) {
      final accept = allowedExtensions.map((e) => '.$e').join(',');
      input.setProperty('accept'.toJS, accept.toJS);
    }
    input.setProperty('style'.toJS, 'display:none'.toJS);

    late JSExportedDartFunction onChange;
    onChange = ((JSAny? _) {
      unawaited(_handleInputChange(input, completer));
    }).toJS;

    input.callMethod<JSAny?>('addEventListener'.toJS, 'change'.toJS, onChange);

    final body = _document.getProperty<JSObject?>('body'.toJS);
    body?.callMethod<JSAny?>('appendChild'.toJS, input);
    input.callMethod<JSAny?>('click'.toJS);

    return completer.future;
  }

  Future<void> _handleInputChange(
    JSObject input,
    Completer<RawPickedFile?> completer,
  ) async {
    try {
      final files = input.getProperty<JSObject?>('files'.toJS);
      final length =
          files?.getProperty<JSNumber?>('length'.toJS)?.toDartInt ?? 0;
      if (files == null || length == 0) {
        if (!completer.isCompleted) completer.complete(null);
        return;
      }
      final file = files.callMethod<JSObject>('item'.toJS, 0.toJS);
      final rawFile = await _readJsFile(file);
      if (!completer.isCompleted) {
        completer.complete(rawFile);
      }
    } catch (e) {
      if (!completer.isCompleted) completer.completeError(e);
    } finally {
      input.callMethod<JSAny?>('remove'.toJS);
    }
  }

  @override
  Stream<RawPickedFile> watchDroppedFiles() {
    late StreamController<RawPickedFile> controller;
    late JSExportedDartFunction onDragOver;
    late JSExportedDartFunction onDrop;

    onDragOver = ((JSObject event) {
      event.callMethod<JSAny?>('preventDefault'.toJS);
    }).toJS;

    onDrop = ((JSObject event) {
      event.callMethod<JSAny?>('preventDefault'.toJS);
      unawaited(_handleDropEvent(event, controller));
    }).toJS;

    controller = StreamController<RawPickedFile>(
      onListen: () {
        globalContext.callMethod<JSAny?>(
          'addEventListener'.toJS,
          'dragover'.toJS,
          onDragOver,
        );
        globalContext.callMethod<JSAny?>(
          'addEventListener'.toJS,
          'drop'.toJS,
          onDrop,
        );
      },
      onCancel: () {
        globalContext.callMethod<JSAny?>(
          'removeEventListener'.toJS,
          'dragover'.toJS,
          onDragOver,
        );
        globalContext.callMethod<JSAny?>(
          'removeEventListener'.toJS,
          'drop'.toJS,
          onDrop,
        );
      },
    );

    return controller.stream;
  }

  Future<void> _handleDropEvent(
    JSObject event,
    StreamController<RawPickedFile> controller,
  ) async {
    try {
      final transfer = event.getProperty<JSObject?>('dataTransfer'.toJS);
      final files = transfer?.getProperty<JSObject?>('files'.toJS);
      final length =
          files?.getProperty<JSNumber?>('length'.toJS)?.toDartInt ?? 0;
      if (files == null || length == 0) return;
      final file = files.callMethod<JSObject>('item'.toJS, 0.toJS);
      final rawFile = await _readJsFile(file);
      if (!controller.isClosed) {
        controller.add(rawFile);
      }
    } catch (e) {
      if (!controller.isClosed) {
        controller.addError(e);
      }
    }
  }

  Future<RawPickedFile> _readJsFile(JSObject file) async {
    final name = file.getProperty<JSString>('name'.toJS).toDart;
    final type = file.getProperty<JSString?>('type'.toJS)?.toDart;
    final bufferPromise =
        file.callMethod<JSPromise<JSArrayBuffer>>('arrayBuffer'.toJS);
    final arrayBuffer = await bufferPromise.toDart;
    final bytes = arrayBuffer.toDart.asUint8List();
    return RawPickedFile(filename: name, bytes: bytes, mimeType: type);
  }

  @override
  Future<String?> exportTextFile({
    required String filename,
    required String content,
    String mimeType = 'application/json',
  }) async {
    final blobCtor = globalContext.getProperty<JSFunction>('Blob'.toJS);
    final blobOptions = JSObject();
    blobOptions.setProperty('type'.toJS, mimeType.toJS);
    final blob = blobCtor.callAsConstructor<JSObject>(
      <JSAny>[content.toJS].toJS,
      blobOptions,
    );

    final urlObj = globalContext.getProperty<JSObject>('URL'.toJS);
    final objectUrl =
        urlObj.callMethod<JSString>('createObjectURL'.toJS, blob);

    final anchor =
        _document.callMethod<JSObject>('createElement'.toJS, 'a'.toJS);
    anchor.setProperty('href'.toJS, objectUrl);
    anchor.setProperty('download'.toJS, filename.toJS);
    anchor.setProperty('style'.toJS, 'display:none'.toJS);

    final body = _document.getProperty<JSObject?>('body'.toJS);
    body?.callMethod<JSAny?>('appendChild'.toJS, anchor);
    anchor.callMethod<JSAny?>('click'.toJS);
    anchor.callMethod<JSAny?>('remove'.toJS);
    urlObj.callMethod<JSAny?>('revokeObjectURL'.toJS, objectUrl);
    return filename;
  }
}
