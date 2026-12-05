import 'dart:typed_data';

import 'platform_bridge_stub.dart'
    if (dart.library.io) 'platform_bridge_io.dart'
    if (dart.library.js_interop) 'platform_bridge_web.dart' as impl;

class RawPickedFile {
  const RawPickedFile({
    required this.filename,
    required this.bytes,
    this.mimeType,
  });

  final String filename;
  final Uint8List bytes;
  final String? mimeType;
}

abstract class PlatformBridge {
  static Future<RawPickedFile?> Function(List<String> allowedExtensions)?
      nativePickerHandler;

  bool get isWebPlatform;
  bool get isAndroidPlatform;

  Future<String?> readStorage(String key);
  Future<void> writeStorage(String key, String value);
  Future<void> removeStorage(String key);

  Future<RawPickedFile?> pickFile({required List<String> allowedExtensions});
  Stream<RawPickedFile> watchDroppedFiles();
  Future<String?> exportTextFile({
    required String filename,
    required String content,
    String mimeType = 'application/json',
  });
}

PlatformBridge createPlatformBridge() => impl.createPlatformBridgeImpl();
