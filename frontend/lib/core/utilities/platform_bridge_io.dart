import 'dart:io';

import 'platform_bridge.dart';

PlatformBridge createPlatformBridgeImpl() => _IoPlatformBridge();

class _IoPlatformBridge implements PlatformBridge {
  Directory _storageDir() {
    final dir = Directory('${Directory.systemTemp.path}/neuronix_local');
    if (!dir.existsSync()) {
      dir.createSync(recursive: true);
    }
    return dir;
  }

  File _storageFile(String key) {
    final safeKey = key.replaceAll(RegExp(r'[^a-zA-Z0-9_-]'), '_');
    return File('${_storageDir().path}/$safeKey.json');
  }

  @override
  bool get isWebPlatform => false;

  @override
  bool get isAndroidPlatform => Platform.isAndroid;

  @override
  Future<String?> readStorage(String key) async {
    final file = _storageFile(key);
    if (!await file.exists()) return null;
    return file.readAsString();
  }

  @override
  Future<void> writeStorage(String key, String value) async {
    final file = _storageFile(key);
    await file.writeAsString(value, flush: true);
  }

  @override
  Future<void> removeStorage(String key) async {
    final file = _storageFile(key);
    if (await file.exists()) {
      await file.delete();
    }
  }

  @override
  Future<RawPickedFile?> pickFile({
    required List<String> allowedExtensions,
  }) async {
    final handler = PlatformBridge.nativePickerHandler;
    if (handler != null) {
      return handler(allowedExtensions);
    }
    throw UnsupportedError(
      'Interactive native file picker is not registered on this platform.',
    );
  }

  @override
  Stream<RawPickedFile> watchDroppedFiles() => const Stream<RawPickedFile>.empty();

  @override
  Future<String?> exportTextFile({
    required String filename,
    required String content,
    String mimeType = 'application/json',
  }) async {
    final safeName = filename.replaceAll(RegExp(r'[^a-zA-Z0-9._-]'), '_');
    final outFile = File('${_storageDir().path}/$safeName');
    await outFile.writeAsString(content, flush: true);
    return outFile.path;
  }
}
