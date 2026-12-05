import 'platform_bridge.dart';

PlatformBridge createPlatformBridgeImpl() => _StubPlatformBridge();

class _StubPlatformBridge implements PlatformBridge {
  final Map<String, String> _memory = <String, String>{};

  @override
  bool get isWebPlatform => false;

  @override
  bool get isAndroidPlatform => false;

  @override
  Future<String?> readStorage(String key) async => _memory[key];

  @override
  Future<void> writeStorage(String key, String value) async {
    _memory[key] = value;
  }

  @override
  Future<void> removeStorage(String key) async {
    _memory.remove(key);
  }

  @override
  Future<RawPickedFile?> pickFile({
    required List<String> allowedExtensions,
  }) async =>
      null;

  @override
  Stream<RawPickedFile> watchDroppedFiles() => const Stream<RawPickedFile>.empty();

  @override
  Future<String?> exportTextFile({
    required String filename,
    required String content,
    String mimeType = 'application/json',
  }) async =>
      null;
}
