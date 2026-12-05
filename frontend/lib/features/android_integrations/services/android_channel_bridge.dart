import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../../../core/utilities/platform_bridge.dart';

/// Registers Android platform channel handlers without coupling pure-Dart
/// services to Flutter engine bindings.
class AndroidChannelBridge {
  const AndroidChannelBridge._();

  static const MethodChannel _fileChannel =
      MethodChannel('com.neuronix.app/files');

  static void registerIfNeeded() {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) return;
    PlatformBridge.nativePickerHandler = (allowedExtensions) async {
      final result = await _fileChannel.invokeMapMethod<String, dynamic>(
        'pickDocument',
        <String, dynamic>{'extensions': allowedExtensions},
      );
      if (result == null) return null;
      final name = result['name']?.toString() ?? 'selected_file';
      final bytes = result['bytes'];
      if (bytes is! Uint8List) return null;
      return RawPickedFile(
        filename: name,
        bytes: bytes,
        mimeType: result['mimeType']?.toString(),
      );
    };
  }
}
