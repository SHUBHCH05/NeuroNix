/// Payload sent to `POST /api/analyze/message`.
class MessageAnalysisRequest {
  const MessageAnalysisRequest({
    required this.content,
    this.senderPhone,
    this.senderEmail,
    this.senderName,
    this.sourcePlatform,
    this.urls = const <String>[],
    this.context,
    this.saveToHistory = true,
    this.language = 'en',
  });

  final String content;
  final String? senderPhone;
  final String? senderEmail;
  final String? senderName;
  final String? sourcePlatform;
  final List<String> urls;
  final String? context;
  final bool saveToHistory;
  final String language;

  Map<String, dynamic> toJson() {
    return <String, dynamic>{
      'content': content,
      if (_nonEmpty(senderPhone)) 'sender_phone': senderPhone!.trim(),
      if (_nonEmpty(senderEmail)) 'sender_email': senderEmail!.trim(),
      if (_nonEmpty(senderName)) 'sender_name': senderName!.trim(),
      if (_nonEmpty(sourcePlatform)) 'source_platform': sourcePlatform!.trim(),
      if (urls.isNotEmpty) 'urls': urls,
      if (_nonEmpty(context)) 'context': context!.trim(),
      'save_to_history': saveToHistory,
      'language': language,
    };
  }

  static bool _nonEmpty(String? v) => v != null && v.trim().isNotEmpty;
}
