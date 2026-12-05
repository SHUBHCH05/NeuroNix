/// Backend health and capability status returned by `GET /health`.
class HealthStatus {
  const HealthStatus({
    required this.isConnected,
    required this.status,
    this.version,
    this.capabilities = const <String, dynamic>{},
    this.errorMessage,
    this.checkedAt,
  });

  factory HealthStatus.disconnected({String? errorMessage}) {
    return HealthStatus(
      isConnected: false,
      status: 'offline',
      errorMessage: errorMessage ?? 'Security service unreachable',
      checkedAt: DateTime.now(),
    );
  }

  factory HealthStatus.fromJson(Map<String, dynamic> json) {
    final rawStatus = (json['status'] ?? 'ok').toString();
    final rawCaps = json['capabilities'];
    return HealthStatus(
      isConnected: true,
      status: rawStatus,
      version: json['version']?.toString(),
      capabilities: rawCaps is Map<String, dynamic>
          ? rawCaps
          : (rawCaps is Map ? Map<String, dynamic>.from(rawCaps) : const {}),
      checkedAt: DateTime.now(),
    );
  }

  final bool isConnected;
  final String status;
  final String? version;
  final Map<String, dynamic> capabilities;
  final String? errorMessage;
  final DateTime? checkedAt;
}
