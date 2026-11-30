class RequestHistoryEntry {
  final String id;
  final String host;
  final String destinationIP;
  final String destinationPort;
  final String process;
  final String processPath;
  final String network;
  final String rule;
  final String rulePayload;
  final String status;
  final String failure;
  final List<String> chains;
  final DateTime start;
  final DateTime? end;
  final int upload;
  final int download;

  RequestHistoryEntry.fromJson(Map<String, dynamic> json)
    : id = json['id'] as String,
      host = json['host'] as String? ?? '',
      destinationIP = json['destinationIP'] as String? ?? '',
      destinationPort = json['destinationPort'] as String? ?? '',
      process = json['process'] as String? ?? '',
      processPath = json['processPath'] as String? ?? '',
      network = json['network'] as String? ?? '',
      rule = json['rule'] as String? ?? '',
      rulePayload = json['rulePayload'] as String? ?? '',
      status = json['status'] as String,
      failure = json['failure'] as String? ?? '',
      chains = (json['chains'] as List?)?.cast<String>() ?? const [],
      start = DateTime.fromMillisecondsSinceEpoch(json['start'] as int),
      end = switch (json['end']) {
        final int ms when ms > 0 => DateTime.fromMillisecondsSinceEpoch(ms),
        _ => null,
      },
      upload = json['upload'] as int? ?? 0,
      download = json['download'] as int? ?? 0;
}

class RequestHistoryPage {
  final List<RequestHistoryEntry> items;
  final String nextCursor;
  final int? total;

  RequestHistoryPage._(this.items, this.nextCursor, this.total);

  factory RequestHistoryPage.fromJson(Object? data) {
    final json = data as Map;
    return RequestHistoryPage._(
      [
        for (final row in json['items'] as List)
          RequestHistoryEntry.fromJson(Map<String, dynamic>.from(row as Map)),
      ],
      json['nextCursor'] as String? ?? '',
      json['total'] as int?,
    );
  }
}

class RequestHistorySettings {
  final int days;
  final int maxRecords;

  RequestHistorySettings.fromJson(Map<String, dynamic> json)
    : days = json['days'] as int,
      maxRecords = json['maxRecords'] as int;
}
