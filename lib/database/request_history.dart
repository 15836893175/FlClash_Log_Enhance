import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:drift/drift.dart';
import 'package:drift/native.dart';
import 'package:fl_clash/common/common.dart';
import 'package:flutter/foundation.dart' show visibleForTesting;

const _historyAppId = 0x46434853;
const _historySchemaVersion = 2;
const _historyColumns =
    'id,host,destination_ip,destination_port,process,process_path,network,'
    'rule,rule_payload,chains,start,end,upload,download,status,failure';

const _historySchema =
    '''
CREATE TABLE IF NOT EXISTS records (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT UNIQUE NOT NULL, host TEXT NOT NULL COLLATE NOCASE,
  destination_ip TEXT NOT NULL COLLATE NOCASE, destination_port TEXT NOT NULL,
  process TEXT NOT NULL COLLATE NOCASE, process_path TEXT NOT NULL DEFAULT '', network TEXT NOT NULL,
  rule TEXT NOT NULL, rule_payload TEXT NOT NULL, chains TEXT NOT NULL,
  start INTEGER NOT NULL, end INTEGER NOT NULL, upload INTEGER NOT NULL, download INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('active','closed','failed','interrupted')), failure TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS records_time ON records(start,seq);
CREATE INDEX IF NOT EXISTS records_host ON records(host,start,seq);
CREATE INDEX IF NOT EXISTS records_ip ON records(destination_ip,start,seq);
CREATE INDEX IF NOT EXISTS records_process ON records(process,start,seq);
CREATE INDEX IF NOT EXISTS records_status ON records(status,start,seq);
CREATE INDEX IF NOT EXISTS records_finished ON records(start,seq) WHERE status <> 'active';

CREATE TABLE IF NOT EXISTS settings (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1), days INTEGER NOT NULL,
  max_records INTEGER NOT NULL, finished_count INTEGER NOT NULL
);
INSERT OR IGNORE INTO settings VALUES(1,30,0,0);
CREATE TRIGGER IF NOT EXISTS count_insert AFTER INSERT ON records WHEN new.status <> 'active'
BEGIN UPDATE settings SET finished_count=finished_count+1 WHERE singleton=1; END;
CREATE TRIGGER IF NOT EXISTS count_finish AFTER UPDATE OF status ON records
WHEN old.status='active' AND new.status<>'active'
BEGIN UPDATE settings SET finished_count=finished_count+1 WHERE singleton=1; END;
CREATE TRIGGER IF NOT EXISTS count_delete AFTER DELETE ON records WHEN old.status <> 'active'
BEGIN UPDATE settings SET finished_count=finished_count-1 WHERE singleton=1; END;
PRAGMA application_id=$_historyAppId;
PRAGMA user_version=$_historySchemaVersion;
''';

const _upsertSql =
    'INSERT INTO records ($_historyColumns) '
    'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) '
    'ON CONFLICT(id) DO UPDATE SET '
    'host=excluded.host,destination_ip=excluded.destination_ip,'
    'destination_port=excluded.destination_port,'
    'process=excluded.process,'
    "process_path=coalesce(nullif(excluded.process_path,''),records.process_path),"
    'network=excluded.network,rule=excluded.rule,rule_payload=excluded.rule_payload,'
    'chains=excluded.chains,end=excluded.end,'
    'upload=max(records.upload,excluded.upload),'
    'download=max(records.download,excluded.download),'
    'status=excluded.status,failure=excluded.failure '
    "WHERE records.status='active' OR "
    "(records.status='interrupted' AND excluded.status<>'active')";

const _trimCountSql =
    'DELETE FROM records WHERE seq IN ('
    "SELECT seq FROM records WHERE status <> 'active' ORDER BY start,seq LIMIT ("
    'SELECT CASE WHEN max_records>0 '
    'THEN max(0,min(?,finished_count-max_records)) ELSE 0 END '
    'FROM settings WHERE singleton=1))';

const _trimAgeSql =
    'DELETE FROM records WHERE seq IN ('
    "SELECT seq FROM records WHERE status <> 'active' "
    'AND start < (SELECT ? - days*86400000 FROM settings WHERE singleton=1) '
    'ORDER BY start,seq LIMIT ?)';

const _validStatuses = {'', 'active', 'closed', 'failed', 'interrupted'};

class RequestHistoryEntry {
  final int seq;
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

  const RequestHistoryEntry({
    this.seq = 0,
    required this.id,
    this.host = '',
    this.destinationIP = '',
    this.destinationPort = '',
    this.process = '',
    this.processPath = '',
    this.network = '',
    this.rule = '',
    this.rulePayload = '',
    required this.status,
    this.failure = '',
    this.chains = const [],
    required this.start,
    this.end,
    this.upload = 0,
    this.download = 0,
  });

  RequestHistoryEntry copyWith({
    int? seq,
    String? status,
    String? failure,
    DateTime? end,
    bool clearEnd = false,
    int? upload,
    int? download,
  }) => RequestHistoryEntry(
    seq: seq ?? this.seq,
    id: id,
    host: host,
    destinationIP: destinationIP,
    destinationPort: destinationPort,
    process: process,
    processPath: processPath,
    network: network,
    rule: rule,
    rulePayload: rulePayload,
    status: status ?? this.status,
    failure: failure ?? this.failure,
    chains: chains,
    start: start,
    end: clearEnd ? null : (end ?? this.end),
    upload: upload ?? this.upload,
    download: download ?? this.download,
  );
}

class RequestHistoryPage {
  final List<RequestHistoryEntry> items;
  final String nextCursor;
  final int? total;

  const RequestHistoryPage({
    required this.items,
    this.nextCursor = '',
    this.total,
  });
}

class RequestHistorySettings {
  final int days;
  final int maxRecords;

  const RequestHistorySettings({required this.days, required this.maxRecords});
}

class RequestHistoryQuery {
  final DateTime? from;
  final DateTime? to;
  final String host;
  final String process;
  final String q;
  final String hostContains;
  final String processContains;
  final String status;
  final String cursor;
  final int limit;
  final bool includeTotal;

  const RequestHistoryQuery({
    this.from,
    this.to,
    this.host = '',
    this.process = '',
    this.q = '',
    this.hostContains = '',
    this.processContains = '',
    this.status = '',
    this.cursor = '',
    this.limit = 100,
    this.includeTotal = false,
  });
}

abstract interface class RequestHistoryStore {
  Future<void> write(List<RequestHistoryEntry> records);

  Future<RequestHistoryPage> query(RequestHistoryQuery query);

  Future<RequestHistorySettings> getSettings();

  Future<void> setSettings({required int days, required int maxRecords});

  Future<void> prune({DateTime? now});

  Future<void> close();
}

String normalizeHistoryIp(String raw) {
  final address = InternetAddress.tryParse(raw);
  if (address == null) {
    return raw;
  }
  final bytes = address.rawAddress;
  if (bytes.length == 16 &&
      bytes[10] == 0xff &&
      bytes[11] == 0xff &&
      bytes.take(10).every((b) => b == 0)) {
    return InternetAddress.fromRawAddress(bytes.sublist(12)).address;
  }
  return address.address;
}

String foldHistoryText(String text) => text.toLowerCase();

String _historyFold(List<Object?> args) {
  var text = args.isEmpty ? '' : '${args[0] ?? ''}';
  final basenameOnly = args.length > 1 && args[1] != 0 && args[1] != false;
  if (basenameOnly) {
    final slash = text.lastIndexOf('/');
    final backslash = text.lastIndexOf(r'\');
    final cut = slash > backslash ? slash : backslash;
    if (cut >= 0) {
      text = text.substring(cut + 1);
    }
  }
  return foldHistoryText(text);
}

void _setupHistoryDatabase(dynamic raw) {
  raw.createFunction(
    functionName: 'history_fold',
    deterministic: true,
    function: _historyFold,
  );
  raw.execute(
    'PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF; '
    'PRAGMA cache_size=-2048; PRAGMA synchronous=NORMAL;',
  );
  final pragmas = raw.select(
    'SELECT user_version, application_id '
    'FROM pragma_user_version, pragma_application_id',
  );
  final version = pragmas.first[0] as int;
  final appId = pragmas.first[1] as int;
  if (version != 0 || appId != 0) {
    if (appId != _historyAppId) {
      throw StateError('file does not belong to request history');
    }
  } else {
    final occupied =
        (raw.select('SELECT EXISTS(SELECT 1 FROM sqlite_schema)').first[0]
            as int) !=
        0;
    if (occupied) {
      throw StateError(
        'refusing to use an existing unrelated database for history',
      );
    }
  }
  if (version > _historySchemaVersion) {
    throw StateError('request history schema $version is newer than supported');
  }
  raw.execute('PRAGMA journal_mode=WAL;');
  if (version == 0) {
    raw.execute('BEGIN; $_historySchema COMMIT;');
  } else if (version == 1) {
    raw.execute(
      "BEGIN; ALTER TABLE records ADD COLUMN process_path TEXT NOT NULL DEFAULT ''; "
      'PRAGMA user_version=$_historySchemaVersion; COMMIT;',
    );
  }
  raw.execute("UPDATE records SET status='interrupted' WHERE status='active'");
}

class _CursorPosition {
  int watermark;
  int start;
  int seq;

  _CursorPosition(this.watermark, this.start, this.seq);

  String encode() {
    final data = ByteData(24)
      ..setInt64(0, watermark)
      ..setInt64(8, start)
      ..setInt64(16, seq);
    return base64Url.encode(data.buffer.asUint8List()).replaceAll('=', '');
  }

  static _CursorPosition decode(String cursor) {
    if (cursor.length != 32) {
      throw ArgumentError('invalid request history query: malformed cursor');
    }
    final Uint8List bytes;
    try {
      bytes = base64Url.decode(base64Url.normalize(cursor));
    } on FormatException {
      throw ArgumentError('invalid request history query: malformed cursor');
    }
    if (bytes.length != 24) {
      throw ArgumentError('invalid request history query: malformed cursor');
    }
    final data = ByteData.sublistView(bytes);
    final pos = _CursorPosition(
      data.getInt64(0),
      data.getInt64(8),
      data.getInt64(16),
    );
    if (pos.start <= 0 || pos.seq <= 0 || pos.watermark < pos.seq) {
      throw ArgumentError(
        'invalid request history query: invalid cursor position',
      );
    }
    return pos;
  }
}

class RequestHistoryDatabase extends GeneratedDatabase
    implements RequestHistoryStore {
  RequestHistoryDatabase([QueryExecutor? executor])
    : super(executor ?? _openConnection());

  @visibleForTesting
  RequestHistoryDatabase.memory()
    : super(NativeDatabase.memory(setup: _setupHistoryDatabase));

  @visibleForTesting
  RequestHistoryDatabase.onFile(File file)
    : super(
        NativeDatabase.createInBackground(file, setup: _setupHistoryDatabase),
      );

  @override
  int get schemaVersion => _historySchemaVersion;

  @override
  Iterable<TableInfo<Table, Object?>> get allTables => const [];

  @override
  MigrationStrategy get migration =>
      MigrationStrategy(onCreate: (_) async {}, onUpgrade: (_, _, _) async {});

  static LazyDatabase _openConnection() {
    return LazyDatabase(() async {
      final file = File(await appPath.requestHistoryDatabasePath);
      await file.parent.create(recursive: true);
      return NativeDatabase.createInBackground(
        file,
        setup: _setupHistoryDatabase,
      );
    });
  }

  @override
  Future<void> write(List<RequestHistoryEntry> records) async {
    if (records.isEmpty) {
      return;
    }
    await transaction(() async {
      for (final record in records) {
        final startMs = record.start.millisecondsSinceEpoch;
        if (record.id.isEmpty || startMs <= 0) {
          throw ArgumentError(
            'request history needs a connection ID and start time',
          );
        }
        await customStatement(_upsertSql, [
          record.id,
          normalizeHistoryIp(record.host),
          normalizeHistoryIp(record.destinationIP),
          record.destinationPort,
          record.process,
          record.processPath,
          record.network,
          record.rule,
          record.rulePayload,
          jsonEncode(record.chains),
          startMs,
          record.end?.millisecondsSinceEpoch ?? 0,
          record.upload,
          record.download,
          record.status,
          record.failure,
        ]);
      }
      await customStatement(_trimCountSql, [records.length]);
    });
  }

  @override
  Future<RequestHistorySettings> getSettings() async {
    final row = await customSelect(
      'SELECT days,max_records FROM settings WHERE singleton=1',
    ).getSingle();
    return RequestHistorySettings(
      days: row.read<int>('days'),
      maxRecords: row.read<int>('max_records'),
    );
  }

  @override
  Future<void> setSettings({required int days, required int maxRecords}) async {
    if (days < 1 || days > 36500 || maxRecords < 0) {
      throw ArgumentError(
        'days must be 1..36500 and maxRecords must be nonnegative',
      );
    }
    await customStatement(
      'UPDATE settings SET days=?,max_records=? WHERE singleton=1',
      [days, maxRecords],
    );
  }

  @override
  Future<void> prune({DateTime? now}) async {
    const batchSize = 1024;
    final nowMs = (now ?? DateTime.now()).millisecondsSinceEpoch;
    for (final (sql, vars) in [
      (_trimAgeSql, [Variable.withInt(nowMs), Variable.withInt(batchSize)]),
      (_trimCountSql, [Variable.withInt(batchSize)]),
    ]) {
      while (true) {
        final deleted = await customUpdate(
          sql,
          variables: vars,
          updateKind: UpdateKind.delete,
        );
        if (deleted < batchSize) {
          break;
        }
      }
    }
  }

  @override
  Future<RequestHistoryPage> query(RequestHistoryQuery query) async {
    final limit = query.limit == 0 ? 100 : query.limit;
    if (limit < 0 || limit > 500) {
      throw ArgumentError(
        'invalid request history query: limit must be 1..500',
      );
    }
    final fromMs = query.from?.millisecondsSinceEpoch ?? 0;
    final toMs = query.to?.millisecondsSinceEpoch ?? 0;
    if (fromMs < 0 || toMs < 0 || (toMs != 0 && fromMs >= toMs)) {
      throw ArgumentError(
        'invalid request history query: invalid start time range',
      );
    }
    if (!_validStatuses.contains(query.status)) {
      throw ArgumentError('invalid request history query: unknown status');
    }
    final position = query.cursor.isEmpty
        ? _CursorPosition(0, 0, 0)
        : _CursorPosition.decode(query.cursor);
    return transaction(() async {
      if (query.cursor.isEmpty) {
        final row = await customSelect(
          'SELECT coalesce(max(seq),0) AS watermark FROM records',
        ).getSingle();
        position.watermark = row.read<int>('watermark');
      }
      final built = _buildSelect(
        query,
        'seq,$_historyColumns',
        position,
        fromMs: fromMs,
        toMs: toMs,
      );
      final rows = await customSelect(
        '${built.sql} ORDER BY start DESC,seq DESC LIMIT ?',
        variables: [...built.variables, Variable.withInt(limit + 1)],
      ).get();
      final items = <RequestHistoryEntry>[];
      var nextCursor = '';
      for (final row in rows) {
        if (items.length == limit) {
          nextCursor = position.encode();
          break;
        }
        final entry = _readEntry(row);
        position
          ..seq = entry.seq
          ..start = entry.start.millisecondsSinceEpoch;
        items.add(entry);
      }
      int? total;
      if (query.includeTotal) {
        total = query.cursor.isEmpty && nextCursor.isEmpty
            ? items.length
            : await _count(query, position, fromMs: fromMs, toMs: toMs);
      }
      return RequestHistoryPage(
        items: items,
        nextCursor: nextCursor,
        total: total,
      );
    });
  }

  Future<int> _count(
    RequestHistoryQuery query,
    _CursorPosition position, {
    required int fromMs,
    required int toMs,
  }) async {
    final unfiltered =
        query.cursor.isEmpty &&
        fromMs == 0 &&
        toMs == 0 &&
        query.host.isEmpty &&
        query.process.isEmpty &&
        query.status.isEmpty &&
        query.q.isEmpty &&
        query.hostContains.isEmpty &&
        query.processContains.isEmpty;
    if (unfiltered) {
      final row = await customSelect(
        'SELECT finished_count + '
        "(SELECT count(*) FROM records WHERE status='active') AS n "
        'FROM settings WHERE singleton=1',
      ).getSingle();
      return row.read<int>('n');
    }
    final built = _buildSelect(
      query,
      'count(*) AS n',
      position,
      fromMs: fromMs,
      toMs: toMs,
      applyCursor: false,
    );
    final row = await customSelect(
      'SELECT sum(n) AS total FROM (${built.sql})',
      variables: built.variables,
    ).getSingle();
    return row.readNullable<int>('total') ?? 0;
  }

  ({String sql, List<Variable<Object>> variables}) _buildSelect(
    RequestHistoryQuery query,
    String fields,
    _CursorPosition position, {
    required int fromMs,
    required int toMs,
    bool applyCursor = true,
  }) {
    final conditions = <String>['seq<=?'];
    final variables = <Variable<Object>>[Variable.withInt(position.watermark)];
    void add(String clause, List<Variable<Object>> vars) {
      conditions.add(clause);
      variables.addAll(vars);
    }

    if (applyCursor && query.cursor.isNotEmpty) {
      add('(start,seq)<(?,?)', [
        Variable.withInt(position.start),
        Variable.withInt(position.seq),
      ]);
    }
    if (fromMs != 0) {
      add('start>=?', [Variable.withInt(fromMs)]);
    }
    if (toMs != 0) {
      add('start<?', [Variable.withInt(toMs)]);
    }
    if (query.process.isNotEmpty) {
      add('process=?', [Variable.withString(query.process)]);
    }
    if (query.status.isNotEmpty) {
      add('status=?', [Variable.withString(query.status)]);
    }
    _addSubstringFilters(query, conditions, variables);
    var sql = 'SELECT $fields FROM records WHERE ${conditions.join(' AND ')}';
    final parsedHost = query.host.isEmpty
        ? null
        : InternetAddress.tryParse(query.host);
    if (parsedHost != null) {
      final address = normalizeHistoryIp(query.host);
      final baseVars = List<Variable<Object>>.of(variables);
      sql =
          '$sql AND host=? AND destination_ip<>? UNION ALL '
          '$sql AND destination_ip=?';
      variables
        ..add(Variable.withString(address))
        ..add(Variable.withString(address))
        ..addAll(baseVars)
        ..add(Variable.withString(address));
    } else if (query.host.isNotEmpty) {
      sql = '$sql AND host=?';
      variables.add(Variable.withString(query.host));
    }
    return (sql: sql, variables: variables);
  }

  void _addSubstringFilters(
    RequestHistoryQuery query,
    List<String> conditions,
    List<Variable<Object>> variables,
  ) {
    if (query.q.isEmpty &&
        query.hostContains.isEmpty &&
        query.processContains.isEmpty) {
      return;
    }
    String folded(String column) =>
        'CASE WHEN octet_length($column)=length($column) '
        'THEN lower($column) ELSE history_fold($column,0) END';

    void contains(String needle, List<String> fields) {
      if (needle.isEmpty) {
        return;
      }
      final target = foldHistoryText(needle);
      final clauses = <String>[];
      for (final field in fields) {
        clauses.add('instr($field,?)>0');
        variables.add(Variable.withString(target));
      }
      conditions.add('(${clauses.join(' OR ')})');
    }

    final host = folded('host');
    final ip = folded('destination_ip');
    final name =
        "CASE WHEN process='' AND process_path<>'' THEN history_fold(process_path,1) "
        r"WHEN instr(process,'/') OR instr(process,'\') THEN history_fold(process,1) "
        'ELSE ${folded('process')} END';
    contains(query.q, [host, ip, name]);
    contains(query.hostContains, [host, ip]);
    contains(query.processContains, [name]);
  }

  RequestHistoryEntry _readEntry(QueryRow row) {
    final endMs = row.read<int>('end');
    final decodedChains = jsonDecode(row.read<String>('chains')) as List;
    return RequestHistoryEntry(
      seq: row.read<int>('seq'),
      id: row.read<String>('id'),
      host: row.read<String>('host'),
      destinationIP: row.read<String>('destination_ip'),
      destinationPort: row.read<String>('destination_port'),
      process: row.read<String>('process'),
      processPath: row.read<String>('process_path'),
      network: row.read<String>('network'),
      rule: row.read<String>('rule'),
      rulePayload: row.read<String>('rule_payload'),
      chains: [for (final hop in decodedChains) '$hop'],
      start: DateTime.fromMillisecondsSinceEpoch(row.read<int>('start')),
      end: endMs > 0 ? DateTime.fromMillisecondsSinceEpoch(endMs) : null,
      upload: row.read<int>('upload'),
      download: row.read<int>('download'),
      status: row.read<String>('status'),
      failure: row.read<String>('failure'),
    );
  }
}

RequestHistoryDatabase _requestHistoryDatabase = RequestHistoryDatabase();

RequestHistoryDatabase get requestHistoryDatabase => _requestHistoryDatabase;

@visibleForTesting
set requestHistoryDatabase(RequestHistoryDatabase value) =>
    _requestHistoryDatabase = value;
