import 'dart:io';

import 'package:drift/drift.dart';
import 'package:drift/native.dart';
import 'package:fl_clash/common/path.dart';
import 'package:flutter/foundation.dart' show visibleForTesting;

const _auditAppId = 0x46434541;
const _auditSchemaVersion = 1;
const _maxLeakEvents = 2000;
const _maxExitSnapshots = 500;

const _auditSchema =
    '''
CREATE TABLE IF NOT EXISTS leak_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  dedupe_key TEXT NOT NULL,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL,
  family_id TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
  destination_ip TEXT NOT NULL DEFAULT '',
  destination_port TEXT NOT NULL DEFAULT '',
  network TEXT NOT NULL DEFAULT '',
  process TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
  rule TEXT NOT NULL DEFAULT '',
  outbound TEXT NOT NULL DEFAULT '',
  upstream TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  hit_count INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS leak_events_time ON leak_events(last_seen_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS leak_events_kind ON leak_events(kind, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS leak_events_family ON leak_events(family_id, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS leak_events_dedupe ON leak_events(dedupe_key, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS exit_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target TEXT NOT NULL,
  node TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  country TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '',
  checked_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS exit_snapshots_target ON exit_snapshots(target, checked_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS exit_snapshots_time ON exit_snapshots(checked_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS custom_domains (
  domain TEXT PRIMARY KEY COLLATE NOCASE,
  created_at INTEGER NOT NULL
);

PRAGMA application_id=$_auditAppId;
PRAGMA user_version=$_auditSchemaVersion;
''';

enum EnvLeakKind {
  sensitiveDirect('sensitive_direct'),
  sensitiveExitDrift('sensitive_exit_drift'),
  stunDirect('stun_direct'),
  dnsBypass('dns_bypass'),
  dnsDomesticLeak('dns_domestic_leak');

  const EnvLeakKind(this.id);

  final String id;

  static EnvLeakKind byId(String id) {
    for (final kind in values) {
      if (kind.id == id) {
        return kind;
      }
    }
    return EnvLeakKind.sensitiveDirect;
  }
}

enum EnvSeverity {
  high('high'),
  medium('medium'),
  info('info');

  const EnvSeverity(this.id);

  final String id;

  static EnvSeverity byId(String id) {
    for (final severity in values) {
      if (severity.id == id) {
        return severity;
      }
    }
    return EnvSeverity.info;
  }
}

class EnvAuditEvent {
  final int id;
  final String dedupeKey;
  final EnvLeakKind kind;
  final EnvSeverity severity;
  final String familyId;
  final String host;
  final String destinationIp;
  final String destinationPort;
  final String network;
  final String process;
  final String rule;
  final String outbound;
  final String upstream;
  final String detail;
  final DateTime createdAt;
  final DateTime lastSeenAt;
  final int hitCount;

  const EnvAuditEvent({
    this.id = 0,
    required this.dedupeKey,
    required this.kind,
    required this.severity,
    this.familyId = '',
    this.host = '',
    this.destinationIp = '',
    this.destinationPort = '',
    this.network = '',
    this.process = '',
    this.rule = '',
    this.outbound = '',
    this.upstream = '',
    this.detail = '',
    required this.createdAt,
    DateTime? lastSeenAt,
    this.hitCount = 1,
  }) : lastSeenAt = lastSeenAt ?? createdAt;
}

class EnvExitSnapshot {
  final int id;
  final String target;
  final String node;
  final String ip;
  final String country;
  final String status;
  final DateTime checkedAt;

  const EnvExitSnapshot({
    this.id = 0,
    required this.target,
    this.node = '',
    this.ip = '',
    this.country = '',
    this.status = '',
    required this.checkedAt,
  });
}

class EnvAuditQuery {
  final Set<EnvLeakKind> kinds;
  final String familyId;
  final String search;
  final int limit;

  const EnvAuditQuery({
    this.kinds = const {},
    this.familyId = '',
    this.search = '',
    this.limit = 200,
  });
}

class EnvAuditStats {
  final int total;
  final int highCount;
  final Map<EnvLeakKind, int> byKind;
  final Map<String, int> byFamily;

  const EnvAuditStats({
    this.total = 0,
    this.highCount = 0,
    this.byKind = const {},
    this.byFamily = const {},
  });
}

abstract interface class EnvAuditStore {
  Future<void> recordEvents(
    List<EnvAuditEvent> events, {
    Duration dedupeWindow = const Duration(seconds: 30),
  });

  Future<List<EnvAuditEvent>> queryEvents([
    EnvAuditQuery query = const EnvAuditQuery(),
  ]);

  Future<EnvAuditStats> stats();

  Future<void> clearEvents();

  Future<void> recordExitSnapshot(EnvExitSnapshot snapshot);

  Future<List<EnvExitSnapshot>> queryExitSnapshots({
    String target = '',
    int limit = 100,
  });

  Future<void> clearExitSnapshots();

  Future<List<String>> listCustomDomains();

  Future<void> addCustomDomain(String domain);

  Future<void> removeCustomDomain(String domain);

  Future<void> close();
}

void _setupAuditDatabase(dynamic raw) {
  raw.execute(
    'PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF; '
    'PRAGMA cache_size=-1024; PRAGMA synchronous=NORMAL;',
  );
  final pragmas = raw.select(
    'SELECT user_version, application_id '
    'FROM pragma_user_version, pragma_application_id',
  );
  final version = pragmas.first[0] as int;
  final appId = pragmas.first[1] as int;
  if (version != 0 || appId != 0) {
    if (appId != _auditAppId) {
      throw StateError('file does not belong to env audit store');
    }
  } else {
    final occupied =
        (raw.select('SELECT EXISTS(SELECT 1 FROM sqlite_schema)').first[0]
            as int) !=
        0;
    if (occupied) {
      throw StateError('refusing to use unrelated database for env audit');
    }
  }
  if (version > _auditSchemaVersion) {
    throw StateError('env audit schema $version is newer than supported');
  }
  raw.execute('PRAGMA journal_mode=WAL;');
  if (version == 0) {
    raw.execute('BEGIN; $_auditSchema COMMIT;');
  }
}

class EnvAuditDatabase extends GeneratedDatabase implements EnvAuditStore {
  EnvAuditDatabase([QueryExecutor? executor])
    : super(executor ?? _openConnection());

  @visibleForTesting
  EnvAuditDatabase.memory()
    : super(NativeDatabase.memory(setup: _setupAuditDatabase));

  @override
  int get schemaVersion => _auditSchemaVersion;

  @override
  Iterable<TableInfo<Table, Object?>> get allTables => const [];

  @override
  MigrationStrategy get migration =>
      MigrationStrategy(onCreate: (_) async {}, onUpgrade: (_, _, _) async {});

  static LazyDatabase _openConnection() {
    return LazyDatabase(() async {
      final file = File(await appPath.envAuditDatabasePath);
      await file.parent.create(recursive: true);
      return NativeDatabase.createInBackground(
        file,
        setup: _setupAuditDatabase,
      );
    });
  }

  @override
  Future<void> recordEvents(
    List<EnvAuditEvent> events, {
    Duration dedupeWindow = const Duration(seconds: 30),
  }) async {
    if (events.isEmpty) {
      return;
    }
    final windowMs = dedupeWindow.inMilliseconds;
    await transaction(() async {
      for (final event in events) {
        final seenMs = event.lastSeenAt.millisecondsSinceEpoch;
        final existing = await customSelect(
          'SELECT id, last_seen_at FROM leak_events '
          'WHERE dedupe_key=? ORDER BY last_seen_at DESC, id DESC LIMIT 1',
          variables: [Variable.withString(event.dedupeKey)],
        ).getSingleOrNull();
        if (existing != null &&
            windowMs > 0 &&
            (seenMs - existing.read<int>('last_seen_at')).abs() <= windowMs) {
          await customStatement(
            'UPDATE leak_events SET hit_count=hit_count+?, '
            'last_seen_at=max(last_seen_at,?) WHERE id=?',
            [event.hitCount, seenMs, existing.read<int>('id')],
          );
          continue;
        }
        await customStatement(
          'INSERT INTO leak_events '
          '(dedupe_key,kind,severity,family_id,host,destination_ip,'
          'destination_port,network,process,rule,outbound,upstream,detail,'
          'created_at,last_seen_at,hit_count) '
          'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
          [
            event.dedupeKey,
            event.kind.id,
            event.severity.id,
            event.familyId,
            event.host,
            event.destinationIp,
            event.destinationPort,
            event.network,
            event.process,
            event.rule,
            event.outbound,
            event.upstream,
            event.detail,
            event.createdAt.millisecondsSinceEpoch,
            seenMs,
            event.hitCount,
          ],
        );
      }
      await customStatement(
        'DELETE FROM leak_events WHERE id NOT IN '
        '(SELECT id FROM leak_events ORDER BY last_seen_at DESC, id DESC LIMIT ?)',
        [_maxLeakEvents],
      );
    });
  }

  @override
  Future<List<EnvAuditEvent>> queryEvents([
    EnvAuditQuery query = const EnvAuditQuery(),
  ]) async {
    final conditions = <String>[];
    final vars = <Variable<Object>>[];
    if (query.kinds.isNotEmpty) {
      final placeholders = List.filled(query.kinds.length, '?').join(',');
      conditions.add('kind IN ($placeholders)');
      for (final kind in query.kinds) {
        vars.add(Variable.withString(kind.id));
      }
    }
    if (query.familyId.isNotEmpty) {
      conditions.add('family_id=?');
      vars.add(Variable.withString(query.familyId));
    }
    final needle = query.search.trim().toLowerCase();
    if (needle.isNotEmpty) {
      conditions.add(
        '(instr(lower(host),?)>0 OR instr(lower(process),?)>0 '
        'OR instr(lower(outbound),?)>0 OR instr(lower(upstream),?)>0 '
        'OR instr(lower(detail),?)>0)',
      );
      for (var i = 0; i < 5; i++) {
        vars.add(Variable.withString(needle));
      }
    }
    final where = conditions.isEmpty ? '' : 'WHERE ${conditions.join(' AND ')}';
    vars.add(Variable.withInt(query.limit));
    final rows = await customSelect(
      'SELECT * FROM leak_events $where '
      'ORDER BY last_seen_at DESC, id DESC LIMIT ?',
      variables: vars,
    ).get();
    return rows.map(_readEvent).toList(growable: false);
  }

  @override
  Future<EnvAuditStats> stats() async {
    final kindRows = await customSelect(
      'SELECT kind, COUNT(*) AS n FROM leak_events GROUP BY kind',
    ).get();
    final familyRows = await customSelect(
      "SELECT family_id, COUNT(*) AS n FROM leak_events WHERE family_id<>'' "
      'GROUP BY family_id',
    ).get();
    final highRow = await customSelect(
      "SELECT COUNT(*) AS n FROM leak_events WHERE severity='high'",
    ).getSingle();
    final byKind = <EnvLeakKind, int>{};
    var total = 0;
    for (final row in kindRows) {
      final count = row.read<int>('n');
      byKind[EnvLeakKind.byId(row.read<String>('kind'))] = count;
      total += count;
    }
    final byFamily = <String, int>{
      for (final row in familyRows)
        row.read<String>('family_id'): row.read<int>('n'),
    };
    return EnvAuditStats(
      total: total,
      highCount: highRow.read<int>('n'),
      byKind: byKind,
      byFamily: byFamily,
    );
  }

  @override
  Future<void> clearEvents() => customStatement('DELETE FROM leak_events');

  @override
  Future<void> recordExitSnapshot(EnvExitSnapshot snapshot) async {
    await transaction(() async {
      final last = await customSelect(
        'SELECT id, node, ip, country, status FROM exit_snapshots '
        'WHERE target=? ORDER BY checked_at DESC, id DESC LIMIT 1',
        variables: [Variable.withString(snapshot.target)],
      ).getSingleOrNull();
      final ts = snapshot.checkedAt.millisecondsSinceEpoch;
      if (last != null &&
          last.read<String>('node') == snapshot.node &&
          last.read<String>('ip') == snapshot.ip &&
          last.read<String>('country') == snapshot.country &&
          last.read<String>('status') == snapshot.status) {
        await customStatement(
          'UPDATE exit_snapshots SET checked_at=? WHERE id=?',
          [ts, last.read<int>('id')],
        );
        return;
      }
      await customStatement(
        'INSERT INTO exit_snapshots (target,node,ip,country,status,checked_at) '
        'VALUES (?,?,?,?,?,?)',
        [
          snapshot.target,
          snapshot.node,
          snapshot.ip,
          snapshot.country,
          snapshot.status,
          ts,
        ],
      );
      await customStatement(
        'DELETE FROM exit_snapshots WHERE id NOT IN '
        '(SELECT id FROM exit_snapshots ORDER BY checked_at DESC, id DESC LIMIT ?)',
        [_maxExitSnapshots],
      );
    });
  }

  @override
  Future<List<EnvExitSnapshot>> queryExitSnapshots({
    String target = '',
    int limit = 100,
  }) async {
    final where = target.isEmpty ? '' : 'WHERE target=?';
    final vars = <Variable<Object>>[
      if (target.isNotEmpty) Variable.withString(target),
      Variable.withInt(limit),
    ];
    final rows = await customSelect(
      'SELECT * FROM exit_snapshots $where '
      'ORDER BY checked_at DESC, id DESC LIMIT ?',
      variables: vars,
    ).get();
    return rows.map(_readSnapshot).toList(growable: false);
  }

  @override
  Future<void> clearExitSnapshots() =>
      customStatement('DELETE FROM exit_snapshots');

  @override
  Future<List<String>> listCustomDomains() async {
    final rows = await customSelect(
      'SELECT domain FROM custom_domains ORDER BY created_at DESC, domain ASC',
    ).get();
    return [for (final row in rows) row.read<String>('domain')];
  }

  @override
  Future<void> addCustomDomain(String domain) async {
    final normalized = normalizeWatchedDomain(domain);
    if (normalized.isEmpty) {
      return;
    }
    await customStatement(
      'INSERT OR REPLACE INTO custom_domains (domain, created_at) VALUES (?,?)',
      [normalized, DateTime.now().millisecondsSinceEpoch],
    );
  }

  @override
  Future<void> removeCustomDomain(String domain) async {
    final normalized = normalizeWatchedDomain(domain);
    if (normalized.isEmpty) {
      return;
    }
    await customStatement('DELETE FROM custom_domains WHERE domain=?', [
      normalized,
    ]);
  }

  EnvAuditEvent _readEvent(QueryRow row) {
    return EnvAuditEvent(
      id: row.read<int>('id'),
      dedupeKey: row.read<String>('dedupe_key'),
      kind: EnvLeakKind.byId(row.read<String>('kind')),
      severity: EnvSeverity.byId(row.read<String>('severity')),
      familyId: row.read<String>('family_id'),
      host: row.read<String>('host'),
      destinationIp: row.read<String>('destination_ip'),
      destinationPort: row.read<String>('destination_port'),
      network: row.read<String>('network'),
      process: row.read<String>('process'),
      rule: row.read<String>('rule'),
      outbound: row.read<String>('outbound'),
      upstream: row.read<String>('upstream'),
      detail: row.read<String>('detail'),
      createdAt: DateTime.fromMillisecondsSinceEpoch(
        row.read<int>('created_at'),
      ),
      lastSeenAt: DateTime.fromMillisecondsSinceEpoch(
        row.read<int>('last_seen_at'),
      ),
      hitCount: row.read<int>('hit_count'),
    );
  }

  EnvExitSnapshot _readSnapshot(QueryRow row) {
    return EnvExitSnapshot(
      id: row.read<int>('id'),
      target: row.read<String>('target'),
      node: row.read<String>('node'),
      ip: row.read<String>('ip'),
      country: row.read<String>('country'),
      status: row.read<String>('status'),
      checkedAt: DateTime.fromMillisecondsSinceEpoch(
        row.read<int>('checked_at'),
      ),
    );
  }
}

String normalizeWatchedDomain(String raw) {
  var value = raw.trim().toLowerCase();
  if (value.startsWith('http://')) {
    value = value.substring(7);
  } else if (value.startsWith('https://')) {
    value = value.substring(8);
  }
  final slash = value.indexOf('/');
  if (slash >= 0) {
    value = value.substring(0, slash);
  }
  final colon = value.indexOf(':');
  if (colon >= 0) {
    value = value.substring(0, colon);
  }
  while (value.startsWith('.')) {
    value = value.substring(1);
  }
  while (value.endsWith('.')) {
    value = value.substring(0, value.length - 1);
  }
  return value;
}

EnvAuditDatabase _envAuditDatabase = EnvAuditDatabase();

EnvAuditDatabase get envAuditDatabase => _envAuditDatabase;

@visibleForTesting
set envAuditDatabase(EnvAuditDatabase value) => _envAuditDatabase = value;
