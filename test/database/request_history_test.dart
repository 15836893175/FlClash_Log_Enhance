import 'dart:io';

import 'package:drift/drift.dart' show driftRuntimeOptions;
import 'package:drift/native.dart';
import 'package:fl_clash/core/api/core_api.dart';
import 'package:fl_clash/core/api/dto.dart';
import 'package:fl_clash/database/request_history.dart';
import 'package:fl_clash/database/request_history_recorder.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sqlite3/sqlite3.dart' as sqlite;

RequestHistoryEntry _record({
  required String id,
  String host = 'example.com',
  String destinationIP = '1.1.1.1',
  String destinationPort = '443',
  String process = 'Codex.exe',
  String processPath = '',
  String network = 'tcp',
  String rule = 'DOMAIN-SUFFIX',
  String rulePayload = 'example.com',
  List<String> chains = const ['Proxy', 'DIRECT'],
  DateTime? start,
  DateTime? end,
  int upload = 10,
  int download = 20,
  String status = 'closed',
  String failure = '',
}) {
  final openedAt = start ?? DateTime.utc(2026, 12, 15, 10, 0);
  return RequestHistoryEntry(
    id: id,
    host: host,
    destinationIP: destinationIP,
    destinationPort: destinationPort,
    process: process,
    processPath: processPath,
    network: network,
    rule: rule,
    rulePayload: rulePayload,
    chains: chains,
    start: openedAt,
    end: status == 'active'
        ? null
        : (end ?? openedAt.add(const Duration(seconds: 2))),
    upload: upload,
    download: download,
    status: status,
    failure: failure,
  );
}

ConnectionInfo _connInfo({
  required int id,
  int? startMs,
  String? host = 'api.example.com',
  String? sniffHost,
  String? destinationIp = '93.184.216.34',
  int destinationPort = 443,
  String? process = 'Codex.exe',
  String? processPath = r'C:\Apps\Codex.exe',
  String network = 'tcp',
  String rule = 'DOMAIN',
  String rulePayload = 'api.example.com',
  List<String> chains = const ['Proxy'],
  int upload = 0,
  int download = 0,
  ConnectionFailureDto? failure,
}) => ConnectionInfo(
  id: id,
  start: startMs ?? DateTime.utc(2026, 12, 15, 12, 0).millisecondsSinceEpoch,
  network: network,
  sourceIp: '127.0.0.1',
  sourcePort: 50000 + id,
  destinationIp: destinationIp,
  destinationPort: destinationPort,
  host: host,
  sniffHost: sniffHost,
  inboundType: 'tun',
  process: process,
  processPath: processPath,
  chains: chains,
  rule: rule,
  rulePayload: rulePayload,
  upload: upload,
  download: download,
  failure: failure,
);

void main() {
  setUpAll(() {
    driftRuntimeOptions.dontWarnAboutMultipleDatabases = true;
  });

  group('RequestHistoryDatabase', () {
    late RequestHistoryDatabase db;

    setUp(() {
      db = RequestHistoryDatabase.memory();
    });

    tearDown(() async {
      await db.close();
    });

    test(
      'writes, upserts active records, and preserves finished records',
      () async {
        final t0 = DateTime.utc(2026, 12, 15, 8, 0);
        await db.write([
          _record(
            id: 's1:1',
            host: '::ffff:1.2.3.4',
            destinationIP: '::ffff:5.6.7.8',
            processPath: r'C:\Program Files\App\Codex.exe',
            start: t0,
            upload: 100,
            download: 200,
            status: 'active',
          ),
        ]);

        await db.write([
          _record(
            id: 's1:1',
            host: '::ffff:1.2.3.4',
            destinationIP: '::ffff:5.6.7.8',
            processPath: '',
            start: t0,
            end: t0.add(const Duration(seconds: 5)),
            upload: 50,
            download: 500,
            status: 'closed',
          ),
        ]);

        await db.write([
          _record(
            id: 's1:1',
            start: t0,
            upload: 9999,
            download: 9999,
            status: 'active',
          ),
        ]);

        final page = await db.query(
          const RequestHistoryQuery(includeTotal: true),
        );
        expect(page.total, 1);
        final item = page.items.single;
        expect(item.host, '1.2.3.4');
        expect(item.destinationIP, '5.6.7.8');
        expect(item.processPath, r'C:\Program Files\App\Codex.exe');
        expect(item.upload, 100);
        expect(item.download, 500);
        expect(item.status, 'closed');
        expect(item.end?.toUtc(), t0.add(const Duration(seconds: 5)));
      },
    );

    test(
      'supports search, basename process match, exact IP, and cursor paging',
      () async {
        final base = DateTime.utc(2026, 12, 15, 9, 0);
        await db.write([
          _record(
            id: 'r1',
            host: 'alpha.example.com',
            destinationIP: '10.0.0.1',
            process: 'Codex.exe',
            start: base,
            status: 'closed',
          ),
          _record(
            id: 'r2',
            host: 'beta.test',
            destinationIP: '10.0.0.2',
            process: '',
            processPath: '/usr/local/bin/MyHelper',
            start: base.add(const Duration(minutes: 1)),
            status: 'failed',
            failure: 'dial timeout',
          ),
          _record(
            id: 'r3',
            host: '10.0.0.2',
            destinationIP: '10.0.0.9',
            process: r'C:\Tools\curl.exe',
            start: base.add(const Duration(minutes: 2)),
            status: 'closed',
          ),
        ]);

        final byQ = await db.query(const RequestHistoryQuery(q: 'myhelp'));
        expect(byQ.items.map((e) => e.id), ['r2']);

        final byProcess = await db.query(
          const RequestHistoryQuery(processContains: 'CURL'),
        );
        expect(byProcess.items.map((e) => e.id), ['r3']);

        final byExactIp = await db.query(
          const RequestHistoryQuery(
            host: '::ffff:10.0.0.2',
            includeTotal: true,
          ),
        );
        expect(byExactIp.items.map((e) => e.id), ['r3', 'r2']);
        expect(byExactIp.total, 2);

        final firstPage = await db.query(
          const RequestHistoryQuery(limit: 2, includeTotal: true),
        );
        expect(firstPage.items.map((e) => e.id), ['r3', 'r2']);
        expect(firstPage.total, 3);
        expect(firstPage.nextCursor, isNotEmpty);

        await db.write([
          _record(
            id: 'r4',
            host: 'newer.test',
            start: base.add(const Duration(minutes: 3)),
          ),
        ]);

        final secondPage = await db.query(
          RequestHistoryQuery(limit: 2, cursor: firstPage.nextCursor),
        );
        expect(secondPage.items.map((e) => e.id), ['r1']);
        expect(secondPage.nextCursor, isEmpty);
      },
    );

    test(
      'prunes expired and excess finished records while keeping active ones',
      () async {
        final now = DateTime.utc(2026, 12, 15, 12, 0);
        await db.write([
          _record(
            id: 'old-active',
            start: now.subtract(const Duration(days: 60)),
            status: 'active',
          ),
          _record(
            id: 'old-closed',
            start: now.subtract(const Duration(days: 40)),
            status: 'closed',
          ),
          _record(
            id: 'recent-1',
            start: now.subtract(const Duration(hours: 3)),
            status: 'closed',
          ),
          _record(
            id: 'recent-2',
            start: now.subtract(const Duration(hours: 2)),
            status: 'failed',
            failure: 'refused',
          ),
          _record(
            id: 'recent-3',
            start: now.subtract(const Duration(hours: 1)),
            status: 'closed',
          ),
        ]);

        await db.setSettings(days: 30, maxRecords: 2);
        final settings = await db.getSettings();
        expect(settings.days, 30);
        expect(settings.maxRecords, 2);

        await db.prune(now: now);
        final remaining = await db.query(
          const RequestHistoryQuery(includeTotal: true),
        );
        expect(remaining.total, 3);
        expect(remaining.items.map((e) => e.id), [
          'recent-3',
          'recent-2',
          'old-active',
        ]);
      },
    );

    test(
      'upgrades v0.9.5 schema v1 file and marks active rows interrupted on reopen',
      () async {
        final dir = await Directory.systemTemp.createTemp('flclash_hist_');
        addTearDown(() => dir.delete(recursive: true));
        final file = File('${dir.path}/request_history.sqlite');

        final raw = sqlite.sqlite3.open(file.path);
        raw.execute('''
        CREATE TABLE records (
          seq INTEGER PRIMARY KEY AUTOINCREMENT,
          id TEXT UNIQUE NOT NULL, host TEXT NOT NULL COLLATE NOCASE,
          destination_ip TEXT NOT NULL COLLATE NOCASE, destination_port TEXT NOT NULL,
          process TEXT NOT NULL COLLATE NOCASE, network TEXT NOT NULL,
          rule TEXT NOT NULL, rule_payload TEXT NOT NULL, chains TEXT NOT NULL,
          start INTEGER NOT NULL, end INTEGER NOT NULL, upload INTEGER NOT NULL, download INTEGER NOT NULL,
          status TEXT NOT NULL CHECK(status IN ('active','closed','failed','interrupted')), failure TEXT NOT NULL
        );
        CREATE TABLE settings (
          singleton INTEGER PRIMARY KEY CHECK(singleton=1), days INTEGER NOT NULL,
          max_records INTEGER NOT NULL, finished_count INTEGER NOT NULL
        );
        INSERT INTO settings VALUES(1, 30, 0, 0);
        INSERT INTO records (id,host,destination_ip,destination_port,process,network,rule,rule_payload,chains,start,end,upload,download,status,failure)
        VALUES ('legacy-uuid','legacy.example','1.1.1.1','443','chrome.exe','tcp','DOMAIN','legacy.example','["DIRECT"]',1764400000000,0,10,20,'active','');
        PRAGMA application_id=0x46434853;
        PRAGMA user_version=1;
      ''');
        raw.close();

        final reopened = RequestHistoryDatabase.onFile(file);
        addTearDown(reopened.close);
        final page = await reopened.query(
          const RequestHistoryQuery(includeTotal: true),
        );
        expect(page.total, 1);
        expect(page.items.single.id, 'legacy-uuid');
        expect(page.items.single.status, 'interrupted');
        expect(page.items.single.processPath, '');
      },
    );

    test('refuses unrelated existing database file', () async {
      final dir = await Directory.systemTemp.createTemp('flclash_bad_');
      addTearDown(() => dir.delete(recursive: true));
      final file = File('${dir.path}/other.sqlite');
      final raw = sqlite.sqlite3.open(file.path);
      raw.execute('CREATE TABLE unrelated(x INTEGER);');
      raw.close();

      final bad = RequestHistoryDatabase(
        NativeDatabase(
          file,
          setup: (rawDb) {
            rawDb.execute('SELECT 1');
          },
        ),
      );
      await bad.close();

      final guarded = RequestHistoryDatabase.onFile(file);
      addTearDown(guarded.close);
      await expectLater(
        guarded.query(const RequestHistoryQuery()),
        throwsA(isA<Object>()),
      );
    });
  });

  group('RequestHistoryRecorder', () {
    late RequestHistoryDatabase db;
    late RequestHistoryRecorder recorder;
    var sessionSeq = 0;
    var now = DateTime.utc(2026, 12, 15, 12, 0);

    setUp(() {
      sessionSeq = 0;
      now = DateTime.utc(2026, 12, 15, 12, 0);
      db = RequestHistoryDatabase.memory();
      recorder = RequestHistoryRecorder(
        db,
        now: () => now,
        nextSession: () => 's${++sessionSeq}',
      );
    });

    tearDown(() async {
      await recorder.flush();
      recorder.dispose();
      await db.close();
    });

    test(
      'records open/close with final counters, dial failures, and isolates sessions',
      () async {
        recorder.startSession();
        final t1 = now.millisecondsSinceEpoch;
        final t2 = now.add(const Duration(seconds: 4)).millisecondsSinceEpoch;

        recorder.apply(
          ConnectionsChanged(
            ConnectionDelta(
              opened: [
                _connInfo(id: 1, startMs: t1, host: 'one.example'),
                _connInfo(
                  id: 2,
                  startMs: t1 + 500,
                  host: '',
                  sniffHost: 'sniffed.example',
                  failure: const ConnectionFailureDto(
                    kind: 'timeout',
                    message: 'dial tcp: i/o timeout',
                  ),
                ),
              ],
              closed: const [2],
              counters: const [
                ConnectionCounter(id: 2, upload: 0, download: 0),
              ],
              ended: [
                ConnectionEndDto(
                  id: 2,
                  reason: 'failed',
                  endedAt: t1 + 900,
                  message: 'dial tcp: i/o timeout',
                ),
              ],
            ),
          ),
        );

        recorder.apply(
          ConnectionsChanged(
            ConnectionDelta(
              closed: const [1],
              counters: const [
                ConnectionCounter(id: 1, upload: 321, download: 654),
              ],
              ended: [ConnectionEndDto(id: 1, reason: 'finished', endedAt: t2)],
            ),
          ),
        );

        await recorder.endSession();
        recorder.startSession();
        recorder.apply(
          ConnectionsChanged(
            ConnectionDelta(
              opened: [
                _connInfo(
                  id: 1,
                  startMs: t2 + 1000,
                  host: 'second-session.example',
                ),
              ],
            ),
          ),
        );
        await recorder.endSession();

        final page = await recorder.query(
          const RequestHistoryQuery(includeTotal: true),
        );
        expect(page.total, 3);
        expect(page.items.map((e) => (e.id, e.host, e.status)).toList(), [
          ('s2:1', 'second-session.example', 'interrupted'),
          ('s1:2', 'sniffed.example', 'failed'),
          ('s1:1', 'one.example', 'closed'),
        ]);
        expect(page.items[1].failure, 'dial tcp: i/o timeout');
        expect(page.items[2].upload, 321);
        expect(page.items[2].download, 654);
        expect(page.items[2].end, DateTime.fromMillisecondsSinceEpoch(t2));
      },
    );

    test(
      'marks connections missing from a reset snapshot as interrupted',
      () async {
        recorder.startSession();
        final t1 = now.millisecondsSinceEpoch;
        recorder.apply(
          ConnectionsReset(
            ConnectionSnapshot([
              _connInfo(id: 1, startMs: t1, host: 'kept.example', upload: 10),
              _connInfo(id: 2, startMs: t1 + 100, host: 'gone.example'),
            ]),
          ),
        );
        recorder.apply(
          ConnectionsReset(
            ConnectionSnapshot([
              _connInfo(
                id: 1,
                startMs: t1,
                host: 'kept.example',
                upload: 50,
                download: 80,
              ),
            ]),
          ),
        );

        final page = await recorder.query(const RequestHistoryQuery());
        expect(
          page.items.map((e) => (e.host, e.status, e.upload, e.download)),
          [
            ('gone.example', 'interrupted', 0, 0),
            ('kept.example', 'active', 50, 80),
          ],
        );
      },
    );
  });
}
