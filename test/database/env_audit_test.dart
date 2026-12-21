import 'package:drift/drift.dart' show driftRuntimeOptions;
import 'package:fl_clash/core/api/core_api.dart';
import 'package:fl_clash/core/api/dto.dart';
import 'package:fl_clash/database/env_audit.dart';
import 'package:fl_clash/database/env_audit_recorder.dart';
import 'package:fl_clash/database/request_history.dart';
import 'package:fl_clash/models/models.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUpAll(() {
    driftRuntimeOptions.dontWarnAboutMultipleDatabases = true;
  });

  group('EnvAuditDatabase and EnvAuditRecorder', () {
    late EnvAuditDatabase db;
    late EnvAuditRecorder recorder;

    setUp(() {
      db = EnvAuditDatabase.memory();
      recorder = EnvAuditRecorder(db);
    });

    tearDown(() async {
      recorder.dispose();
      await db.close();
    });

    test('records, deduplicates, filters, and clears leak events', () async {
      final base = DateTime.utc(2026, 12, 18, 10, 0);
      await db.recordEvents([
        EnvAuditEvent(
          dedupeKey: 'direct:claude:claude.ai:chrome.exe',
          kind: EnvLeakKind.sensitiveDirect,
          severity: EnvSeverity.high,
          familyId: 'claude',
          host: 'claude.ai',
          process: 'chrome.exe',
          outbound: 'DIRECT',
          createdAt: base,
        ),
        EnvAuditEvent(
          dedupeKey: 'direct:claude:claude.ai:chrome.exe',
          kind: EnvLeakKind.sensitiveDirect,
          severity: EnvSeverity.high,
          familyId: 'claude',
          host: 'claude.ai',
          process: 'chrome.exe',
          outbound: 'DIRECT',
          createdAt: base.add(const Duration(seconds: 10)),
        ),
        EnvAuditEvent(
          dedupeKey: 'dns:meta:instagram.com:223.5.5.5',
          kind: EnvLeakKind.dnsDomesticLeak,
          severity: EnvSeverity.high,
          familyId: 'meta',
          host: 'instagram.com',
          upstream: '223.5.5.5',
          createdAt: base.add(const Duration(seconds: 20)),
        ),
      ]);

      final all = await db.queryEvents();
      expect(all, hasLength(2));
      final claude = all.firstWhere((e) => e.familyId == 'claude');
      expect(claude.hitCount, 2);

      final dnsOnly = await db.queryEvents(
        const EnvAuditQuery(kinds: {EnvLeakKind.dnsDomesticLeak}),
      );
      expect(dnsOnly, hasLength(1));
      expect(dnsOnly.single.host, 'instagram.com');

      final stats = await db.stats();
      expect(stats.total, 2);
      expect(stats.highCount, 2);
      expect(stats.byFamily['claude'], 1);
      expect(stats.byFamily['meta'], 1);

      await db.clearEvents();
      expect(await db.queryEvents(), isEmpty);
    });

    test('deduplicates unchanged exit snapshots and keeps changes', () async {
      final t1 = DateTime.utc(2026, 12, 18, 10, 0);
      await db.recordExitSnapshot(
        EnvExitSnapshot(
          target: 'claude',
          node: 'US-01',
          ip: '1.1.1.1',
          country: 'US',
          status: 'available',
          checkedAt: t1,
        ),
      );
      await db.recordExitSnapshot(
        EnvExitSnapshot(
          target: 'claude',
          node: 'US-01',
          ip: '1.1.1.1',
          country: 'US',
          status: 'available',
          checkedAt: t1.add(const Duration(minutes: 5)),
        ),
      );
      await db.recordExitSnapshot(
        EnvExitSnapshot(
          target: 'claude',
          node: 'JP-01',
          ip: '2.2.2.2',
          country: 'JP',
          status: 'available',
          checkedAt: t1.add(const Duration(minutes: 10)),
        ),
      );

      final snapshots = await db.queryExitSnapshots(target: 'claude');
      expect(snapshots, hasLength(2));
      expect(snapshots.first.ip, '2.2.2.2');
      expect(snapshots.last.ip, '1.1.1.1');
    });

    test(
      'captures live connections, DNS leaks, and scans request history',
      () async {
        final t1 = DateTime.utc(2026, 12, 18, 12, 0);
        await recorder.addCustomDomain('https://MyCustom.ai/chat');
        expect(recorder.customDomains, ['mycustom.ai']);

        recorder.applyConnections(
          ConnectionsChanged(
            ConnectionDelta(
              opened: [
                ConnectionInfo(
                  id: 1,
                  start: t1.millisecondsSinceEpoch,
                  network: 'tcp',
                  sourceIp: '127.0.0.1',
                  sourcePort: 50001,
                  destinationIp: '1.2.3.4',
                  destinationPort: 443,
                  host: 'app.mycustom.ai',
                  inboundType: 'tun',
                  process: 'chrome.exe',
                  chains: const ['DIRECT'],
                  rule: 'MATCH',
                  rulePayload: '',
                  upload: 0,
                  download: 0,
                ),
              ],
              closed: const [],
              counters: const [],
              ended: const [],
            ),
          ),
        );
        recorder.applyDnsQueries([
          DnsQuery(
            domain: 'x.com',
            type: 'A',
            upstream: 'https://dns.alidns.com/dns-query',
            answers: const ['104.244.42.1'],
            rcode: 'NOERROR',
            time: t1,
          ),
        ]);

        final liveEvents = await recorder.queryEvents();
        expect(liveEvents, hasLength(2));

        final historyDb = RequestHistoryDatabase.memory();
        addTearDown(historyDb.close);
        await historyDb.write([
          RequestHistoryEntry(
            id: 's1:1',
            host: 'claude.ai',
            destinationIP: '160.79.104.10',
            destinationPort: '443',
            process: 'chrome.exe',
            network: 'tcp',
            rule: 'DOMAIN',
            chains: const ['US-01'],
            start: t1,
            status: 'closed',
          ),
          RequestHistoryEntry(
            id: 's1:2',
            host: 'api.anthropic.com',
            destinationIP: '160.79.104.10',
            destinationPort: '443',
            process: 'chrome.exe',
            network: 'tcp',
            rule: 'DOMAIN',
            chains: const ['SG-02'],
            start: t1.add(const Duration(minutes: 2)),
            status: 'closed',
          ),
        ]);

        final scanned = await recorder.scanRequestHistory(historyDb);
        expect(scanned, 1);
        final driftEvents = await recorder.queryEvents(
          const EnvAuditQuery(kinds: {EnvLeakKind.sensitiveExitDrift}),
        );
        expect(driftEvents, hasLength(1));
        expect(driftEvents.single.detail, 'US-01 -> SG-02');
      },
    );
  });
}
