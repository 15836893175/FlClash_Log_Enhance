import 'dart:async';

import 'package:fl_clash/core/api/core_api.dart';
import 'package:fl_clash/core/api/dto.dart';
import 'package:fl_clash/database/request_history.dart';
import 'package:fl_clash/database/request_history_recorder.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/manager/core_manager.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mocktail/mocktail.dart';

import '../helpers/core_mocks.dart';
import '../helpers/test_profiles.dart';

class _InMemoryHistoryStore implements RequestHistoryStore {
  final records = <String, RequestHistoryEntry>{};

  @override
  Future<void> write(List<RequestHistoryEntry> batch) async {
    for (final entry in batch) {
      records[entry.id] = entry;
    }
  }

  @override
  Future<RequestHistoryPage> query(RequestHistoryQuery query) async {
    final items = records.values.toList()
      ..sort((a, b) => b.start.compareTo(a.start));
    return RequestHistoryPage(
      items: items,
      total: query.includeTotal ? items.length : null,
    );
  }

  @override
  Future<RequestHistorySettings> getSettings() async =>
      const RequestHistorySettings(days: 30, maxRecords: 0);

  @override
  Future<void> setSettings({
    required int days,
    required int maxRecords,
  }) async {}

  @override
  Future<void> prune({DateTime? now}) async {}

  @override
  Future<void> close() async {}
}

ConnectionInfo _info(int id, String host, int startMs) => ConnectionInfo(
  id: id,
  start: startMs,
  network: 'tcp',
  sourceIp: '127.0.0.1',
  sourcePort: 50000 + id,
  destinationIp: '1.1.1.1',
  destinationPort: 443,
  host: host,
  inboundType: 'tun',
  process: 'Codex.exe',
  chains: const ['Proxy'],
  rule: 'DOMAIN',
  rulePayload: host,
  upload: 0,
  download: 0,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  testWidgets(
    'desktop records history while hidden to tray and marks active interrupted on disconnect',
    (tester) async {
      final mocks = coreMocks();
      stubSilentFeeds(mocks.api);
      when(
        () => mocks.api.takeUsage(),
      ).thenAnswer((_) async => const UsageBatch());
      final live = StreamController<ConnectionUpdate>.broadcast();
      final historyFeed = StreamController<ConnectionUpdate>();
      addTearDown(live.close);
      addTearDown(historyFeed.close);
      when(
        () => mocks.api.watchConnections(maxBatchMs: 250, counters: false),
      ).thenAnswer((_) => live.stream);
      when(
        () => mocks.api.watchConnections(maxBatchMs: 1000, counters: false),
      ).thenAnswer((_) => historyFeed.stream);

      final store = _InMemoryHistoryStore();
      final recorder = RequestHistoryRecorder(
        store,
        nextSession: () => 'desk1',
      );
      addTearDown(recorder.dispose);

      final container = ProviderContainer(
        overrides: [
          profilesProvider.overrideWith(TestProfiles.new),
          coreHandlerProvider.overrideWithValue(mocks.controller),
          separateCoreProvider.overrideWithValue(true),
          requestHistoryRecorderProvider.overrideWithValue(recorder),
        ],
      );
      addTearDown(container.dispose);

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: const CoreManager(child: SizedBox.shrink()),
        ),
      );
      container.read(coreStatusProvider.notifier).value = CoreStatus.connected;
      await tester.pump();

      container.read(appVisibleProvider.notifier).value = false;
      await tester.pump();
      expect(historyFeed.isPaused, isFalse);

      final startMs = DateTime.utc(2026, 12, 15, 14, 0).millisecondsSinceEpoch;
      historyFeed.add(
        ConnectionsChanged(
          ConnectionDelta(opened: [_info(1, 'tray.example', startMs)]),
        ),
      );
      await tester.pump(const Duration(seconds: 1));

      expect(store.records['desk1:1']?.host, 'tray.example');
      expect(store.records['desk1:1']?.status, 'active');

      container.read(coreStatusProvider.notifier).value =
          CoreStatus.disconnected;
      await tester.pump();

      expect(store.records['desk1:1']?.status, 'interrupted');

      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets('android pauses history feed while app is hidden', (
    tester,
  ) async {
    final mocks = coreMocks();
    stubSilentFeeds(mocks.api);
    when(
      () => mocks.api.takeUsage(),
    ).thenAnswer((_) async => const UsageBatch());
    final historyFeed = StreamController<ConnectionUpdate>();
    addTearDown(historyFeed.close);
    when(
      () => mocks.api.watchConnections(maxBatchMs: 1000, counters: false),
    ).thenAnswer((_) => historyFeed.stream);

    final store = _InMemoryHistoryStore();
    final recorder = RequestHistoryRecorder(store, nextSession: () => 'and1');
    addTearDown(recorder.dispose);

    final container = ProviderContainer(
      overrides: [
        profilesProvider.overrideWith(TestProfiles.new),
        coreHandlerProvider.overrideWithValue(mocks.controller),
        separateCoreProvider.overrideWithValue(false),
        requestHistoryRecorderProvider.overrideWithValue(recorder),
      ],
    );
    addTearDown(container.dispose);

    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: const CoreManager(child: SizedBox.shrink()),
      ),
    );
    container.read(coreStatusProvider.notifier).value = CoreStatus.connected;
    await tester.pump();

    container.read(appVisibleProvider.notifier).value = false;
    await tester.pump();
    expect(historyFeed.isPaused, isTrue);

    container.read(appVisibleProvider.notifier).value = true;
    await tester.pump();
    expect(historyFeed.isPaused, isFalse);

    await tester.pumpWidget(const SizedBox.shrink());
  });
}
