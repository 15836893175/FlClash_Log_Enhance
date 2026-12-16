import 'dart:async';

import 'package:fl_clash/database/request_history.dart';
import 'package:fl_clash/database/request_history_recorder.dart';
import 'package:fl_clash/features/connection/request_history_detail.dart';
import 'package:fl_clash/features/features.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:fl_clash/state.dart';
import 'package:fl_clash/views/connection/capture_overview.dart';
import 'package:fl_clash/views/connection/requests.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import '../helpers/detail_tabs.dart';
import '../helpers/fed_connection_book.dart';
import '../helpers/test_app.dart';
import '../helpers/test_profiles.dart';

class _FakeHistoryStore implements RequestHistoryStore {
  final cursors = <String>[];
  final countsRequested = <bool>[];
  final queries = <String>[];
  String? hostFilter;
  String? processFilter;
  DateTime? lower;
  DateTime? upper;
  Completer<RequestHistoryPage>? pending;
  bool fail = false;
  (int, int)? retention;

  @override
  Future<RequestHistorySettings> getSettings() async =>
      const RequestHistorySettings(days: 30, maxRecords: 100000);

  @override
  Future<void> setSettings({required int days, required int maxRecords}) async {
    retention = (days, maxRecords);
  }

  @override
  Future<RequestHistoryPage> query(RequestHistoryQuery query) async {
    cursors.add(query.cursor);
    countsRequested.add(query.includeTotal);
    queries.add(query.q);
    hostFilter = query.hostContains;
    processFilter = query.processContains;
    lower = query.from;
    upper = query.to;
    if (fail) {
      throw StateError('history unavailable');
    }
    if (pending case final pending?) {
      return pending.future;
    }
    if (query.q == 'missing') {
      return const RequestHistoryPage(items: [], total: 0);
    }
    return RequestHistoryPage(
      items: [
        RequestHistoryEntry(
          seq: query.cursor.isEmpty ? 1 : 3,
          id: query.cursor.isEmpty ? 'first' : 'second',
          host: query.cursor.isEmpty ? 'first.example' : 'second.example',
          start: DateTime(2026, 11, 29, 9, 30),
          end: DateTime(2026, 11, 29, 9, 30, 3),
          status: 'closed',
          rule: 'DOMAIN-SUFFIX',
          rulePayload: 'example',
          chains: const ['DIRECT'],
        ),
        if (query.cursor.isEmpty)
          RequestHistoryEntry(
            seq: 2,
            id: 'yesterday',
            host: 'yesterday.example',
            start: DateTime(2026, 11, 28, 9, 30),
            status: 'interrupted',
          ),
      ],
      total: query.includeTotal ? 204 : null,
      nextCursor: query.cursor.isEmpty ? 'next' : '',
    );
  }

  @override
  Future<void> write(List<RequestHistoryEntry> records) async {}

  @override
  Future<void> prune({DateTime? now}) async {}

  @override
  Future<void> close() async {}
}

void main() {
  late _FakeHistoryStore store;
  late RequestHistoryRecorder recorder;
  late ProviderContainer container;

  setUp(() {
    store = _FakeHistoryStore();
    recorder = RequestHistoryRecorder(store);
    container = ProviderContainer(
      overrides: [
        profilesProvider.overrideWith(TestProfiles.new),
        connectionBookProvider.overrideWithValue(FedConnectionBook()),
        packageIconSourceProvider.overrideWithValue(null),
        requestHistoryRecorderProvider.overrideWithValue(recorder),
      ],
    );
    globalState.container = container;
  });

  tearDown(() {
    recorder.dispose();
    container.dispose();
  });

  Future<void> show(
    WidgetTester tester, {
    Size size = const Size(1400, 800),
  }) async {
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    container.read(viewSizeProvider.notifier).value = size;
    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: const TestApp(child: RequestsView()),
      ),
    );
    await tester.pump();
    await tester.pump();
    await tester.tap(find.text('History'));
    await tester.pumpAndSettle();
  }

  testWidgets('desktop history keeps the list beside the selected connection', (
    tester,
  ) async {
    await show(tester);
    final headers = tester.widgetList<RecordMinuteHeader>(
      find.byType(RecordMinuteHeader),
    );
    expect(headers.map((header) => header.label).toSet(), hasLength(2));
    final first = find.widgetWithText(TrackerInfoItem, 'first.example');
    final yesterday = find.widgetWithText(TrackerInfoItem, 'yesterday.example');
    await tester.tap(first);
    await tester.pumpAndSettle();
    final detail = find.byType(RequestHistoryDetail);
    expect(tester.widget<RequestHistoryDetail>(detail).inPane, isTrue);
    expect(
      tester.getRect(detail).left,
      greaterThanOrEqualTo(tester.getRect(first).right),
    );
    expect(
      find.descendant(of: detail, matching: find.text('Timeline')),
      findsOneWidget,
    );
    await openDetailTab(tester, 'Info');
    expect(
      find.descendant(of: detail, matching: find.text('Closed at')),
      findsOneWidget,
    );
    await tester.tap(yesterday);
    await tester.pumpAndSettle();
    expect(tester.widget<RequestHistoryDetail>(detail).entry.id, 'yesterday');
    await openDetailTab(tester, 'Info');
    expect(
      find.descendant(of: detail, matching: find.text('Closed at')),
      findsNothing,
    );
    await tester.tap(find.byTooltip('Next page'));
    await tester.pumpAndSettle();
    expect(detail, findsNothing);
    expect(find.text('second.example'), findsOneWidget);

    await tester.tap(find.text('Connections').first);
    await tester.pump();
    await tester.pump();
    expect(find.byType(CaptureOverview), findsOneWidget);
  });

  testWidgets(
    'phone history opens a detail sheet and returns to the same page',
    (tester) async {
      await show(tester, size: const Size(390, 844));
      await tester.tap(find.widgetWithText(TrackerInfoItem, 'first.example'));
      await tester.pumpAndSettle();
      final detail = find.byType(RequestHistoryDetail);
      expect(tester.widget<RequestHistoryDetail>(detail).inPane, isFalse);
      expect(
        find.descendant(of: detail, matching: find.text('Timeline')),
        findsOneWidget,
      );
      Navigator.of(tester.element(detail)).pop();
      await tester.pumpAndSettle();
      expect(detail, findsNothing);
      expect(find.text('first.example'), findsOneWidget);
      expect(store.cursors, ['']);
    },
  );

  testWidgets(
    'pages replace each other and a new filter starts at the first cursor',
    (tester) async {
      await show(tester);
      expect(find.textContaining('204'), findsOneWidget);
      expect(find.text('first.example'), findsOneWidget);
      await tester.tap(find.byTooltip('Next page'));
      await tester.pumpAndSettle();
      expect(find.text('first.example'), findsNothing);
      expect(find.text('second.example'), findsOneWidget);
      await tester.tap(find.byTooltip('Previous page'));
      await tester.pumpAndSettle();
      expect(store.cursors, ['', 'next', '']);
      expect(store.countsRequested, [true, false, false]);

      await tester.tap(find.byTooltip('Search'));
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(EditableText), 'chrome');
      await tester.pump(const Duration(milliseconds: 400));
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Filters').hitTestable().last);
      await tester.pumpAndSettle();
      final inputs = find.descendant(
        of: find.byType(FormPage),
        matching: find.byType(EditableText),
      );
      await tester.enterText(inputs.at(0), '2026-02-30');
      await tester.enterText(inputs.at(1), '2026-02-28');
      await tester.enterText(inputs.at(2), 'one.example');
      await tester.enterText(inputs.at(3), 'chr');
      final save = tester.widget<FormPage>(find.byType(FormPage)).onSave;
      save();
      await tester.pumpAndSettle();
      expect(find.byType(FormPage), findsOneWidget);
      expect(store.cursors, hasLength(4));
      await tester.enterText(inputs.first, '2026-02-28');
      save();
      await tester.pumpAndSettle();
      expect(store.hostFilter, 'one.example');
      expect(store.processFilter, 'chr');
      expect(store.queries.last, 'chrome');
      expect(store.lower, DateTime(2026, 2, 28));
      expect(store.upper, DateTime(2026, 3));
      expect(store.cursors.last, isEmpty);
      expect(store.countsRequested.last, isTrue);
    },
  );

  testWidgets(
    'debounces typing, rejects a late result and clears the search immediately',
    (tester) async {
      await show(tester);
      await tester.tap(find.byTooltip('Next page'));
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Search'));
      await tester.pumpAndSettle();
      final field = find.byType(EditableText);
      await tester.showKeyboard(field);
      tester.testTextInput.updateEditingValue(
        const TextEditingValue(
          text: 'bai',
          selection: TextSelection.collapsed(offset: 3),
          composing: TextRange(start: 0, end: 3),
        ),
      );
      await tester.pump(const Duration(milliseconds: 75));
      final slow = store.pending = Completer<RequestHistoryPage>();
      await tester.enterText(field, '百度');
      await tester.pump(const Duration(milliseconds: 400));
      expect(store.queries, ['', '', '百度']);
      expect(store.cursors.last, '');
      expect(store.countsRequested.last, isTrue);
      store.pending = null;
      await tester.enterText(field, 'missing');
      slow.complete(const RequestHistoryPage(items: [], total: 41));
      await tester.pump();
      expect(find.textContaining('41'), findsNothing);
      await tester.pump(const Duration(milliseconds: 400));
      await tester.pumpAndSettle();
      expect(find.text('No matching results'), findsOneWidget);
      await tester.tap(find.byTooltip('Clear search'));
      await tester.pumpAndSettle();
      expect(store.queries, ['', '', '百度', 'missing', '']);
      expect(find.text('first.example'), findsOneWidget);
      expect(find.textContaining('204'), findsOneWidget);
    },
  );

  testWidgets(
    'returning to history uses the current search from the other segment',
    (tester) async {
      await show(tester);
      await tester.tap(find.byTooltip('Search'));
      await tester.pumpAndSettle();
      final field = find.byType(EditableText);
      final slow = store.pending = Completer<RequestHistoryPage>();
      await tester.enterText(field, 'previous');
      await tester.pump(const Duration(milliseconds: 400));
      await tester.tap(find.text('Connections').first);
      await tester.pump();
      await tester.pump();
      await tester.enterText(field, 'missing');
      await tester.pump(const Duration(milliseconds: 400));
      expect(store.queries, ['', 'previous']);
      store.pending = null;
      await tester.tap(find.text('History'));
      await tester.pump(const Duration(milliseconds: 400));
      await tester.pumpAndSettle();
      expect(store.queries, ['', 'previous', 'missing']);
      slow.complete(const RequestHistoryPage(items: [], total: 41));
      await tester.pumpAndSettle();
      expect(find.text('No matching results'), findsOneWidget);
      expect(find.textContaining('41'), findsNothing);
    },
  );

  testWidgets(
    'retention is editable from a phone and rejects zero days but accepts an unlimited count',
    (tester) async {
      await show(tester, size: const Size(390, 844));
      await tester.tap(find.byTooltip('More'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('History retention'));
      await tester.pumpAndSettle();
      final form = find.byType(FormPage);
      final inputs = find.descendant(
        of: form,
        matching: find.byType(EditableText),
      );
      await tester.enterText(inputs.at(0), '0');
      tester.widget<FormPage>(form).onSave();
      await tester.pumpAndSettle();
      expect(store.retention, isNull);
      await tester.enterText(inputs.at(0), '90');
      await tester.enterText(inputs.at(1), '0');
      tester.widget<FormPage>(form).onSave();
      await tester.pumpAndSettle();
      expect(store.retention, (90, 0));
      expect(form, findsNothing);
      expect(store.cursors, ['', '']);
    },
  );

  testWidgets(
    'failed pages can be retried and a pending query can outlive the page',
    (tester) async {
      store.fail = true;
      await show(tester);
      expect(find.textContaining('history unavailable'), findsOneWidget);
      store.fail = false;
      store.pending = Completer<RequestHistoryPage>();
      await tester.tap(find.text('Retry'));
      await tester.pump();
      await tester.pumpWidget(const SizedBox.shrink());
      store.pending!.complete(const RequestHistoryPage(items: []));
      await tester.pump();
      expect(tester.takeException(), isNull);
    },
  );
}
