import 'dart:async';

import 'package:fl_clash/core/controller.dart';
import 'package:fl_clash/core/interface.dart';
import 'package:fl_clash/core/request_history.dart';
import 'package:fl_clash/features/connection/request_history_detail.dart';
import 'package:fl_clash/features/features.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:fl_clash/state.dart';
import 'package:fl_clash/views/connection/requests.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import '../helpers/detail_tabs.dart';
import '../helpers/test_app.dart';
import '../helpers/test_profiles.dart';

class _HistoryCore extends Fake implements CoreHandlerInterface {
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
  Future<RequestHistorySettings> getRequestHistorySettings() async =>
      RequestHistorySettings.fromJson({'days': 30, 'maxRecords': 100000});

  @override
  Future<void> setRequestHistorySettings({
    required int days,
    required int maxRecords,
  }) async {
    retention = (days, maxRecords);
  }

  @override
  Future<RequestHistoryPage> queryRequestHistory({
    DateTime? from,
    DateTime? to,
    String host = '',
    String process = '',
    String q = '',
    String hostContains = '',
    String processContains = '',
    String status = '',
    String cursor = '',
    int limit = 100,
    bool includeTotal = false,
  }) async {
    cursors.add(cursor);
    countsRequested.add(includeTotal);
    queries.add(q);
    hostFilter = hostContains;
    processFilter = processContains;
    lower = from;
    upper = to;
    if (fail) throw StateError('history unavailable');
    if (pending case final pending?) return pending.future;
    if (q == 'missing') {
      return RequestHistoryPage.fromJson({'items': [], 'total': 0});
    }
    return RequestHistoryPage.fromJson({
      'items': [
        {
          'id': cursor.isEmpty ? 'first' : 'second',
          'host': cursor.isEmpty ? 'first.example' : 'second.example',
          'start': DateTime(2026, 11, 29, 9, 30).millisecondsSinceEpoch,
          'end': DateTime(2026, 11, 29, 9, 30, 3).millisecondsSinceEpoch,
          'status': 'closed',
          'rule': 'DomainSuffix',
          'rulePayload': 'example',
          'chains': ['DIRECT'],
        },
        if (cursor.isEmpty)
          {
            'id': 'yesterday',
            'host': 'yesterday.example',
            'start': DateTime(2026, 11, 28, 9, 30).millisecondsSinceEpoch,
            'status': 'interrupted',
          },
      ],
      if (includeTotal) 'total': 204,
      'nextCursor': cursor.isEmpty ? 'next' : '',
    });
  }
}

void main() {
  late _HistoryCore core;
  late ProviderContainer container;

  setUp(() {
    core = _HistoryCore();
    container = ProviderContainer(
      overrides: [
        profilesProvider.overrideWith(TestProfiles.new),
        packageIconSourceProvider.overrideWithValue(null),
        coreHandlerProvider.overrideWithValue(CoreController.scoped(core)),
      ],
    );
    globalState.container = container;
  });

  tearDown(() => container.dispose());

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
        child: TestApp(child: RequestsView(connectionsReader: () async => [])),
      ),
    );
    await tester.pumpAndSettle();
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
      expect(core.cursors, ['']);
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
      expect(core.cursors, ['', 'next', '']);
      expect(core.countsRequested, [true, false, false]);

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
      expect(core.cursors, hasLength(4));
      await tester.enterText(inputs.first, '2026-02-28');
      save();
      await tester.pumpAndSettle();
      expect(core.hostFilter, 'one.example');
      expect(core.processFilter, 'chr');
      expect(core.queries.last, 'chrome');
      expect(core.lower, DateTime(2026, 2, 28));
      expect(core.upper, DateTime(2026, 3));
      expect(core.cursors.last, isEmpty);
      expect(core.countsRequested.last, isTrue);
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
      final slow = core.pending = Completer<RequestHistoryPage>();
      await tester.enterText(field, '百度');
      await tester.pump(const Duration(milliseconds: 400));
      expect(core.queries, ['', '', '百度']);
      expect(core.cursors.last, '');
      expect(core.countsRequested.last, isTrue);
      core.pending = null;
      await tester.enterText(field, 'missing');
      slow.complete(RequestHistoryPage.fromJson({'items': [], 'total': 41}));
      await tester.pump();
      expect(find.textContaining('41'), findsNothing);
      await tester.pump(const Duration(milliseconds: 400));
      await tester.pumpAndSettle();
      expect(find.text('No matching results'), findsOneWidget);
      await tester.tap(find.byTooltip('Clear search'));
      await tester.pumpAndSettle();
      expect(core.queries, ['', '', '百度', 'missing', '']);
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
      final slow = core.pending = Completer<RequestHistoryPage>();
      await tester.enterText(field, 'previous');
      await tester.pump(const Duration(milliseconds: 400));
      await tester.tap(find.text('Connections').first);
      await tester.pumpAndSettle();
      await tester.enterText(field, 'missing');
      await tester.pump(const Duration(milliseconds: 400));
      expect(core.queries, ['', 'previous']);
      core.pending = null;
      await tester.tap(find.text('History'));
      await tester.pump(const Duration(milliseconds: 400));
      await tester.pumpAndSettle();
      expect(core.queries, ['', 'previous', 'missing']);
      slow.complete(RequestHistoryPage.fromJson({'items': [], 'total': 41}));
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
      expect(core.retention, isNull);
      await tester.enterText(inputs.at(0), '90');
      await tester.enterText(inputs.at(1), '0');
      tester.widget<FormPage>(form).onSave();
      await tester.pumpAndSettle();
      expect(core.retention, (90, 0));
      expect(form, findsNothing);
      expect(core.cursors, ['', '']);
    },
  );

  testWidgets(
    'failed pages can be retried and a pending query can outlive the page',
    (tester) async {
      core.fail = true;
      await show(tester);
      expect(find.textContaining('history unavailable'), findsOneWidget);
      core.fail = false;
      core.pending = Completer<RequestHistoryPage>();
      await tester.tap(find.text('Retry'));
      await tester.pump();
      await tester.pumpWidget(const SizedBox.shrink());
      core.pending!.complete(RequestHistoryPage.fromJson({'items': []}));
      await tester.pump();
      expect(tester.takeException(), isNull);
    },
  );
}
