import 'package:drift/drift.dart' show driftRuntimeOptions;
import 'package:fl_clash/core/api/dto.dart';
import 'package:fl_clash/core/service_probe.dart';
import 'package:fl_clash/database/env_audit.dart';
import 'package:fl_clash/database/env_audit_recorder.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/providers/core.dart';
import 'package:fl_clash/providers/env_inspector.dart';
import 'package:fl_clash/views/env_inspector.dart';
import 'package:fl_clash/views/navigation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mocktail/mocktail.dart';

import '../helpers/core_mocks.dart';
import '../helpers/test_app.dart';

void main() {
  setUpAll(() {
    driftRuntimeOptions.dontWarnAboutMultipleDatabases = true;
  });

  test('Environment Inspector is pinned in desktop navigation', () {
    final items = Navigation().getItems();
    final item = items.firstWhere((e) => e.label == PageLabel.envInspector);
    expect(item.modes, contains(NavigationItemMode.desktop));
    expect(item.modes, contains(NavigationItemMode.more));
  });

  testWidgets('renders overview, watchlist, leaks, and exit trail tabs', (
    tester,
  ) async {
    final db = EnvAuditDatabase.memory();
    final recorder = EnvAuditRecorder(db);
    addTearDown(() async {
      recorder.dispose();
      await db.close();
    });

    await db.recordEvents([
      EnvAuditEvent(
        dedupeKey: 'direct:claude:claude.ai:chrome.exe',
        kind: EnvLeakKind.sensitiveDirect,
        severity: EnvSeverity.high,
        familyId: 'claude',
        host: 'claude.ai',
        process: 'chrome.exe',
        outbound: 'DIRECT',
        createdAt: DateTime.utc(2026, 12, 18, 12, 0),
      ),
    ]);
    await db.recordExitSnapshot(
      EnvExitSnapshot(
        target: 'claude',
        node: 'US-01',
        ip: '203.0.113.10',
        country: 'US',
        status: 'available',
        checkedAt: DateTime.utc(2026, 12, 18, 12, 5),
      ),
    );

    const stamp = RouteStampDto(epoch: 1, version: 1);
    final mocks = coreMocks();
    when(
      () => mocks.api.outboundIp(
        any(),
        any(),
        timeout: any(named: 'timeout'),
        guard: any(named: 'guard'),
      ),
    ).thenAnswer((invocation) async {
      final proxy = invocation.positionalArguments[0] as String;
      final urls = invocation.positionalArguments[1] as List<String>;
      if (proxy == directOutbound) {
        return const OutboundIp(
          url: 'https://myip.ipip.net/json',
          body: '{"ret":"ok","data":{"ip":"114.1.1.1","location":["中国","北京"]}}',
          chains: ['DIRECT'],
          delay: 18,
          stamp: stamp,
        );
      }
      if (urls.any((url) => url.contains('edns.ip-api.com'))) {
        return const OutboundIp(
          url: 'https://test.edns.ip-api.com/json',
          body:
              '{"dns":{"ip":"172.71.0.1","geo":"United States - Cloudflare"}}',
          chains: ['US-01'],
          delay: 42,
          stamp: stamp,
        );
      }
      if (urls.any((url) => url.contains('v6.ident.me'))) {
        return const OutboundIp(
          url: '',
          body: '',
          delay: 0,
          chains: [],
          error: 'timeout',
          stamp: stamp,
        );
      }
      return const OutboundIp(
        url: 'https://www.cloudflare.com/cdn-cgi/trace',
        body: 'ip=203.0.113.10\nloc=US\n',
        chains: ['US-01'],
        delay: 120,
        stamp: stamp,
      );
    });
    when(
      () => mocks.api.checkServices(
        any(),
        any(),
        timeout: any(named: 'timeout'),
        guard: any(named: 'guard'),
      ),
    ).thenAnswer(
      (_) async => const [
        ServiceItem(
          name: 'claude',
          status: 'available',
          region: 'US',
          ip: '203.0.113.10',
          delay: 110,
          chains: ['US-01'],
          checkedAt: 1766059500000,
          stamp: stamp,
        ),
        ServiceItem(
          name: 'chatgpt',
          status: 'available',
          region: 'US',
          ip: '203.0.113.10',
          delay: 115,
          chains: ['US-01'],
          checkedAt: 1766059500000,
          stamp: stamp,
        ),
      ],
    );

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          envAuditRecorderProvider.overrideWithValue(recorder),
          coreHandlerProvider.overrideWithValue(mocks.controller),
        ],
        child: const TestApp(child: EnvInspectorView()),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Environment Inspector'), findsOneWidget);
    expect(find.text('Run checkup'), findsOneWidget);
    expect(find.text('AI Leak Guard'), findsOneWidget);

    await tester.tap(find.text('Run checkup'));
    await tester.pumpAndSettle();
    expect(find.text('Exit comparison'), findsOneWidget);
    expect(find.text('Copy AI fix prompt'), findsOneWidget);
    expect(find.text('Copy YAML patch'), findsOneWidget);
    expect(find.text('Copy JS script'), findsOneWidget);
    expect(find.text('Shell proxy variables'), findsOneWidget);
    expect(find.textContaining('114.1.1.1'), findsOneWidget);
    expect(find.textContaining('172.71.0.1'), findsOneWidget);

    await tester.tap(find.text('Watchlist'));
    await tester.pumpAndSettle();
    expect(find.text('Claude'), findsOneWidget);
    expect(find.text('OpenAI'), findsOneWidget);
    expect(find.text('Gemini'), findsOneWidget);
    expect(find.text('AI Flags'), findsOneWidget);
    expect(find.text('Muse'), findsOneWidget);
    expect(find.text('Meta'), findsOneWidget);
    expect(find.text('Google'), findsOneWidget);
    expect(find.text('X'), findsOneWidget);
    expect(find.text('GitHub'), findsOneWidget);

    await tester.tap(find.text('Leak Log'));
    await tester.pumpAndSettle();
    expect(find.text('claude.ai'), findsOneWidget);
    await tester.tap(find.text('claude.ai'));
    await tester.pumpAndSettle();
    expect(find.text('Audit event detail'), findsOneWidget);
    Navigator.of(tester.element(find.text('Audit event detail'))).pop();
    await tester.pumpAndSettle();

    await tester.tap(find.text('Exit Trail'));
    await tester.pumpAndSettle();
    expect(find.text('203.0.113.10'), findsWidgets);
  });
}
