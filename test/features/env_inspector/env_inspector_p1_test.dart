import 'dart:io';

import 'package:drift/drift.dart' show driftRuntimeOptions;
import 'package:fl_clash/core/api/core_api.dart';
import 'package:fl_clash/core/api/dto.dart';
import 'package:fl_clash/core/service_probe.dart';
import 'package:fl_clash/database/env_audit.dart';
import 'package:fl_clash/database/env_audit_recorder.dart';
import 'package:fl_clash/features/env_inspector/env_inspector.dart';
import 'package:fl_clash/l10n/l10n_en.dart';
import 'package:fl_clash/models/models.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;

void main() {
  setUpAll(() {
    driftRuntimeOptions.dontWarnAboutMultipleDatabases = true;
  });

  group('P1 desktop probes', () {
    test('parses Claude settings proxy safely without exposing secrets', () {
      const json = '''
{
  "env": {
    "ANTHROPIC_API_KEY": "sk-ant-secret-value",
    "HTTPS_PROXY": "http://user:pass@127.0.0.1:17890",
    "HTTP_PROXY": "http://127.0.0.1:17890"
  }
}
''';
      final parsed = parseClaudeSettingsProxy(json);
      expect(parsed, isNotNull);
      expect(parsed!.envKey, 'HTTPS_PROXY');
      expect(parsed.scheme, 'http');
      expect(parsed.host, '127.0.0.1');
      expect(parsed.port, 17890);
      expect(parsed.isLoopback, isTrue);

      expect(parseClaudeSettingsProxy('{}'), isNull);
      expect(parseClaudeSettingsProxy('not json'), isNull);
    });

    test(
      'probes Claude loopback port health and untrusted subscription',
      () async {
        final dir = Directory.systemTemp.createTempSync('env_claude_proxy_');
        addTearDown(() => dir.deleteSync(recursive: true));
        final settings = File(p.join(dir.path, 'settings.json'))
          ..writeAsStringSync(
            '{"env":{"HTTPS_PROXY":"http://127.0.0.1:17890"}}',
          );

        final unreachable = await probeClaudeSettingsProxy(
          settingsPath: settings.path,
          subscriptionUntrusted: true,
          canConnect: (_, _) async => false,
        );
        expect(unreachable.status, EnvClaudeProxyStatus.unreachable);
        expect(unreachable.endpoint, '127.0.0.1:17890');
        expect(unreachable.subscriptionUntrusted, isTrue);

        final listening = await probeClaudeSettingsProxy(
          settingsPath: settings.path,
          subscriptionUntrusted: false,
          canConnect: (_, _) async => true,
        );
        expect(listening.status, EnvClaudeProxyStatus.listening);

        final findingsFail = evaluateEnvironmentFindings(
          config: const PatchClashConfig(),
          isDesktop: true,
          hostContext: const EnvHostContext(
            localeTag: 'en-US',
            timeZoneName: 'PST',
            utcOffsetHours: -8,
          ),
          auditStats: const EnvAuditStats(),
          autoGroupWarnings: const {},
          desktopProbes: EnvDesktopProbeBundle(claudeProxy: unreachable),
        );
        final portFinding = findingsFail.firstWhere(
          (f) => f.code == EnvFindingCode.claudeProxyPortUnreachable,
        );
        expect(portFinding.severity, EnvSeverity.high);
        expect(portFinding.detail, contains('127.0.0.1:17890'));
        expect(portFinding.detail, contains('untrusted subscription'));

        final findingsOk = evaluateEnvironmentFindings(
          config: const PatchClashConfig(),
          isDesktop: true,
          hostContext: const EnvHostContext(
            localeTag: 'en-US',
            timeZoneName: 'PST',
            utcOffsetHours: -8,
          ),
          auditStats: const EnvAuditStats(),
          autoGroupWarnings: const {},
          desktopProbes: EnvDesktopProbeBundle(claudeProxy: listening),
        );
        expect(
          findingsOk.map((f) => f.code),
          isNot(contains(EnvFindingCode.claudeProxyPortUnreachable)),
        );
      },
    );

    test('parses Anthropic API HTTP responses and WSL 2 .wslconfig', () async {
      final ok = parseAnthropicApiResponse(
        statusCode: 404,
        cfRay: 'a6d354778da13288-LAX',
        delayMs: 145,
        via: '127.0.0.1:17890',
      );
      expect(ok.ok, isTrue);
      expect(ok.cfPop, 'LAX');

      final blocked = parseAnthropicApiResponse(
        statusCode: 403,
        cfRay: 'abc-HKG',
        delayMs: 90,
        via: 'TUN/host',
      );
      expect(blocked.status, EnvApiEndpointStatus.blocked);

      expect(
        parseWslConfigMirrored('[wsl2]\n# comment\nnetworkingMode = mirrored'),
        isTrue,
      );
      expect(
        parseWslConfigMirrored('[wsl2]\nnetworkingMode=nat\nmemory=8GB'),
        isFalse,
      );

      final dir = Directory.systemTemp.createTempSync('env_wsl_check_');
      addTearDown(() => dir.deleteSync(recursive: true));
      final unmirrored = await probeWindowsWsl(
        userHome: dir.path,
        countDistros: () async => 1,
      );
      expect(unmirrored.installed, isTrue);
      expect(unmirrored.needsMirroredMode, isTrue);

      File(
        p.join(dir.path, '.wslconfig'),
      ).writeAsStringSync('[wsl2]\nnetworkingMode=mirrored\n');
      final mirrored = await probeWindowsWsl(
        userHome: dir.path,
        countDistros: () async => 1,
      );
      expect(mirrored.installed, isTrue);
      expect(mirrored.needsMirroredMode, isFalse);

      final findings = evaluateEnvironmentFindings(
        config: const PatchClashConfig(),
        isDesktop: true,
        hostContext: const EnvHostContext(
          localeTag: 'en-US',
          timeZoneName: 'PST',
          utcOffsetHours: -8,
        ),
        auditStats: const EnvAuditStats(),
        autoGroupWarnings: const {},
        desktopProbes: EnvDesktopProbeBundle(
          anthropicApi: blocked,
          wsl: unmirrored,
        ),
      );
      final codes = findings.map((f) => f.code).toSet();
      expect(codes, contains(EnvFindingCode.anthropicApiUnreachable));
      expect(codes, contains(EnvFindingCode.wslNotMirrored));
    });
  });

  group('P1 AI-only leak guard', () {
    test('alerts and optionally closes only core AI direct leaks', () {
      final guard = EnvAiGuardController(cooldown: const Duration(seconds: 15));
      final base = DateTime.utc(2026, 12, 20, 12, 0, 0);

      final nonAiDirect = EnvLiveLeakAlert(
        connectionId: 10,
        isCoreAi: false,
        event: EnvAuditEvent(
          dedupeKey: 'direct:github:github.com:',
          kind: EnvLeakKind.sensitiveDirect,
          severity: EnvSeverity.high,
          familyId: 'github',
          host: 'github.com',
          outbound: 'DIRECT',
          createdAt: base,
        ),
      );
      final aiDirect = EnvLiveLeakAlert(
        connectionId: 42,
        isCoreAi: true,
        event: EnvAuditEvent(
          dedupeKey: 'direct:claude:api.anthropic.com:',
          kind: EnvLeakKind.sensitiveDirect,
          severity: EnvSeverity.high,
          familyId: 'claude',
          host: 'api.anthropic.com',
          outbound: 'DIRECT',
          createdAt: base,
        ),
      );
      final aiDrift = EnvLiveLeakAlert(
        connectionId: 43,
        isCoreAi: true,
        event: EnvAuditEvent(
          dedupeKey: 'drift:openai:chatgpt.com:US-2',
          kind: EnvLeakKind.sensitiveExitDrift,
          severity: EnvSeverity.medium,
          familyId: 'openai',
          host: 'chatgpt.com',
          outbound: 'US-2',
          createdAt: base,
        ),
      );

      final alertOnly = guard.evaluate(
        [nonAiDirect, aiDirect, aiDrift],
        settings: const EnvGuardSettings(
          alertEnabled: true,
          autoCloseLeakingAi: false,
        ),
        now: base,
      );
      expect(alertOnly.closeConnectionIds, isEmpty);
      expect(alertOnly.bannerAlerts, hasLength(2));

      final autoCloseWithinCooldown = guard.evaluate(
        [nonAiDirect, aiDirect, aiDrift],
        settings: const EnvGuardSettings(
          alertEnabled: true,
          autoCloseLeakingAi: true,
        ),
        now: base.add(const Duration(seconds: 5)),
      );
      expect(autoCloseWithinCooldown.closeConnectionIds, [42]);
      expect(autoCloseWithinCooldown.bannerAlerts, isEmpty);

      final afterCooldown = guard.evaluate(
        [aiDirect],
        settings: const EnvGuardSettings(
          alertEnabled: true,
          autoCloseLeakingAi: true,
        ),
        now: base.add(const Duration(seconds: 20)),
      );
      expect(afterCooldown.closeConnectionIds, [42]);
      expect(afterCooldown.bannerAlerts, hasLength(1));
    });

    test(
      'recorder emits live alerts only on ConnectionsChanged deltas',
      () async {
        final db = EnvAuditDatabase.memory();
        final recorder = EnvAuditRecorder(db);
        addTearDown(() async {
          await recorder.flush();
          recorder.dispose();
          await db.close();
        });
        final nowMs = DateTime.utc(2026, 12, 20, 12, 0).millisecondsSinceEpoch;
        final leakConn = ConnectionInfo(
          id: 77,
          start: nowMs,
          network: 'tcp',
          sourceIp: '198.18.0.1',
          sourcePort: 50001,
          destinationIp: '160.79.104.10',
          destinationPort: 443,
          host: 'api.anthropic.com',
          inboundType: 'tun',
          process: 'claude.exe',
          chains: const ['DIRECT'],
          rule: 'MATCH',
          rulePayload: '',
          upload: 0,
          download: 0,
        );

        final resetAlerts = recorder.applyConnections(
          ConnectionsReset(ConnectionSnapshot([leakConn])),
        );
        expect(resetAlerts, isEmpty);

        final liveAlerts = recorder.applyConnections(
          ConnectionsChanged(
            ConnectionDelta(
              opened: [leakConn],
              closed: const [],
              counters: const [],
              ended: const [],
            ),
          ),
        );
        expect(liveAlerts, hasLength(1));
        expect(liveAlerts.single.connectionId, 77);
        expect(liveAlerts.single.isCoreAi, isTrue);
      },
    );
  });

  group('P1 hardening snippets and prompt export', () {
    test('builds targeted YAML and v0.9.7-safe JS script snippets', () {
      final report = EnvCheckupReport(
        checkedAt: DateTime.utc(2026, 12, 20, 12, 0),
        grade: EnvGrade.b,
        score: 80,
        serviceChecks: const {
          ServiceTarget.claude: ServiceCheck(
            ServiceProbeStatus.available,
            region: 'US',
            chains: ['Pasadena', 'AI-Residential'],
          ),
        },
        hostContext: const EnvHostContext(
          localeTag: 'zh-CN',
          timeZoneName: 'PST',
          utcOffsetHours: -8,
        ),
        ruleAudit: const EnvRuleAudit(
          hasRules: true,
          source: EnvRuleAuditSource.profileYaml,
          quicBlocked: false,
          wechatMainProcessDirect: true,
          domesticDoh3Upstreams: ['h3://223.5.5.5/dns-query'],
        ),
        desktopProbes: const EnvDesktopProbeBundle(
          anthropicApi: EnvApiProbeReading(
            status: EnvApiEndpointStatus.ok,
            statusCode: 404,
            delayMs: 120,
            cfPop: 'LAX',
            via: '127.0.0.1:17890',
          ),
          claudeProxy: EnvClaudeProxyCheck(
            status: EnvClaudeProxyStatus.listening,
            envKey: 'HTTPS_PROXY',
            host: '127.0.0.1',
            port: 17890,
            scheme: 'http',
          ),
          wsl: EnvWslCheck(installed: true, mirrored: false, distroCount: 1),
        ),
      );

      final observations = <String, FamilyObservation>{
        'github': FamilyObservation(
          familyId: 'github',
          lastExit: 'NodeA',
          lastChains: const ['NodeA', 'General-Proxy'],
          lastSeen: DateTime.utc(2026, 12, 20, 12, 0),
          recentHosts: const {'github.com', 'raw.githubusercontent.com'},
          recentExits: const {'NodeA', 'NodeB'},
        ),
      };
      final leaks = [
        EnvAuditEvent(
          dedupeKey: 'direct:google:optimizationguide-pa.googleapis.com:',
          kind: EnvLeakKind.sensitiveDirect,
          severity: EnvSeverity.high,
          familyId: 'google',
          host: 'optimizationguide-pa.googleapis.com',
          outbound: 'DIRECT',
          createdAt: DateTime.utc(2026, 12, 20, 11, 0),
        ),
      ];

      final snippets = EnvHardeningSnippets.build(
        report: report,
        observations: observations,
        recentLeaks: leaks,
      );
      expect(snippets.aiGroupName, 'AI-Residential');
      expect(snippets.proxyGroupName, 'General-Proxy');
      expect(snippets.driftedFamilies, contains('github'));
      expect(
        snippets.directLeakHosts,
        contains('optimizationguide-pa.googleapis.com'),
      );

      expect(
        snippets.yaml,
        contains('AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'),
      );
      expect(
        snippets.yaml,
        contains('DOMAIN,optimizationguide-pa.googleapis.com,AI-Residential'),
      );
      expect(snippets.yaml, contains('DOMAIN-SUFFIX,clau.de,AI-Residential'));
      expect(snippets.yaml, contains('DOMAIN-SUFFIX,github.com,General-Proxy'));
      expect(snippets.yaml, contains('PROCESS-NAME,WeChatAppEx.exe,DIRECT'));
      expect(snippets.yaml, contains('https://223.5.5.5/dns-query'));
      expect(snippets.yaml, contains('networkingMode=mirrored'));

      expect(snippets.script, contains("const AI_GROUP = 'AI-Residential';"));
      expect(snippets.script, contains("listen: '127.0.0.1'"));
      expect(snippets.script, contains('port: 17890'));
      expect(snippets.script, isNot(contains('existingListeners')));

      final prompt = EnvPromptExporter.build(
        l: AppLocalizationsEn(),
        report: report,
        config: const PatchClashConfig(),
        isDesktop: true,
        recentLeaks: leaks,
      );
      expect(
        prompt,
        contains('Anthropic API (api.anthropic.com): ok, HTTP 404, LAX'),
      );
      expect(
        prompt,
        contains(
          'Claude settings proxy (HTTPS_PROXY): listening (127.0.0.1:17890)',
        ),
      );
      expect(prompt, contains('Windows WSL 2: NAT (not mirrored)'));
    });
  });
}
