import 'package:fl_clash/core/service_probe.dart';
import 'package:fl_clash/database/env_audit.dart';
import 'package:fl_clash/database/env_audit_recorder.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/features/env_inspector/env_inspector.dart';
import 'package:fl_clash/l10n/l10n_en.dart';
import 'package:fl_clash/models/models.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('env watch families', () {
    test('matches all requested families with Gemini before Google', () {
      expect(matchWatchedFamilyId('claude.ai'), 'claude');
      expect(matchWatchedFamilyId('clau.de'), 'claude');
      expect(matchWatchedFamilyId('api.anthropic.com'), 'claude');
      expect(matchWatchedFamilyId('chatgpt.com'), 'openai');
      expect(matchWatchedFamilyId('api.openai.com'), 'openai');
      expect(matchWatchedFamilyId('gemini.google.com'), 'gemini');
      expect(matchWatchedFamilyId('antigravity.google'), 'gemini');
      expect(matchWatchedFamilyId('cloudcode-pa.googleapis.com'), 'gemini');
      expect(
        matchWatchedFamilyId('generativelanguage.googleapis.com'),
        'gemini',
      );
      expect(matchWatchedFamilyId('events.statsigapi.net'), 'ai_flags');
      expect(matchWatchedFamilyId('featuregates.org'), 'ai_flags');
      expect(isGoogleAuthHost('accounts.google.com'), isTrue);
      expect(isGoogleAuthHost('oauth2.googleapis.com'), isTrue);
      expect(isGoogleAuthHost('www.google.com'), isFalse);
      expect(matchWatchedFamilyId('muse.ai'), 'muse');
      expect(matchWatchedFamilyId('musescore.com'), 'muse');
      expect(matchWatchedFamilyId('www.instagram.com'), 'meta');
      expect(matchWatchedFamilyId('graph.facebook.com'), 'meta');
      expect(matchWatchedFamilyId('www.threads.net'), 'meta');
      expect(matchWatchedFamilyId('www.google.com'), 'google');
      expect(matchWatchedFamilyId('www.youtube.com'), 'google');
      expect(matchWatchedFamilyId('api.x.com'), 'x');
      expect(matchWatchedFamilyId('grok.com'), 'x');
      expect(matchWatchedFamilyId('api.github.com'), 'github');
      expect(matchWatchedFamilyId('example.cn'), isNull);
    });

    test('matches custom domains before built-in families', () {
      expect(
        matchWatchedFamilyId(
          'app.custom-ai.dev',
          customDomains: const ['custom-ai.dev'],
        ),
        envWatchCustomFamilyId,
      );
    });
  });

  group('passive leak rules', () {
    final ts = DateTime.utc(2026, 12, 18, 12, 0);

    test('detects sensitive direct leak and ignores REJECT', () {
      final leaked = evaluateConnectionLeak(
        EnvConnectionRecord(
          host: 'claude.ai',
          destinationIp: '160.79.104.10',
          destinationPort: '443',
          network: 'tcp',
          process: 'chrome.exe',
          rule: 'MATCH',
          chains: const ['DIRECT'],
          timestamp: ts,
        ),
      );
      expect(leaked, hasLength(1));
      expect(leaked.single.kind, EnvLeakKind.sensitiveDirect);
      expect(leaked.single.severity, EnvSeverity.high);
      expect(leaked.single.familyId, 'claude');

      final rejected = evaluateConnectionLeak(
        EnvConnectionRecord(
          host: 'claude.ai',
          destinationIp: '160.79.104.10',
          destinationPort: '443',
          network: 'tcp',
          process: 'chrome.exe',
          rule: 'DOMAIN',
          chains: const ['REJECT'],
          timestamp: ts,
        ),
      );
      expect(rejected, isEmpty);
    });

    test('flags sentry.io direct leak only for AI processes', () {
      final claudeSentry = evaluateConnectionLeak(
        EnvConnectionRecord(
          host: 'o1158394.ingest.sentry.io',
          destinationIp: '34.120.195.249',
          destinationPort: '443',
          network: 'tcp',
          process: 'claude.exe',
          rule: 'MATCH',
          chains: const ['DIRECT'],
          timestamp: ts,
        ),
      );
      expect(claudeSentry, hasLength(1));
      expect(claudeSentry.single.kind, EnvLeakKind.sensitiveDirect);
      expect(claudeSentry.single.familyId, 'claude');

      final domesticSentry = evaluateConnectionLeak(
        EnvConnectionRecord(
          host: 'o999.ingest.sentry.io',
          destinationIp: '34.120.195.249',
          destinationPort: '443',
          network: 'tcp',
          process: 'dingtalk.exe',
          rule: 'MATCH',
          chains: const ['DIRECT'],
          timestamp: ts,
        ),
      );
      expect(domesticSentry, isEmpty);
    });

    test('detects exit drift for watched family', () {
      final events = evaluateConnectionLeak(
        EnvConnectionRecord(
          host: 'api.anthropic.com',
          destinationIp: '160.79.104.10',
          destinationPort: '443',
          network: 'tcp',
          process: 'code.exe',
          rule: 'DOMAIN-SUFFIX',
          chains: const ['JP-02', 'AI'],
          timestamp: ts,
        ),
        previousFamilyExit: 'US-01',
      );
      expect(events, hasLength(1));
      expect(events.single.kind, EnvLeakKind.sensitiveExitDrift);
      expect(events.single.detail, 'US-01 -> JP-02');
    });

    test('detects direct STUN and DoT/DoH bypass with process attribution', () {
      final stun = evaluateConnectionLeak(
        EnvConnectionRecord(
          host: 'stun.l.google.com',
          destinationIp: '74.125.250.129',
          destinationPort: '19302',
          network: 'udp',
          process: 'chrome.exe',
          rule: 'MATCH',
          chains: const ['DIRECT'],
          timestamp: ts,
        ),
      );
      expect(stun.any((e) => e.kind == EnvLeakKind.stunDirect), isTrue);

      final doh = evaluateConnectionLeak(
        EnvConnectionRecord(
          host: 'cloudflare-dns.com',
          destinationIp: '1.1.1.1',
          destinationPort: '443',
          network: 'tcp',
          process: 'msedge.exe',
          rule: 'MATCH',
          chains: const ['US-01'],
          timestamp: ts,
        ),
      );
      expect(doh.any((e) => e.kind == EnvLeakKind.dnsBypass), isTrue);
    });

    test('detects domestic DNS leak for watched domain only', () {
      final leak = evaluateDnsLeak(
        DnsQuery(
          domain: 'claude.ai',
          type: 'A',
          upstream: 'https://doh.pub/dns-query',
          answers: const ['160.79.104.10'],
          rcode: 'NOERROR',
          time: ts,
        ),
      );
      expect(leak, isNotNull);
      expect(leak!.kind, EnvLeakKind.dnsDomesticLeak);
      expect(leak.familyId, 'claude');

      final safeForeign = evaluateDnsLeak(
        DnsQuery(
          domain: 'claude.ai',
          type: 'A',
          upstream: 'https://1.1.1.1/dns-query',
          answers: const ['160.79.104.10'],
          rcode: 'NOERROR',
          time: ts,
        ),
      );
      expect(safeForeign, isNull);

      final safeDomestic = evaluateDnsLeak(
        DnsQuery(
          domain: 'www.baidu.com',
          type: 'A',
          upstream: '223.5.5.5:53',
          answers: const ['110.242.68.66'],
          rcode: 'NOERROR',
          time: ts,
        ),
      );
      expect(safeDomestic, isNull);
    });
  });

  group('checkup evaluation and parsers', () {
    test('flags restricted AI region, auto groups, DNS mismatch, and MITM', () {
      final groups = [
        const Group(name: 'AI-Auto', type: GroupType.URLTest, all: []),
        const Group(name: 'Manual', type: GroupType.Selector, all: []),
      ];
      final checks = {
        ServiceTarget.claude: const ServiceCheck(
          ServiceProbeStatus.unsupportedRegion,
          region: 'HK',
          ip: '1.2.3.4',
          chains: ['HK-01', 'AI-Auto'],
        ),
        ServiceTarget.chatgpt: const ServiceCheck(
          ServiceProbeStatus.available,
          region: 'US',
          ip: '5.6.7.8',
          chains: ['US-01', 'Manual'],
        ),
      };
      final autoGroups = detectAutoSwitchingGroups(
        groups: groups,
        serviceChecks: checks,
        observations: const <String, FamilyObservation>{},
      );
      expect(autoGroups['claude'], 'AI-Auto');
      expect(autoGroups.containsKey('openai'), isFalse);

      final findings = evaluateEnvironmentFindings(
        config: const PatchClashConfig(
          mitm: Mitm(enable: true, hostname: ['claude.ai']),
          tun: Tun(enable: true),
        ),
        isDesktop: true,
        hostContext: const EnvHostContext(
          localeTag: 'zh-CN',
          timeZoneName: 'CST',
          utcOffsetHours: 8,
        ),
        auditStats: const EnvAuditStats(total: 2, highCount: 1),
        autoGroupWarnings: autoGroups,
        directExit: const EnvExitReading(
          id: 'direct',
          ip: '114.1.1.1',
          country: 'CN',
        ),
        proxyExit: const EnvExitReading(
          id: 'proxy',
          ip: '5.6.7.8',
          country: 'US',
          node: 'US-01',
        ),
        ipv6Exit: const EnvExitReading(
          id: 'ipv6',
          ip: '240e::1',
          country: 'CN',
          node: 'DIRECT',
        ),
        edns: const EnvEdnsReading(
          ip: '223.5.5.5',
          geo: 'China - AliDNS',
          country: 'CN',
        ),
        serviceChecks: checks,
      );

      final codes = findings.map((f) => f.code).toSet();
      expect(codes, contains(EnvFindingCode.restrictedAiRegion));
      expect(codes, contains(EnvFindingCode.splitAiExit));
      expect(codes, contains(EnvFindingCode.autoSwitchingGroup));
      expect(codes, contains(EnvFindingCode.dnsLeakCountryMismatch));
      expect(codes, contains(EnvFindingCode.ipv6DirectLeak));
      expect(codes, contains(EnvFindingCode.mitmOnSensitiveHost));
      expect(codes, contains(EnvFindingCode.recentHighLeaks));

      final graded = computeEnvGrade(findings);
      expect(graded.grade, EnvGrade.f);
    });

    test('parses ipip direct, ipv6, and edns payloads', () {
      final direct = parseDirectExitResult(
        const OutboundIpResult(
          url: 'https://myip.ipip.net/json',
          body: '{"ret":"ok","data":{"ip":"1.2.3.4","location":["中国","上海"]}}',
          chains: ['DIRECT'],
          delay: 25,
        ),
      );
      expect(direct.ok, isTrue);
      expect(direct.ip, '1.2.3.4');
      expect(direct.country, 'CN');

      final v6 = parseIpv6ExitResult(
        const OutboundIpResult(
          url: 'https://v6.ident.me/json',
          body: '{"ip":"2001:db8::1","cc":"US"}',
          chains: ['US-01'],
        ),
      );
      expect(v6.ok, isTrue);
      expect(v6.country, 'US');

      final edns = parseEdnsResult(
        const OutboundIpResult(
          url: 'https://abc.edns.ip-api.com/json',
          body:
              '{"dns":{"ip":"172.71.0.1","geo":"United States - Cloudflare"}}',
        ),
      );
      expect(edns.ok, isTrue);
      expect(edns.country, 'US');
    });

    test(
      'audits YAML rules, domestic DoH3, proxy env, and Google auth split',
      () {
        const yaml = '''
dns:
  nameserver:
    - h3://223.5.5.5/dns-query?token=secret
    - https://1.1.1.1/dns-query
rules:
  - PROCESS-NAME,WeChat.exe,DIRECT
  - GEOIP,LAN,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,DIRECT
''';
        final audit = EnvRuleAudit.fromConfigYaml(yaml);
        expect(audit.hasRules, isTrue);
        expect(audit.source, EnvRuleAuditSource.profileYaml);
        expect(audit.matchIsDirect, isTrue);
        expect(audit.desktopGeoipCnMissingNoResolve, isTrue);
        expect(audit.lanMissingNoResolve, isTrue);
        expect(audit.wechatMainProcessDirect, isTrue);
        expect(audit.quicBlocked, isFalse);
        expect(audit.domesticDoh3Upstreams, hasLength(1));

        final safeAudit = EnvRuleAudit.fromRuleLines(const [
          'AND,((NETWORK,UDP),(DST-PORT,443)),REJECT',
          'PROCESS-NAME,WeChatAppEx.exe,DIRECT',
          'GEOIP,LAN,DIRECT,no-resolve',
          'GEOIP,CN,DIRECT,no-resolve',
          'MATCH,Proxy',
        ]);
        expect(safeAudit.matchIsDirect, isFalse);
        expect(safeAudit.desktopGeoipCnMissingNoResolve, isFalse);
        expect(safeAudit.lanMissingNoResolve, isFalse);
        expect(safeAudit.wechatMainProcessDirect, isFalse);
        expect(safeAudit.quicBlocked, isTrue);

        final envVars = detectProxyEnvVars(const {
          'http_proxy': 'http://127.0.0.1:7890',
          'HTTPS_PROXY': 'http://user:pass@127.0.0.1:7890',
          'ALL_PROXY': '   ',
        });
        expect(envVars, ['HTTP_PROXY', 'HTTPS_PROXY']);

        final findings = evaluateEnvironmentFindings(
          config: const PatchClashConfig(tun: Tun(enable: true)),
          isDesktop: true,
          hostContext: EnvHostContext(
            localeTag: 'zh-CN',
            timeZoneName: 'CST',
            utcOffsetHours: 8,
            proxyEnvVars: envVars,
            systemProxyEnabled: true,
          ),
          auditStats: const EnvAuditStats(),
          autoGroupWarnings: const {},
          serviceChecks: const {
            ServiceTarget.gemini: ServiceCheck(
              ServiceProbeStatus.available,
              region: 'US',
              ip: '203.0.113.10',
              chains: ['US-AI'],
            ),
            ServiceTarget.google: ServiceCheck(
              ServiceProbeStatus.available,
              region: 'HK',
              ip: '198.51.100.20',
              chains: ['HK-01'],
            ),
          },
          ruleAudit: audit,
          googleAuthExit: 'HK-01',
        );
        final codes = findings.map((f) => f.code).toSet();
        expect(codes, contains(EnvFindingCode.googleAuthAiSplit));
        expect(codes, contains(EnvFindingCode.shellProxyEnvSet));
        expect(codes, contains(EnvFindingCode.tunSystemProxyOverlap));
        expect(codes, contains(EnvFindingCode.dnsDomesticDoh3));
        expect(codes, contains(EnvFindingCode.matchDirectFallback));
        expect(codes, contains(EnvFindingCode.desktopGeoipCnResolving));
        expect(codes, contains(EnvFindingCode.lanRuleMissingNoResolve));
        expect(codes, contains(EnvFindingCode.wechatMainProcessDirect));
        expect(codes, contains(EnvFindingCode.quicNotBlocked));

        final doh3Finding = findings.firstWhere(
          (f) => f.code == EnvFindingCode.dnsDomesticDoh3,
        );
        expect(doh3Finding.detail, isNot(contains('secret')));
        expect(doh3Finding.detail, contains('/dns-query'));

        final cleanResidential = evaluateEnvironmentFindings(
          config: const PatchClashConfig(tun: Tun(enable: true)),
          isDesktop: true,
          hostContext: const EnvHostContext(
            localeTag: 'zh-CN',
            timeZoneName: 'PST',
            utcOffsetHours: -8,
            systemProxyEnabled: true,
          ),
          auditStats: const EnvAuditStats(total: 1, highCount: 1),
          autoGroupWarnings: const {},
          proxyExit: const EnvExitReading(
            id: 'proxy',
            ip: '203.0.113.10',
            country: 'US',
            node: 'US-01',
          ),
          ruleAudit: const EnvRuleAudit(
            hasRules: true,
            source: EnvRuleAuditSource.profileYaml,
          ),
        );
        final localeFinding = cleanResidential.firstWhere(
          (f) => f.code == EnvFindingCode.localeTimezoneMismatch,
        );
        expect(localeFinding.detail, contains('matches US'));
        final graded = computeEnvGrade(cleanResidential);
        expect(graded.grade, EnvGrade.b);
        expect(graded.score, 80);
      },
    );

    test(
      'exports desensitized AI hardening prompt without local IP or secrets',
      () {
        final report = EnvCheckupReport(
          checkedAt: DateTime.utc(2026, 12, 20, 12, 0),
          grade: EnvGrade.b,
          score: 80,
          directExit: const EnvExitReading(
            id: 'direct',
            ip: '114.242.199.88',
            country: 'CN',
          ),
          proxyExit: const EnvExitReading(
            id: 'proxy',
            ip: '203.0.113.10',
            country: 'US',
            node: 'US-01',
          ),
          ipv6Exit: const EnvExitReading(
            id: 'ipv6',
            ip: '2001:db8::1',
            country: 'US',
            node: 'US-01',
          ),
          hostContext: const EnvHostContext(
            localeTag: 'zh-CN',
            timeZoneName: 'CST',
            utcOffsetHours: 8,
            proxyEnvVars: ['HTTPS_PROXY'],
            systemProxyEnabled: true,
          ),
          ruleAudit: const EnvRuleAudit(
            hasRules: true,
            source: EnvRuleAuditSource.profileYaml,
          ),
          findings: const [
            EnvFinding(
              code: EnvFindingCode.matchDirectFallback,
              severity: EnvSeverity.high,
              impact: DomesticWorkImpact.none,
            ),
          ],
        );
        final prompt = EnvPromptExporter.build(
          l: AppLocalizationsEn(),
          report: report,
          config: const PatchClashConfig(
            dns: Dns(
              nameserver: [
                'https://1.1.1.1/dns-query',
                'https://dns.example.test/secret-token-path',
              ],
            ),
          ),
          isDesktop: true,
          recentLeaks: [
            EnvAuditEvent(
              dedupeKey: 'direct:ai_flags:statsigapi.net:claude.exe',
              kind: EnvLeakKind.sensitiveDirect,
              severity: EnvSeverity.high,
              familyId: 'ai_flags',
              host: 'statsigapi.net',
              outbound: 'DIRECT',
              hitCount: 3,
              createdAt: DateTime.utc(2026, 12, 20, 10, 0),
              lastSeenAt: DateTime.utc(2026, 12, 20, 10, 0),
            ),
            EnvAuditEvent(
              dedupeKey: 'drift:github:github.com:ProxyA',
              kind: EnvLeakKind.sensitiveExitDrift,
              severity: EnvSeverity.medium,
              familyId: 'github',
              host: 'github.com',
              outbound: 'SecretNodeA',
              createdAt: DateTime.utc(2026, 12, 19, 12, 0),
              lastSeenAt: DateTime.utc(2026, 12, 19, 12, 0),
            ),
            EnvAuditEvent(
              dedupeKey: 'drift:github:raw.githubusercontent.com:ProxyB',
              kind: EnvLeakKind.sensitiveExitDrift,
              severity: EnvSeverity.medium,
              familyId: 'github',
              host: 'raw.githubusercontent.com',
              outbound: 'SecretNodeB',
              createdAt: DateTime.utc(2026, 12, 20, 11, 30),
              lastSeenAt: DateTime.utc(2026, 12, 20, 11, 30),
            ),
          ],
        );
        expect(prompt, isNot(contains('114.242.199.88')));
        expect(prompt, isNot(contains('secret-token-path')));
        expect(prompt, isNot(contains('SecretNodeA')));
        expect(prompt, isNot(contains('SecretNodeB')));
        expect(prompt, contains('https://1.1.1.1/dns-query'));
        expect(prompt, contains('via proxy only (US, no direct leak)'));
        expect(prompt, contains('Rule audit source: profile YAML'));
        expect(prompt, contains('Proxy-A'));
        expect(prompt, contains('Proxy-B'));
        expect(prompt, contains('via: DIRECT, 3x, 2h ago'));
        expect(prompt, contains('HTTPS_PROXY'));
        expect(prompt, contains('statsigapi.net'));
        expect(prompt, contains('WeChatAppEx'));
        expect(prompt, contains('IP redacted'));
      },
    );
  });
}
