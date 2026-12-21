import 'dart:io' show Platform;
import 'dart:ui' show PlatformDispatcher;

import 'package:fl_clash/core/service_probe.dart';
import 'package:fl_clash/database/env_audit.dart';
import 'package:fl_clash/database/env_audit_recorder.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/features/env_inspector/env_rule_audit.dart';
import 'package:fl_clash/features/env_inspector/env_watch_rules.dart';
import 'package:fl_clash/models/models.dart';

enum EnvGrade { a, b, c, d, f }

enum DomesticWorkImpact { none, low, caution }

enum EnvFindingCode {
  directMode,
  restrictedAiRegion,
  splitAiExit,
  autoSwitchingGroup,
  dnsLeakCountryMismatch,
  dnsDomesticConfig,
  ipv6DirectLeak,
  datacenterExitIp,
  localeTimezoneMismatch,
  mitmOnSensitiveHost,
  tunStrictRouteOff,
  tunIcmpDirect,
  tunFakeIpSignature,
  recentHighLeaks,
  googleAuthAiSplit,
  shellProxyEnvSet,
  tunSystemProxyOverlap,
  dnsDomesticDoh3,
  matchDirectFallback,
  desktopGeoipCnResolving,
  lanRuleMissingNoResolve,
  wechatMainProcessDirect,
  quicNotBlocked,
}

class EnvFinding {
  final EnvFindingCode code;
  final EnvSeverity severity;
  final DomesticWorkImpact impact;
  final String subject;
  final String detail;

  const EnvFinding({
    required this.code,
    required this.severity,
    required this.impact,
    this.subject = '',
    this.detail = '',
  });
}

class EnvExitReading {
  final String id;
  final String ip;
  final String country;
  final String node;
  final int delayMs;
  final String error;

  const EnvExitReading({
    required this.id,
    this.ip = '',
    this.country = '',
    this.node = '',
    this.delayMs = 0,
    this.error = '',
  });

  bool get ok => ip.isNotEmpty && error.isEmpty;
}

class EnvEdnsReading {
  final String ip;
  final String geo;
  final String country;
  final String error;

  const EnvEdnsReading({
    this.ip = '',
    this.geo = '',
    this.country = '',
    this.error = '',
  });

  bool get ok => ip.isNotEmpty && error.isEmpty;
}

const _proxyEnvNames = ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY'];

List<String> detectProxyEnvVars(Map<String, String> environment) {
  final found = <String>{};
  for (final MapEntry(:key, :value) in environment.entries) {
    if (value.trim().isEmpty) {
      continue;
    }
    final upper = key.toUpperCase();
    if (_proxyEnvNames.contains(upper)) {
      found.add(upper);
    }
  }
  return [
    for (final name in _proxyEnvNames)
      if (found.contains(name)) name,
  ];
}

class EnvHostContext {
  final String localeTag;
  final String timeZoneName;
  final double utcOffsetHours;
  final List<String> proxyEnvVars;
  final bool systemProxyEnabled;

  const EnvHostContext({
    required this.localeTag,
    required this.timeZoneName,
    required this.utcOffsetHours,
    this.proxyEnvVars = const [],
    this.systemProxyEnabled = false,
  });

  factory EnvHostContext.current({
    Map<String, String>? environment,
    bool systemProxyEnabled = false,
  }) {
    final now = DateTime.now();
    final locale = PlatformDispatcher.instance.locale;
    return EnvHostContext(
      localeTag: locale.toLanguageTag(),
      timeZoneName: now.timeZoneName,
      utcOffsetHours: now.timeZoneOffset.inMinutes / 60.0,
      proxyEnvVars: detectProxyEnvVars(environment ?? Platform.environment),
      systemProxyEnabled: systemProxyEnabled,
    );
  }
}

class EnvCheckupReport {
  final DateTime checkedAt;
  final EnvGrade grade;
  final int score;
  final EnvExitReading? directExit;
  final EnvExitReading? proxyExit;
  final IpQuality? proxyQuality;
  final EnvExitReading? ipv6Exit;
  final EnvEdnsReading? edns;
  final Map<ServiceTarget, ServiceCheck> serviceChecks;
  final EnvHostContext hostContext;
  final List<EnvFinding> findings;
  final Map<String, String> autoGroupWarnings;
  final EnvRuleAudit ruleAudit;

  const EnvCheckupReport({
    required this.checkedAt,
    required this.grade,
    required this.score,
    this.directExit,
    this.proxyExit,
    this.proxyQuality,
    this.ipv6Exit,
    this.edns,
    this.serviceChecks = const {},
    required this.hostContext,
    this.findings = const [],
    this.autoGroupWarnings = const {},
    this.ruleAudit = const EnvRuleAudit(),
  });
}

const _countryOffsets = <String, (double min, double max)>{
  'US': (-10, -4),
  'CA': (-8, -3.5),
  'GB': (0, 1),
  'DE': (1, 2),
  'FR': (1, 2),
  'NL': (1, 2),
  'JP': (9, 9),
  'KR': (9, 9),
  'SG': (8, 8),
  'HK': (8, 8),
  'TW': (8, 8),
  'CN': (8, 8),
  'AU': (8, 11),
  'IN': (5.5, 5.5),
  'BR': (-5, -2),
  'RU': (2, 12),
};

const _countryLanguages = <String, Set<String>>{
  'US': {'en', 'es'},
  'CA': {'en', 'fr'},
  'GB': {'en'},
  'AU': {'en'},
  'JP': {'ja'},
  'KR': {'ko'},
  'DE': {'de'},
  'FR': {'fr'},
  'NL': {'nl'},
  'CN': {'zh'},
  'HK': {'zh', 'en'},
  'TW': {'zh'},
  'SG': {'en', 'zh'},
};

const _geoCountryPatterns = <String, String>{
  'china': 'CN',
  'hong kong': 'HK',
  'macao': 'MO',
  'macau': 'MO',
  'taiwan': 'TW',
  'united states': 'US',
  'japan': 'JP',
  'singapore': 'SG',
  'united kingdom': 'GB',
  'germany': 'DE',
  'france': 'FR',
  'netherlands': 'NL',
  'canada': 'CA',
  'australia': 'AU',
  'south korea': 'KR',
  'korea': 'KR',
  'russia': 'RU',
  'india': 'IN',
  'brazil': 'BR',
};

String normalizeCountryCode(String raw) {
  final trimmed = raw.trim();
  if (trimmed.isEmpty) {
    return '';
  }
  final upper = trimmed.toUpperCase();
  if (upper.length == 2 && RegExp(r'^[A-Z]{2}$').hasMatch(upper)) {
    return upper;
  }
  final lower = trimmed.toLowerCase();
  if (lower.startsWith('中国') || lower.contains('中国')) {
    if (lower.contains('香港')) {
      return 'HK';
    }
    if (lower.contains('台湾')) {
      return 'TW';
    }
    if (lower.contains('澳门')) {
      return 'MO';
    }
    return 'CN';
  }
  for (final MapEntry(:key, :value) in _geoCountryPatterns.entries) {
    if (lower.contains(key)) {
      return value;
    }
  }
  return '';
}

({EnvGrade grade, int score}) computeEnvGrade(List<EnvFinding> findings) {
  var score = 100;
  for (final finding in findings) {
    score -= switch (finding.severity) {
      EnvSeverity.high =>
        finding.code == EnvFindingCode.recentHighLeaks ? 15 : 25,
      EnvSeverity.medium => 10,
      EnvSeverity.info => switch (finding.impact) {
        DomesticWorkImpact.caution => 0,
        DomesticWorkImpact.low => 1,
        DomesticWorkImpact.none => 2,
      },
    };
  }
  if (score < 0) {
    score = 0;
  }
  final grade = switch (score) {
    >= 90 => EnvGrade.a,
    >= 75 => EnvGrade.b,
    >= 55 => EnvGrade.c,
    >= 35 => EnvGrade.d,
    _ => EnvGrade.f,
  };
  return (grade: grade, score: score);
}

Map<String, String> detectAutoSwitchingGroups({
  required List<Group> groups,
  required Map<ServiceTarget, ServiceCheck> serviceChecks,
  required Map<String, FamilyObservation> observations,
}) {
  final byName = {for (final group in groups) group.name: group};
  String? findAutoGroup(List<String> chains) {
    for (final hop in chains) {
      final group = byName[hop];
      if (group != null && group.type != GroupType.Selector) {
        return group.name;
      }
    }
    return null;
  }

  final warnings = <String, String>{};
  for (final family in envWatchFamilies) {
    final target = family.probeTarget;
    final chains = target != null
        ? serviceChecks[target]?.chains ??
              observations[family.id]?.lastChains ??
              const <String>[]
        : observations[family.id]?.lastChains ?? const <String>[];
    final auto = findAutoGroup(chains);
    if (auto != null) {
      warnings[family.id] = auto;
    }
  }
  return warnings;
}

List<EnvFinding> evaluateEnvironmentFindings({
  required PatchClashConfig config,
  required bool isDesktop,
  required EnvHostContext hostContext,
  required EnvAuditStats auditStats,
  required Map<String, String> autoGroupWarnings,
  EnvExitReading? directExit,
  EnvExitReading? proxyExit,
  IpQuality? proxyQuality,
  EnvExitReading? ipv6Exit,
  EnvEdnsReading? edns,
  Map<ServiceTarget, ServiceCheck> serviceChecks = const {},
  EnvRuleAudit ruleAudit = const EnvRuleAudit(),
  Map<String, FamilyObservation> observations = const {},
  String googleAuthExit = '',
}) {
  final findings = <EnvFinding>[];
  _collectRoutingAndServiceFindings(
    findings,
    config: config,
    proxyExit: proxyExit,
    ipv6Exit: ipv6Exit,
    serviceChecks: serviceChecks,
    autoGroupWarnings: autoGroupWarnings,
    observations: observations,
    googleAuthExit: googleAuthExit,
  );
  _collectDnsAndIpFindings(
    findings,
    config: config,
    proxyExit: proxyExit,
    proxyQuality: proxyQuality,
    edns: edns,
    directExit: directExit,
    ruleAudit: ruleAudit,
  );
  _collectHostAndTunFindings(
    findings,
    config: config,
    isDesktop: isDesktop,
    hostContext: hostContext,
    proxyExit: proxyExit,
    auditStats: auditStats,
  );
  _collectRuleAndProxyEnvFindings(
    findings,
    config: config,
    isDesktop: isDesktop,
    hostContext: hostContext,
    ruleAudit: ruleAudit,
  );
  findings.sort((a, b) => a.severity.index.compareTo(b.severity.index));
  return findings;
}

void _collectRoutingAndServiceFindings(
  List<EnvFinding> findings, {
  required PatchClashConfig config,
  required EnvExitReading? proxyExit,
  required EnvExitReading? ipv6Exit,
  required Map<ServiceTarget, ServiceCheck> serviceChecks,
  required Map<String, String> autoGroupWarnings,
  required Map<String, FamilyObservation> observations,
  required String googleAuthExit,
}) {
  if (config.mode == Mode.direct) {
    findings.add(
      const EnvFinding(
        code: EnvFindingCode.directMode,
        severity: EnvSeverity.high,
        impact: DomesticWorkImpact.none,
      ),
    );
  }
  final aiIps = <String, String>{};
  for (final family in envWatchFamilies) {
    final target = family.probeTarget;
    if (target == null) {
      continue;
    }
    final check = serviceChecks[target];
    if (check == null) {
      continue;
    }
    final region = normalizeCountryCode(check.region ?? '');
    if (region.isNotEmpty && family.restrictedRegions.contains(region)) {
      findings.add(
        EnvFinding(
          code: EnvFindingCode.restrictedAiRegion,
          severity: EnvSeverity.high,
          impact: DomesticWorkImpact.none,
          subject: family.label,
          detail: region,
        ),
      );
    }
    if (const {'claude', 'openai', 'gemini'}.contains(family.id) &&
        check.ip != null &&
        check.ip!.isNotEmpty) {
      aiIps[family.label] = check.ip!;
    }
  }
  if (aiIps.values.toSet().length > 1) {
    findings.add(
      EnvFinding(
        code: EnvFindingCode.splitAiExit,
        severity: EnvSeverity.medium,
        impact: DomesticWorkImpact.none,
        detail: aiIps.entries.map((e) => '${e.key}: ${e.value}').join(' · '),
      ),
    );
  }
  final geminiCheck = serviceChecks[ServiceTarget.gemini];
  final googleCheck = serviceChecks[ServiceTarget.google];
  final geminiExit = (geminiCheck?.node ?? '').isNotEmpty
      ? geminiCheck!.node!
      : (observations['gemini']?.lastExit ?? '');
  final authExit = googleAuthExit.isNotEmpty
      ? googleAuthExit
      : (googleCheck?.node ?? '');
  final googleAuthSplitByNode =
      geminiExit.isNotEmpty && authExit.isNotEmpty && geminiExit != authExit;
  final googleAuthSplitByIp =
      (geminiCheck?.ip ?? '').isNotEmpty &&
      (googleCheck?.ip ?? '').isNotEmpty &&
      geminiCheck!.ip != googleCheck!.ip;
  if (googleAuthSplitByNode || googleAuthSplitByIp) {
    final detail = googleAuthSplitByNode
        ? 'Gemini: $geminiExit · Google Auth: $authExit'
        : 'Gemini: ${geminiCheck!.ip} · Google: ${googleCheck!.ip}';
    findings.add(
      EnvFinding(
        code: EnvFindingCode.googleAuthAiSplit,
        severity: EnvSeverity.medium,
        impact: DomesticWorkImpact.none,
        detail: detail,
      ),
    );
  }
  if (autoGroupWarnings.isNotEmpty) {
    final summary = autoGroupWarnings.entries
        .map((e) => '${envWatchFamilyById(e.key)?.label ?? e.key} (${e.value})')
        .join(', ');
    findings.add(
      EnvFinding(
        code: EnvFindingCode.autoSwitchingGroup,
        severity: EnvSeverity.medium,
        impact: DomesticWorkImpact.none,
        detail: summary,
      ),
    );
  }
  if (ipv6Exit != null && ipv6Exit.ok) {
    final v6Direct = ipv6Exit.node.toUpperCase() == 'DIRECT';
    final v4Country = proxyExit?.country ?? '';
    final v6Mismatch =
        v4Country.isNotEmpty &&
        ipv6Exit.country.isNotEmpty &&
        ipv6Exit.country != v4Country;
    if (v6Direct || v6Mismatch) {
      findings.add(
        EnvFinding(
          code: EnvFindingCode.ipv6DirectLeak,
          severity: EnvSeverity.high,
          impact: DomesticWorkImpact.none,
          detail: '${ipv6Exit.ip} (${ipv6Exit.node})',
        ),
      );
    }
  }
}

void _collectDnsAndIpFindings(
  List<EnvFinding> findings, {
  required PatchClashConfig config,
  required EnvExitReading? proxyExit,
  required IpQuality? proxyQuality,
  required EnvEdnsReading? edns,
  required EnvExitReading? directExit,
  required EnvRuleAudit ruleAudit,
}) {
  final proxyCountry = proxyExit?.country ?? '';
  if (edns != null && edns.ok && proxyCountry.isNotEmpty) {
    final ednsCountry = edns.country;
    if (ednsCountry.isNotEmpty && ednsCountry != proxyCountry) {
      final isDomestic =
          ednsCountry == 'CN' ||
          (directExit?.country.isNotEmpty == true &&
              ednsCountry == directExit!.country);
      findings.add(
        EnvFinding(
          code: EnvFindingCode.dnsLeakCountryMismatch,
          severity: isDomestic ? EnvSeverity.high : EnvSeverity.medium,
          impact: DomesticWorkImpact.none,
          detail: '$ednsCountry (${edns.ip}) vs $proxyCountry',
        ),
      );
    }
  }
  final overrideKeys = config.dnsOverrideKeys;
  final nameservers = config.dns.nameserver;
  final allDomestic =
      nameservers.isNotEmpty && nameservers.every(isDomesticDnsUpstream);
  if (overrideKeys.contains(DnsOverrideKey.nameserver) &&
      allDomestic &&
      !config.dns.respectRules &&
      config.dns.fallback.isEmpty) {
    findings.add(
      const EnvFinding(
        code: EnvFindingCode.dnsDomesticConfig,
        severity: EnvSeverity.medium,
        impact: DomesticWorkImpact.none,
      ),
    );
  }
  final doh3Upstreams = <String>{
    for (final upstream in [
      ...config.dns.nameserver,
      ...config.dns.directNameserver,
      ...config.dns.proxyServerNameserver,
      ...config.dns.fallback,
      ...config.dns.defaultNameserver,
      ...config.dns.nameserverPolicy.values,
      ...ruleAudit.domesticDoh3Upstreams,
    ])
      if (isDomesticDoh3Upstream(upstream)) sanitizeUpstreamDisplay(upstream),
  };
  if (doh3Upstreams.isNotEmpty) {
    findings.add(
      EnvFinding(
        code: EnvFindingCode.dnsDomesticDoh3,
        severity: EnvSeverity.medium,
        impact: DomesticWorkImpact.none,
        detail: doh3Upstreams.take(3).join(', '),
      ),
    );
  }
  if (proxyQuality != null &&
      (proxyQuality.type == IpType.hosting ||
          proxyQuality.level == IpQualityLevel.risky)) {
    findings.add(
      EnvFinding(
        code: EnvFindingCode.datacenterExitIp,
        severity: proxyQuality.level == IpQualityLevel.risky
            ? EnvSeverity.high
            : EnvSeverity.info,
        impact: DomesticWorkImpact.none,
        detail: [
          if (proxyQuality.organization != null) proxyQuality.organization!,
          if (proxyQuality.score case final score?) 'score $score',
        ].join(' · '),
      ),
    );
  }
}

void _collectHostAndTunFindings(
  List<EnvFinding> findings, {
  required PatchClashConfig config,
  required bool isDesktop,
  required EnvHostContext hostContext,
  required EnvExitReading? proxyExit,
  required EnvAuditStats auditStats,
}) {
  final proxyCountry = proxyExit?.country ?? '';
  if (proxyCountry.isNotEmpty && proxyCountry != 'CN') {
    final expectedTz = _countryOffsets[proxyCountry];
    final expectedLangs = _countryLanguages[proxyCountry];
    final lang = hostContext.localeTag
        .split(RegExp(r'[-_]'))
        .first
        .toLowerCase();
    final tzOff =
        expectedTz != null &&
        (hostContext.utcOffsetHours < expectedTz.$1 ||
            hostContext.utcOffsetHours > expectedTz.$2);
    final langOff = expectedLangs != null && !expectedLangs.contains(lang);
    if (tzOff || langOff) {
      final detail = !tzOff
          ? '${hostContext.localeTag} (${hostContext.timeZoneName} matches $proxyCountry)'
          : '${hostContext.localeTag} / ${hostContext.timeZoneName} vs $proxyCountry';
      findings.add(
        EnvFinding(
          code: EnvFindingCode.localeTimezoneMismatch,
          severity: EnvSeverity.info,
          impact: DomesticWorkImpact.low,
          detail: detail,
        ),
      );
    }
  }
  if (config.mitm.enable && config.mitm.hostname.isNotEmpty) {
    final matched = <String>[];
    for (final pattern in config.mitm.hostname) {
      final clean = pattern.replaceAll('*', '').trim();
      if (matchWatchedFamilyId(clean) != null) {
        matched.add(pattern);
      }
    }
    if (matched.isNotEmpty) {
      findings.add(
        EnvFinding(
          code: EnvFindingCode.mitmOnSensitiveHost,
          severity: EnvSeverity.high,
          impact: DomesticWorkImpact.none,
          detail: matched.take(3).join(', '),
        ),
      );
    }
  }
  if (config.tun.enable && isDesktop) {
    if (!config.tunOverride.strictRoute) {
      findings.add(
        const EnvFinding(
          code: EnvFindingCode.tunStrictRouteOff,
          severity: EnvSeverity.info,
          impact: DomesticWorkImpact.caution,
        ),
      );
    }
    if (!config.tunOverride.disableIcmpForwarding) {
      findings.add(
        const EnvFinding(
          code: EnvFindingCode.tunIcmpDirect,
          severity: EnvSeverity.info,
          impact: DomesticWorkImpact.low,
        ),
      );
    }
    if (config.dns.fakeIpRange.startsWith('198.18.')) {
      findings.add(
        EnvFinding(
          code: EnvFindingCode.tunFakeIpSignature,
          severity: EnvSeverity.info,
          impact: DomesticWorkImpact.caution,
          detail: config.dns.fakeIpRange,
        ),
      );
    }
  }
  if (auditStats.highCount > 0) {
    findings.add(
      EnvFinding(
        code: EnvFindingCode.recentHighLeaks,
        severity: EnvSeverity.high,
        impact: DomesticWorkImpact.none,
        detail: '${auditStats.highCount}',
      ),
    );
  }
}

void _collectRuleAndProxyEnvFindings(
  List<EnvFinding> findings, {
  required PatchClashConfig config,
  required bool isDesktop,
  required EnvHostContext hostContext,
  required EnvRuleAudit ruleAudit,
}) {
  if (isDesktop && hostContext.proxyEnvVars.isNotEmpty) {
    findings.add(
      EnvFinding(
        code: EnvFindingCode.shellProxyEnvSet,
        severity: EnvSeverity.medium,
        impact: DomesticWorkImpact.none,
        detail: hostContext.proxyEnvVars.join(', '),
      ),
    );
  }
  if (isDesktop && config.tun.enable && hostContext.systemProxyEnabled) {
    findings.add(
      const EnvFinding(
        code: EnvFindingCode.tunSystemProxyOverlap,
        severity: EnvSeverity.info,
        impact: DomesticWorkImpact.low,
      ),
    );
  }
  if (!ruleAudit.hasRules) {
    return;
  }
  if (config.mode != Mode.direct && ruleAudit.matchIsDirect) {
    findings.add(
      const EnvFinding(
        code: EnvFindingCode.matchDirectFallback,
        severity: EnvSeverity.high,
        impact: DomesticWorkImpact.none,
      ),
    );
  }
  if (isDesktop && ruleAudit.desktopGeoipCnMissingNoResolve) {
    findings.add(
      const EnvFinding(
        code: EnvFindingCode.desktopGeoipCnResolving,
        severity: EnvSeverity.medium,
        impact: DomesticWorkImpact.low,
      ),
    );
  }
  if (ruleAudit.lanMissingNoResolve) {
    findings.add(
      const EnvFinding(
        code: EnvFindingCode.lanRuleMissingNoResolve,
        severity: EnvSeverity.medium,
        impact: DomesticWorkImpact.none,
      ),
    );
  }
  if (isDesktop && ruleAudit.wechatMainProcessDirect) {
    findings.add(
      const EnvFinding(
        code: EnvFindingCode.wechatMainProcessDirect,
        severity: EnvSeverity.info,
        impact: DomesticWorkImpact.none,
      ),
    );
  }
  if (!ruleAudit.quicBlocked) {
    findings.add(
      const EnvFinding(
        code: EnvFindingCode.quicNotBlocked,
        severity: EnvSeverity.info,
        impact: DomesticWorkImpact.none,
      ),
    );
  }
}

String sanitizeUpstreamDisplay(String raw) {
  final trimmed = raw.trim();
  final uri = Uri.tryParse(trimmed);
  if (uri == null || uri.scheme.isEmpty || uri.host.isEmpty) {
    return trimmed.split('#').first.split('?').first;
  }
  final port = uri.hasPort ? ':${uri.port}' : '';
  final path = uri.path == '/dns-query' ? '/dns-query' : '';
  return '${uri.scheme}://${uri.host}$port$path';
}
