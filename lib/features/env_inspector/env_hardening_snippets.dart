import 'package:fl_clash/core/service_probe.dart';
import 'package:fl_clash/database/env_audit.dart';
import 'package:fl_clash/database/env_audit_recorder.dart';
import 'package:fl_clash/features/env_inspector/env_checkup.dart';
import 'package:fl_clash/features/env_inspector/env_watch_rules.dart';

class EnvHardeningSnippets {
  final String yaml;
  final String script;
  final String aiGroupName;
  final String proxyGroupName;
  final List<String> driftedFamilies;
  final List<String> directLeakHosts;

  const EnvHardeningSnippets({
    required this.yaml,
    required this.script,
    required this.aiGroupName,
    required this.proxyGroupName,
    this.driftedFamilies = const [],
    this.directLeakHosts = const [],
  });

  static EnvHardeningSnippets build({
    required EnvCheckupReport report,
    Map<String, FamilyObservation> observations = const {},
    List<EnvAuditEvent> recentLeaks = const [],
    int claudeListenerPort = 17890,
  }) {
    final aiGroup = _detectAiGroup(report, observations);
    final proxyGroup = _detectProxyGroup(observations, fallback: 'Proxy');
    final drifted = _collectDriftedFamilies(observations, recentLeaks);
    final directHosts = _collectDirectLeakHosts(recentLeaks);
    final listenerPort =
        report.desktopProbes.claudeProxy.configured &&
            report.desktopProbes.claudeProxy.port > 0
        ? report.desktopProbes.claudeProxy.port
        : claudeListenerPort;

    final rules = _buildRuleLines(
      report: report,
      aiGroup: aiGroup,
      proxyGroup: proxyGroup,
      driftedFamilies: drifted,
      directLeakHosts: directHosts,
    );
    final yaml = _renderYaml(
      report: report,
      rules: rules,
      aiGroup: aiGroup,
      proxyGroup: proxyGroup,
    );
    final script = _renderScript(
      rules: rules,
      aiGroup: aiGroup,
      listenerPort: listenerPort,
    );
    return EnvHardeningSnippets(
      yaml: yaml,
      script: script,
      aiGroupName: aiGroup,
      proxyGroupName: proxyGroup,
      driftedFamilies: drifted,
      directLeakHosts: directHosts,
    );
  }
}

const _builtinOutbounds = {
  'DIRECT',
  'REJECT',
  'REJECT-DROP',
  'REJECT-NO-DROP',
  'PASS',
  'COMPATIBLE',
};

String _groupFromChains(List<String> chains) {
  for (final hop in chains.reversed) {
    final trimmed = hop.trim();
    if (trimmed.isNotEmpty &&
        !_builtinOutbounds.contains(trimmed.toUpperCase())) {
      return trimmed;
    }
  }
  return '';
}

String _detectAiGroup(
  EnvCheckupReport report,
  Map<String, FamilyObservation> observations,
) {
  for (final target in const [
    ServiceTarget.claude,
    ServiceTarget.chatgpt,
    ServiceTarget.gemini,
  ]) {
    final chains = report.serviceChecks[target]?.chains ?? const [];
    final group = _groupFromChains(chains);
    if (group.isNotEmpty) {
      return group;
    }
  }
  for (final familyId in const ['claude', 'openai', 'gemini']) {
    final chains = observations[familyId]?.lastChains ?? const [];
    final group = _groupFromChains(chains);
    if (group.isNotEmpty) {
      return group;
    }
  }
  return 'AI-Proxy';
}

String _detectProxyGroup(
  Map<String, FamilyObservation> observations, {
  required String fallback,
}) {
  for (final entry in observations.entries) {
    if (const {'claude', 'openai', 'gemini', 'ai_flags'}.contains(entry.key)) {
      continue;
    }
    final group = _groupFromChains(entry.value.lastChains);
    if (group.isNotEmpty) {
      return group;
    }
  }
  return fallback;
}

List<String> _collectDriftedFamilies(
  Map<String, FamilyObservation> observations,
  List<EnvAuditEvent> recentLeaks,
) {
  final ids = <String>{};
  for (final entry in observations.entries) {
    if (entry.value.recentExits.length > 1) {
      ids.add(entry.key);
    }
  }
  for (final event in recentLeaks) {
    if (event.kind == EnvLeakKind.sensitiveExitDrift &&
        event.familyId.isNotEmpty &&
        event.familyId != envWatchCustomFamilyId) {
      ids.add(event.familyId);
    }
  }
  return ids.toList(growable: false)..sort();
}

List<String> _collectDirectLeakHosts(List<EnvAuditEvent> recentLeaks) {
  final hosts = <String>{};
  for (final event in recentLeaks) {
    if (event.kind != EnvLeakKind.sensitiveDirect) {
      continue;
    }
    final host = event.host.trim().toLowerCase();
    if (host.isEmpty || host.contains(',')) {
      continue;
    }
    hosts.add(host);
    if (hosts.length >= 10) {
      break;
    }
  }
  return hosts.toList(growable: false);
}

List<String> _buildRuleLines({
  required EnvCheckupReport report,
  required String aiGroup,
  required String proxyGroup,
  required List<String> driftedFamilies,
  required List<String> directLeakHosts,
}) {
  final rules = <String>[];
  if (!report.ruleAudit.quicBlocked) {
    rules.add('AND,((NETWORK,UDP),(DST-PORT,443)),REJECT');
  }
  for (final host in directLeakHosts) {
    rules.add('DOMAIN,$host,$aiGroup');
  }
  for (final domain in const [
    'anthropic.com',
    'claude.ai',
    'claude.com',
    'clau.de',
    'claudeusercontent.com',
    'openai.com',
    'chatgpt.com',
    'oaistatic.com',
    'oaiusercontent.com',
    'sora.com',
    'gemini.google.com',
    'aistudio.google.com',
    'generativelanguage.googleapis.com',
    'antigravity.google',
    'cloudcode-pa.googleapis.com',
    'accounts.google.com',
    'oauth2.googleapis.com',
    'statsigapi.net',
    'featuregates.org',
  ]) {
    rules.add('DOMAIN-SUFFIX,$domain,$aiGroup');
  }
  for (final familyId in driftedFamilies) {
    if (const {'claude', 'openai', 'gemini', 'ai_flags'}.contains(familyId)) {
      continue;
    }
    final family = envWatchFamilyById(familyId);
    if (family == null) {
      continue;
    }
    final target = familyId == 'google' ? aiGroup : proxyGroup;
    for (final domain in family.domains) {
      rules.add('DOMAIN-SUFFIX,$domain,$target');
    }
  }
  if (report.ruleAudit.wechatMainProcessDirect) {
    rules
      ..add('PROCESS-NAME,WeChatAppEx.exe,DIRECT')
      ..add('PROCESS-NAME,WeChatAppEx,DIRECT');
  }
  return rules.toSet().toList(growable: false);
}

String _renderYaml({
  required EnvCheckupReport report,
  required List<String> rules,
  required String aiGroup,
  required String proxyGroup,
}) {
  final buf = StringBuffer()
    ..writeln(
      '# Incremental AI hardening rules (keeps domestic traffic direct)',
    )
    ..writeln('ipv6: false')
    ..writeln('rules:');
  for (final rule in rules) {
    buf.writeln('  - $rule');
  }
  if (report.ruleAudit.lanMissingNoResolve ||
      report.ruleAudit.desktopGeoipCnMissingNoResolve ||
      report.ruleAudit.matchIsDirect) {
    buf
      ..writeln('  # Bottom fallback rules (keep no-resolve on desktop)')
      ..writeln('  - GEOIP,LAN,DIRECT,no-resolve')
      ..writeln('  - GEOIP,CN,DIRECT,no-resolve')
      ..writeln('  - MATCH,$proxyGroup');
  }
  if (report.ruleAudit.domesticDoh3Upstreams.isNotEmpty) {
    buf
      ..writeln()
      ..writeln('# Replace domestic h3:// DoH3 with TCP HTTP/2 https:// DoH')
      ..writeln('dns:')
      ..writeln('  direct-nameserver:')
      ..writeln('    - https://223.5.5.5/dns-query')
      ..writeln('    - https://doh.pub/dns-query');
  }
  if (report.desktopProbes.wsl.needsMirroredMode) {
    buf
      ..writeln()
      ..writeln('# Windows %USERPROFILE%\\.wslconfig (WSL 2 mirrored mode)')
      ..writeln('# [wsl2]')
      ..writeln('# networkingMode=mirrored');
  }
  buf
    ..writeln()
    ..writeln('# AI group: $aiGroup · General proxy group: $proxyGroup');
  return buf.toString().trimRight();
}

String _renderScript({
  required List<String> rules,
  required String aiGroup,
  required int listenerPort,
}) {
  final escapedGroup = aiGroup.replaceAll("'", r"\'");
  final buf = StringBuffer()
    ..writeln('// Incremental FlClash JS script for AI hardening')
    ..writeln('function main(config) {')
    ..writeln("  const AI_GROUP = '$escapedGroup';")
    ..writeln('  config.ipv6 = false;')
    ..writeln('  const extraRules = [');
  for (final rule in rules) {
    final safe = rule.replaceAll("'", r"\'");
    buf.writeln("    '$safe',");
  }
  buf
    ..writeln('  ];')
    ..writeln(
      '  const existing = Array.isArray(config.rules) ? config.rules : [];',
    )
    ..writeln('  const seen = new Set(existing);')
    ..writeln('  config.rules = [')
    ..writeln('    ...extraRules.filter((r) => !seen.has(r)),')
    ..writeln('    ...existing,')
    ..writeln('  ];')
    ..writeln(
      '  // Replace remote listeners with loopback-only Claude listener (v0.9.7 safe)',
    )
    ..writeln('  config.listeners = [')
    ..writeln('    {')
    ..writeln("      name: 'claude-only',")
    ..writeln("      type: 'mixed',")
    ..writeln("      listen: '127.0.0.1',")
    ..writeln('      port: $listenerPort,')
    ..writeln('      udp: false,')
    ..writeln('      proxy: AI_GROUP,')
    ..writeln('    },')
    ..writeln('  ];')
    ..writeln('  return config;')
    ..writeln('}');
  return buf.toString().trimRight();
}
