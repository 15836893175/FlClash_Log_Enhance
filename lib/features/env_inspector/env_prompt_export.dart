import 'package:fl_clash/database/env_audit.dart';
import 'package:fl_clash/features/env_inspector/env_checkup.dart';
import 'package:fl_clash/features/env_inspector/env_labels.dart';
import 'package:fl_clash/l10n/l10n.dart';
import 'package:fl_clash/models/models.dart';

abstract final class EnvPromptExporter {
  static String build({
    required AppLocalizations l,
    required EnvCheckupReport report,
    required PatchClashConfig config,
    required bool isDesktop,
    List<EnvAuditEvent> recentLeaks = const [],
  }) {
    final buf = StringBuffer()
      ..writeln(l.envPromptIntro)
      ..writeln();
    _writeSnapshot(
      buf,
      l: l,
      report: report,
      config: config,
      isDesktop: isDesktop,
    );
    _writeServices(buf, l: l, report: report);
    _writeFindings(buf, l: l, report: report);
    _writeLeaks(
      buf,
      l: l,
      checkedAt: report.checkedAt,
      recentLeaks: recentLeaks,
    );
    buf
      ..writeln()
      ..writeln('## ${l.envPromptRequirementsHeading}')
      ..writeln(l.envPromptRequirementsBody);
    return buf.toString().trimRight();
  }

  static void _writeSnapshot(
    StringBuffer buf, {
    required AppLocalizations l,
    required EnvCheckupReport report,
    required PatchClashConfig config,
    required bool isDesktop,
  }) {
    final directRegion = report.directExit?.ok == true
        ? (report.directExit!.country.isNotEmpty
              ? report.directExit!.country
              : 'known')
        : 'unavailable';
    final proxyRegion = report.proxyExit?.ok == true
        ? (report.proxyExit!.country.isNotEmpty
              ? report.proxyExit!.country
              : 'known')
        : 'unavailable';
    final quality = report.proxyQuality;
    final qualityNote = quality == null
        ? ''
        : ' (${quality.type.name}${quality.score != null ? ', score ${quality.score}' : ''})';
    final ednsRegion = report.edns?.ok == true
        ? (report.edns!.country.isNotEmpty
              ? report.edns!.country
              : report.edns!.geo)
        : 'unavailable';

    final ipv6Summary = _formatIpv6Summary(
      ipv6Exit: report.ipv6Exit,
      proxyExit: report.proxyExit,
    );
    final ruleSource = switch (report.ruleAudit.source) {
      EnvRuleAuditSource.profileYaml =>
        'profile YAML (full rules & no-resolve)',
      EnvRuleAuditSource.liveRules =>
        'live rule table (no-resolve unavailable)',
      EnvRuleAuditSource.none => 'unavailable',
    };

    buf
      ..writeln('## ${l.envPromptSnapshotHeading}')
      ..writeln('- Platform: ${isDesktop ? 'Desktop' : 'Mobile'}')
      ..writeln('- Outbound mode: ${config.mode.name}')
      ..writeln(
        '- TUN: ${config.tun.enable ? 'on' : 'off'} '
        '(strict-route: ${config.tunOverride.strictRoute ? 'on' : 'off'}, '
        'disable-icmp-forwarding: ${config.tunOverride.disableIcmpForwarding ? 'on' : 'off'})',
      )
      ..writeln('- IPv6: ${config.ipv6 ? 'on' : 'off'}')
      ..writeln(
        '- Desktop system proxy: ${report.hostContext.systemProxyEnabled ? 'on' : 'off'}',
      )
      ..writeln(
        '- Shell proxy env vars (names only): '
        '${report.hostContext.proxyEnvVars.isEmpty ? 'none' : report.hostContext.proxyEnvVars.join(', ')}',
      )
      ..writeln(
        '- Checkup grade: ${envGradeLetter(report.grade)} (${report.score}/100)',
      )
      ..writeln('- Rule audit source: $ruleSource')
      ..writeln('- Direct exit region: $directRegion (IP redacted)')
      ..writeln('- Proxy exit region: $proxyRegion$qualityNote')
      ..writeln('- EDNS resolver region: $ednsRegion')
      ..writeln('- IPv6 exposure: $ipv6Summary');
    final desktop = report.desktopProbes;
    if (desktop.anthropicApi.status != EnvApiEndpointStatus.skipped) {
      final api = desktop.anthropicApi;
      final parts = [
        api.status.name,
        if (api.statusCode > 0) 'HTTP ${api.statusCode}',
        if (api.cfPop.isNotEmpty) api.cfPop,
        if (api.delayMs > 0) '${api.delayMs}ms',
        if (api.via.isNotEmpty) 'via ${api.via}',
        if (api.error.isNotEmpty) api.error,
      ].join(', ');
      buf.writeln('- Anthropic API (api.anthropic.com): $parts');
    }
    if (desktop.claudeProxy.configured) {
      final cp = desktop.claudeProxy;
      final note = cp.subscriptionUntrusted ? ', untrusted subscription' : '';
      buf.writeln(
        '- Claude settings proxy (${cp.envKey}): ${cp.status.name} (${cp.endpoint}$note)',
      );
    }
    if (desktop.wsl.installed) {
      buf.writeln(
        '- Windows WSL 2: ${desktop.wsl.mirrored ? 'mirrored' : 'NAT (not mirrored)'}',
      );
    }
    final sanitizedDns = [
      for (final item in config.dns.nameserver) sanitizeUpstreamDisplay(item),
    ];
    if (sanitizedDns.isNotEmpty) {
      buf.writeln('- DNS override nameservers: ${sanitizedDns.join(', ')}');
    }
  }

  static void _writeServices(
    StringBuffer buf, {
    required AppLocalizations l,
    required EnvCheckupReport report,
  }) {
    if (report.serviceChecks.isEmpty) {
      return;
    }
    buf
      ..writeln()
      ..writeln('## ${l.envPromptServicesHeading}');
    for (final MapEntry(:key, :value) in report.serviceChecks.entries) {
      final region = (value.region ?? '').isNotEmpty ? value.region! : '-';
      buf.writeln('- ${key.label}: status=${value.status.id}, region=$region');
    }
  }

  static void _writeFindings(
    StringBuffer buf, {
    required AppLocalizations l,
    required EnvCheckupReport report,
  }) {
    buf
      ..writeln()
      ..writeln('## ${l.envPromptFindingsHeading}');
    if (report.findings.isEmpty) {
      buf.writeln('- ${l.envNoFindingsTitle}');
      return;
    }
    for (final finding in report.findings) {
      buf.writeln(
        '- [${envSeverityLabel(l, finding.severity)} | ${envImpactLabel(l, finding.impact)}] '
        '${envFindingTitle(l, finding)}: ${envFindingDescription(l, finding)}',
      );
    }
  }

  static void _writeLeaks(
    StringBuffer buf, {
    required AppLocalizations l,
    required DateTime checkedAt,
    required List<EnvAuditEvent> recentLeaks,
  }) {
    if (recentLeaks.isEmpty) {
      return;
    }
    final seen = <String>{};
    final proxyAliases = <String, String>{};
    final lines = <String>[];
    for (final event in recentLeaks) {
      final host = event.host.isNotEmpty ? event.host : event.destinationIp;
      final key = '${event.kind.id}:${host.toLowerCase()}:${event.outbound}';
      if (host.isEmpty || !seen.add(key)) {
        continue;
      }
      final via = _anonymizeVia(event, proxyAliases);
      final age = _formatAge(checkedAt.difference(event.lastSeenAt));
      final meta = [
        if (via.isNotEmpty) 'via: $via',
        if (event.hitCount > 1) '${event.hitCount}x',
        age,
      ].join(', ');
      lines.add('- [${envLeakKindLabel(l, event.kind)}] $host ($meta)');
      if (lines.length >= 15) {
        break;
      }
    }
    if (lines.isEmpty) {
      return;
    }
    buf
      ..writeln()
      ..writeln('## ${l.envPromptLeaksHeading}')
      ..writeln(lines.join('\n'));
  }

  static String _formatIpv6Summary({
    required EnvExitReading? ipv6Exit,
    required EnvExitReading? proxyExit,
  }) {
    if (ipv6Exit == null || !ipv6Exit.ok) {
      return 'none (IPv4 only)';
    }
    final v6Direct = ipv6Exit.node.toUpperCase() == 'DIRECT';
    final v4Country = proxyExit?.country ?? '';
    final v6Country = ipv6Exit.country.isNotEmpty ? ipv6Exit.country : 'known';
    final v6Mismatch =
        v4Country.isNotEmpty &&
        ipv6Exit.country.isNotEmpty &&
        ipv6Exit.country != v4Country;
    if (v6Direct || v6Mismatch) {
      final reason = v6Direct ? 'DIRECT' : 'mismatched exit';
      return 'leak ($v6Country, $reason)';
    }
    return 'via proxy only ($v6Country, no direct leak)';
  }

  static String _anonymizeVia(
    EnvAuditEvent event,
    Map<String, String> proxyAliases,
  ) {
    final outbound = event.outbound.trim();
    if (outbound.isEmpty) {
      return event.upstream.isEmpty
          ? ''
          : sanitizeUpstreamDisplay(event.upstream);
    }
    final upper = outbound.toUpperCase();
    if (const {
      'DIRECT',
      'REJECT',
      'REJECT-DROP',
      'REJECT-NO-DROP',
      'PASS',
      'COMPATIBLE',
    }.contains(upper)) {
      return upper;
    }
    return proxyAliases.putIfAbsent(outbound, () {
      final index = proxyAliases.length;
      final label = index < 26
          ? String.fromCharCode(65 + index)
          : '${index + 1}';
      return 'Proxy-$label';
    });
  }

  static String _formatAge(Duration diff) {
    final minutes = diff.inMinutes;
    if (minutes <= 0) {
      return 'just now';
    }
    if (minutes < 60) {
      return '${minutes}m ago';
    }
    final hours = diff.inHours;
    if (hours < 24) {
      return '${hours}h ago';
    }
    return '${diff.inDays}d ago';
  }
}
