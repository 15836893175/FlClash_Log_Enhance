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
    _writeLeaks(buf, l: l, recentLeaks: recentLeaks);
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
      ..writeln('- Direct exit region: $directRegion (IP redacted)')
      ..writeln('- Proxy exit region: $proxyRegion$qualityNote')
      ..writeln('- EDNS resolver region: $ednsRegion')
      ..writeln(
        '- IPv6 exposure: ${report.ipv6Exit?.ok == true ? report.ipv6Exit!.country : 'none'}',
      );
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
    required List<EnvAuditEvent> recentLeaks,
  }) {
    if (recentLeaks.isEmpty) {
      return;
    }
    final seen = <String>{};
    final lines = <String>[];
    for (final event in recentLeaks) {
      final host = event.host.isNotEmpty ? event.host : event.destinationIp;
      final key = '${event.kind.id}:${host.toLowerCase()}:${event.outbound}';
      if (host.isEmpty || !seen.add(key)) {
        continue;
      }
      final via = event.outbound.isNotEmpty ? event.outbound : event.upstream;
      lines.add('- [${envLeakKindLabel(l, event.kind)}] $host (via: $via)');
      if (lines.length >= 15) {
        break;
      }
    }
    if (lines.isEmpty) {
      return;
    }
    buf
      ..writeln()
      ..writeln('## ${l.envPromptLeaksHeading}');
    for (final line in lines) {
      buf.writeln(line);
    }
  }
}
