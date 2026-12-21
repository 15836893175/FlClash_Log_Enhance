import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:math';

import 'package:dio/dio.dart';
import 'package:fl_clash/common/ip_quality.dart';
import 'package:fl_clash/common/path.dart';
import 'package:fl_clash/common/recipe.dart';
import 'package:fl_clash/common/request.dart';
import 'package:fl_clash/core/api/model_api.dart';
import 'package:fl_clash/core/controller.dart';
import 'package:fl_clash/core/service_probe.dart';
import 'package:fl_clash/database/env_audit.dart';
import 'package:fl_clash/database/env_audit_recorder.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/features/env_inspector/env_checkup_models.dart';
import 'package:fl_clash/features/env_inspector/env_desktop_probes.dart';
import 'package:fl_clash/features/env_inspector/env_rule_audit.dart';
import 'package:fl_clash/features/env_inspector/env_watch_rules.dart';
import 'package:fl_clash/models/models.dart';

export 'env_checkup_models.dart';
export 'env_desktop_probes.dart';
export 'env_rule_audit.dart';

const List<ServiceTarget> envCheckupServiceTargets = [
  ServiceTarget.claude,
  ServiceTarget.chatgpt,
  ServiceTarget.gemini,
  ServiceTarget.google,
  ServiceTarget.github,
];

EnvExitReading parseDirectExitResult(OutboundIpResult result) {
  if (result.error != null || result.body.isEmpty) {
    return EnvExitReading(id: 'direct', error: result.error ?? 'failed');
  }
  final standard = parseOutboundIp(result);
  if (standard != null) {
    return EnvExitReading(
      id: 'direct',
      ip: standard.ip,
      country: normalizeCountryCode(standard.countryCode),
      node: exitNodeOf(result.chains),
      delayMs: result.delay,
    );
  }
  try {
    final decoded = jsonDecode(result.body);
    if (decoded case {
      'data': {'ip': final String ip, 'location': final List loc},
    }) {
      return EnvExitReading(
        id: 'direct',
        ip: ip,
        country: normalizeCountryCode(loc.join(' ')),
        node: exitNodeOf(result.chains),
        delayMs: result.delay,
      );
    }
  } catch (_) {}
  return const EnvExitReading(id: 'direct', error: 'parse_failed');
}

EnvExitReading parseIpv6ExitResult(OutboundIpResult result) {
  if (result.error != null || result.body.isEmpty) {
    return EnvExitReading(id: 'ipv6', error: result.error ?? 'unavailable');
  }
  try {
    final decoded = jsonDecode(result.body);
    if (decoded case {'ip': final String ip}) {
      final cc = decoded['cc'] is String
          ? normalizeCountryCode(decoded['cc'] as String)
          : '';
      return EnvExitReading(
        id: 'ipv6',
        ip: ip,
        country: cc,
        node: exitNodeOf(result.chains),
        delayMs: result.delay,
      );
    }
  } catch (_) {}
  return const EnvExitReading(id: 'ipv6', error: 'unavailable');
}

EnvEdnsReading parseEdnsResult(OutboundIpResult result) {
  if (result.error != null || result.body.isEmpty) {
    return EnvEdnsReading(error: result.error ?? 'failed');
  }
  try {
    final decoded = jsonDecode(result.body);
    if (decoded case {'dns': final Map dns}) {
      final ip = dns['ip'] is String ? dns['ip'] as String : '';
      final geo = dns['geo'] is String ? dns['geo'] as String : '';
      return EnvEdnsReading(
        ip: ip,
        geo: geo,
        country: normalizeCountryCode(geo),
      );
    }
  } catch (_) {}
  return const EnvEdnsReading(error: 'parse_failed');
}

typedef _ProbeBundle = ({
  EnvExitReading directExit,
  EnvExitReading proxyExit,
  EnvExitReading ipv6Exit,
  EnvEdnsReading edns,
  Map<ServiceTarget, ServiceCheck> serviceChecks,
  EnvAuditStats auditStats,
  EnvRuleAudit ruleAudit,
  EnvDesktopProbeBundle desktopProbes,
});

Future<EnvRuleAudit> _loadRuleAudit(
  CoreController core, {
  Profile? activeProfile,
}) async {
  if (activeProfile != null && activeProfile.type != ProfileType.custom) {
    try {
      final recipe = await sourceRecipeOf(
        profileId: activeProfile.id,
        type: activeProfile.type,
        trustInbounds: activeProfile.trustInbounds,
        scriptId: activeProfile.scriptId,
      );
      final preview = await core.previewProfile(recipe, document: true);
      final document = preview.document ?? '';
      if (document.isNotEmpty) {
        final audit = await Isolate.run(
          () => EnvRuleAudit.fromConfigYaml(document),
        );
        if (audit.hasRules) {
          return audit;
        }
      }
    } catch (_) {}
    try {
      final path = await appPath.getProfilePath('${activeProfile.id}');
      final file = File(path);
      if (file.existsSync()) {
        final audit = await Isolate.run(() {
          final content = File(path).readAsStringSync();
          return EnvRuleAudit.fromConfigYaml(content);
        });
        if (audit.hasRules) {
          return audit;
        }
      }
    } catch (_) {}
  }
  try {
    return EnvRuleAudit.fromRuleEntries(await core.api.ruleList());
  } catch (_) {
    return const EnvRuleAudit();
  }
}

Future<_ProbeBundle> _runParallelProbes(
  CoreController core,
  EnvAuditRecorder recorder, {
  required bool isDesktop,
  Profile? activeProfile,
  EnvRuleAudit? ruleAuditOverride,
  EnvDesktopProbeBundle? desktopProbesOverride,
}) async {
  final nonce = _randomNonce();
  final directFuture = core.api
      .probeOutboundIp(
        const OutboundIpParams(
          proxyName: directOutbound,
          urls: [
            'https://myip.ipip.net/json',
            'https://api.ip.sb/geoip',
            'https://ipinfo.io/json',
          ],
          timeout: 6000,
        ),
      )
      .then(parseDirectExitResult)
      .catchError((Object e) => EnvExitReading(id: 'direct', error: '$e'));

  final proxyFuture = lookupOutboundIp(core, routedOutbound)
      .then((result) {
        final info = parseOutboundIp(result);
        if (info == null) {
          return EnvExitReading(id: 'proxy', error: result.error ?? 'failed');
        }
        return EnvExitReading(
          id: 'proxy',
          ip: info.ip,
          country: normalizeCountryCode(info.countryCode),
          node: exitNodeOf(result.chains),
          delayMs: result.delay,
        );
      })
      .catchError((Object e) => EnvExitReading(id: 'proxy', error: '$e'));

  final ipv6Future = core.api
      .probeOutboundIp(
        const OutboundIpParams(
          proxyName: routedOutbound,
          urls: [
            'https://v6.ident.me/json',
            'https://api6.ipify.org?format=json',
          ],
          timeout: 5000,
        ),
      )
      .then(parseIpv6ExitResult)
      .catchError((Object e) => EnvExitReading(id: 'ipv6', error: '$e'));

  final ednsFuture = core.api
      .probeOutboundIp(
        OutboundIpParams(
          proxyName: routedOutbound,
          urls: [
            'http://$nonce.edns.ip-api.com/json',
            'https://edns.ip-api.com/json',
          ],
          timeout: 6000,
        ),
      )
      .then(parseEdnsResult)
      .catchError((Object e) => EnvEdnsReading(error: '$e'));

  final servicesFuture = checkServices(
    core,
    targets: envCheckupServiceTargets,
  ).catchError((Object _) => const <ServiceTarget, ServiceCheck>{});

  final ruleAuditFuture = ruleAuditOverride != null
      ? Future.value(ruleAuditOverride)
      : _loadRuleAudit(core, activeProfile: activeProfile);

  final desktopProbesFuture = desktopProbesOverride != null
      ? Future.value(desktopProbesOverride)
      : (activeProfile != null
            ? runDesktopProbes(
                isDesktop: isDesktop,
                activeProfile: activeProfile,
              )
            : Future.value(const EnvDesktopProbeBundle()));

  final (
    directExit,
    proxyExit,
    ipv6Exit,
    edns,
    serviceChecks,
    auditStats,
    ruleAudit,
    desktopProbes,
  ) = await (
    directFuture,
    proxyFuture,
    ipv6Future,
    ednsFuture,
    servicesFuture,
    recorder.stats(),
    ruleAuditFuture,
    desktopProbesFuture,
  ).wait;

  return (
    directExit: directExit,
    proxyExit: proxyExit,
    ipv6Exit: ipv6Exit,
    edns: edns,
    serviceChecks: serviceChecks,
    auditStats: auditStats,
    ruleAudit: ruleAudit,
    desktopProbes: desktopProbes,
  );
}

Future<EnvCheckupReport> runEnvCheckup({
  required CoreController core,
  required EnvAuditRecorder recorder,
  required PatchClashConfig config,
  required List<Group> groups,
  required bool isDesktop,
  bool systemProxyEnabled = false,
  Profile? activeProfile,
  EnvHostContext? hostContext,
  EnvRuleAudit? ruleAudit,
  EnvDesktopProbeBundle? desktopProbes,
  Dio? dio,
}) async {
  final probed = await _runParallelProbes(
    core,
    recorder,
    isDesktop: isDesktop,
    activeProfile: activeProfile,
    ruleAuditOverride: ruleAudit,
    desktopProbesOverride: desktopProbes,
  );

  IpQuality? proxyQuality;
  if (probed.proxyExit.ok) {
    final cancelToken = CancelToken();
    try {
      proxyQuality = await lookupIpQuality(
        dio ?? request.dio,
        probed.proxyExit.ip,
        cancelToken: cancelToken,
      );
    } catch (_) {}
  }

  final checkedAt = DateTime.now();
  await _recordCheckupSnapshots(
    recorder,
    checkedAt: checkedAt,
    proxyExit: probed.proxyExit,
    serviceChecks: probed.serviceChecks,
  );

  final context =
      hostContext ??
      EnvHostContext.current(systemProxyEnabled: systemProxyEnabled);
  final autoGroups = detectAutoSwitchingGroups(
    groups: groups,
    serviceChecks: probed.serviceChecks,
    observations: recorder.observations,
  );
  final findings = evaluateEnvironmentFindings(
    config: config,
    isDesktop: isDesktop,
    hostContext: context,
    auditStats: probed.auditStats,
    autoGroupWarnings: autoGroups,
    directExit: probed.directExit,
    proxyExit: probed.proxyExit,
    proxyQuality: proxyQuality,
    ipv6Exit: probed.ipv6Exit,
    edns: probed.edns,
    serviceChecks: probed.serviceChecks,
    ruleAudit: probed.ruleAudit,
    desktopProbes: probed.desktopProbes,
    observations: recorder.observations,
    googleAuthExit: recorder.lastGoogleAuthExit,
  );
  final (:grade, :score) = computeEnvGrade(findings);

  return EnvCheckupReport(
    checkedAt: checkedAt,
    grade: grade,
    score: score,
    directExit: probed.directExit,
    proxyExit: probed.proxyExit,
    proxyQuality: proxyQuality,
    ipv6Exit: probed.ipv6Exit,
    edns: probed.edns,
    serviceChecks: probed.serviceChecks,
    hostContext: context,
    findings: findings,
    autoGroupWarnings: autoGroups,
    ruleAudit: probed.ruleAudit,
    desktopProbes: probed.desktopProbes,
  );
}

Future<void> _recordCheckupSnapshots(
  EnvAuditRecorder recorder, {
  required DateTime checkedAt,
  required EnvExitReading proxyExit,
  required Map<ServiceTarget, ServiceCheck> serviceChecks,
}) async {
  if (proxyExit.ok) {
    await recorder.recordExitSnapshot(
      EnvExitSnapshot(
        target: 'proxy',
        node: proxyExit.node,
        ip: proxyExit.ip,
        country: proxyExit.country,
        status: 'ok',
        checkedAt: checkedAt,
      ),
    );
  }
  for (final MapEntry(:key, :value) in serviceChecks.entries) {
    if ((value.ip ?? '').isEmpty && (value.region ?? '').isEmpty) {
      continue;
    }
    await recorder.recordExitSnapshot(
      EnvExitSnapshot(
        target: key.id,
        node: value.node ?? '',
        ip: value.ip ?? '',
        country: normalizeCountryCode(value.region ?? ''),
        status: value.status.id,
        checkedAt: checkedAt,
      ),
    );
  }
}

String _randomNonce() {
  final rng = Random.secure();
  const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
  return List.generate(12, (_) => chars[rng.nextInt(chars.length)]).join();
}
