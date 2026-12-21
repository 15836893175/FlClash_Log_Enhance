import 'package:fl_clash/database/env_audit.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/features/env_inspector/env_checkup.dart';
import 'package:fl_clash/features/env_inspector/env_watch_rules.dart';
import 'package:fl_clash/l10n/l10n.dart';
import 'package:flutter/widgets.dart';
import 'package:prism_ui/prism_ui.dart';

String envGradeLetter(EnvGrade grade) => switch (grade) {
  EnvGrade.a => 'A',
  EnvGrade.b => 'B',
  EnvGrade.c => 'C',
  EnvGrade.d => 'D',
  EnvGrade.f => 'F',
};

Color envGradeFillColor(BuildContext context, EnvGrade grade) {
  final scheme = context.colorScheme;
  return switch (grade) {
    EnvGrade.a || EnvGrade.b => scheme.successFill,
    EnvGrade.c => scheme.warningFill,
    EnvGrade.d || EnvGrade.f => scheme.errorFill,
  };
}

Color envGradeOnFillColor(BuildContext context, EnvGrade grade) {
  final scheme = context.colorScheme;
  return switch (grade) {
    EnvGrade.a || EnvGrade.b => scheme.onSuccessFill,
    EnvGrade.c => scheme.onWarningFill,
    EnvGrade.d || EnvGrade.f => scheme.onErrorFill,
  };
}

RecordTone envSeverityTone(EnvSeverity severity) => switch (severity) {
  EnvSeverity.high => RecordTone.error,
  EnvSeverity.medium => RecordTone.warning,
  EnvSeverity.info => RecordTone.neutral,
};

String envSeverityLabel(AppLocalizations l, EnvSeverity severity) =>
    switch (severity) {
      EnvSeverity.high => l.envSeverityHigh,
      EnvSeverity.medium => l.envSeverityMedium,
      EnvSeverity.info => l.envSeverityInfo,
    };

RecordTone envImpactTone(DomesticWorkImpact impact) => switch (impact) {
  DomesticWorkImpact.none => RecordTone.success,
  DomesticWorkImpact.low => RecordTone.neutral,
  DomesticWorkImpact.caution => RecordTone.warning,
};

String envImpactLabel(AppLocalizations l, DomesticWorkImpact impact) =>
    switch (impact) {
      DomesticWorkImpact.none => l.envImpactNone,
      DomesticWorkImpact.low => l.envImpactLow,
      DomesticWorkImpact.caution => l.envImpactCaution,
    };

String envLeakKindLabel(AppLocalizations l, EnvLeakKind kind) => switch (kind) {
  EnvLeakKind.sensitiveDirect => l.envLeakKindSensitiveDirect,
  EnvLeakKind.sensitiveExitDrift => l.envLeakKindExitDrift,
  EnvLeakKind.stunDirect => l.envLeakKindStunDirect,
  EnvLeakKind.dnsBypass => l.envLeakKindDnsBypass,
  EnvLeakKind.dnsDomesticLeak => l.envLeakKindDnsDomestic,
};

String envFamilyLabel(AppLocalizations l, String familyId) {
  if (familyId.isEmpty) {
    return '';
  }
  if (familyId == envWatchCustomFamilyId) {
    return l.envCustomFamily;
  }
  return envWatchFamilyById(familyId)?.label ?? familyId;
}

String envFindingTitle(
  AppLocalizations l,
  EnvFinding finding,
) => switch (finding.code) {
  EnvFindingCode.directMode => l.envFindingDirectModeTitle,
  EnvFindingCode.restrictedAiRegion => l.envFindingRestrictedAiTitle,
  EnvFindingCode.splitAiExit => l.envFindingSplitAiTitle,
  EnvFindingCode.autoSwitchingGroup => l.envFindingAutoGroupTitle,
  EnvFindingCode.dnsLeakCountryMismatch => l.envFindingDnsMismatchTitle,
  EnvFindingCode.dnsDomesticConfig => l.envFindingDnsDomesticTitle,
  EnvFindingCode.ipv6DirectLeak => l.envFindingIpv6LeakTitle,
  EnvFindingCode.datacenterExitIp => l.envFindingDatacenterTitle,
  EnvFindingCode.localeTimezoneMismatch => l.envFindingLocaleTitle,
  EnvFindingCode.mitmOnSensitiveHost => l.envFindingMitmTitle,
  EnvFindingCode.tunStrictRouteOff => l.envFindingTunStrictTitle,
  EnvFindingCode.tunIcmpDirect => l.envFindingTunIcmpTitle,
  EnvFindingCode.tunFakeIpSignature => l.envFindingTunFakeIpTitle,
  EnvFindingCode.recentHighLeaks => l.envFindingRecentLeaksTitle,
  EnvFindingCode.googleAuthAiSplit => l.envFindingGoogleAuthSplitTitle,
  EnvFindingCode.shellProxyEnvSet => l.envFindingShellProxyEnvTitle,
  EnvFindingCode.tunSystemProxyOverlap => l.envFindingTunSystemProxyTitle,
  EnvFindingCode.dnsDomesticDoh3 => l.envFindingDomesticDoh3Title,
  EnvFindingCode.matchDirectFallback => l.envFindingMatchDirectTitle,
  EnvFindingCode.desktopGeoipCnResolving => l.envFindingDesktopGeoipCnTitle,
  EnvFindingCode.lanRuleMissingNoResolve => l.envFindingLanNoResolveTitle,
  EnvFindingCode.wechatMainProcessDirect => l.envFindingWechatMainDirectTitle,
  EnvFindingCode.quicNotBlocked => l.envFindingQuicNotBlockedTitle,
  EnvFindingCode.anthropicApiUnreachable => l.envFindingAnthropicApiTitle,
  EnvFindingCode.claudeProxyPortUnreachable => l.envFindingClaudeProxyPortTitle,
  EnvFindingCode.wslNotMirrored => l.envFindingWslMirroredTitle,
};

String envFindingDescription(
  AppLocalizations l,
  EnvFinding finding,
) => switch (finding.code) {
  EnvFindingCode.directMode => l.envFindingDirectModeDesc,
  EnvFindingCode.restrictedAiRegion => l.envFindingRestrictedAiDesc(
    finding.subject,
    finding.detail,
  ),
  EnvFindingCode.splitAiExit => l.envFindingSplitAiDesc(finding.detail),
  EnvFindingCode.autoSwitchingGroup => l.envFindingAutoGroupDesc(
    finding.detail,
  ),
  EnvFindingCode.dnsLeakCountryMismatch => l.envFindingDnsMismatchDesc(
    finding.detail,
  ),
  EnvFindingCode.dnsDomesticConfig => l.envFindingDnsDomesticDesc,
  EnvFindingCode.ipv6DirectLeak => l.envFindingIpv6LeakDesc(finding.detail),
  EnvFindingCode.datacenterExitIp => l.envFindingDatacenterDesc(finding.detail),
  EnvFindingCode.localeTimezoneMismatch => l.envFindingLocaleDesc(
    finding.detail,
  ),
  EnvFindingCode.mitmOnSensitiveHost => l.envFindingMitmDesc(finding.detail),
  EnvFindingCode.tunStrictRouteOff => l.envFindingTunStrictDesc,
  EnvFindingCode.tunIcmpDirect => l.envFindingTunIcmpDesc,
  EnvFindingCode.tunFakeIpSignature => l.envFindingTunFakeIpDesc(
    finding.detail,
  ),
  EnvFindingCode.recentHighLeaks => l.envFindingRecentLeaksDesc(finding.detail),
  EnvFindingCode.googleAuthAiSplit => l.envFindingGoogleAuthSplitDesc(
    finding.detail,
  ),
  EnvFindingCode.shellProxyEnvSet => l.envFindingShellProxyEnvDesc(
    finding.detail,
  ),
  EnvFindingCode.tunSystemProxyOverlap => l.envFindingTunSystemProxyDesc,
  EnvFindingCode.dnsDomesticDoh3 => l.envFindingDomesticDoh3Desc(
    finding.detail,
  ),
  EnvFindingCode.matchDirectFallback => l.envFindingMatchDirectDesc,
  EnvFindingCode.desktopGeoipCnResolving => l.envFindingDesktopGeoipCnDesc,
  EnvFindingCode.lanRuleMissingNoResolve => l.envFindingLanNoResolveDesc,
  EnvFindingCode.wechatMainProcessDirect => l.envFindingWechatMainDirectDesc,
  EnvFindingCode.quicNotBlocked => l.envFindingQuicNotBlockedDesc,
  EnvFindingCode.anthropicApiUnreachable => l.envFindingAnthropicApiDesc(
    finding.detail,
  ),
  EnvFindingCode.claudeProxyPortUnreachable => l.envFindingClaudeProxyPortDesc(
    finding.detail,
  ),
  EnvFindingCode.wslNotMirrored => l.envFindingWslMirroredDesc,
};

String formatEnvTime(DateTime time) {
  final local = time.toLocal();
  String two(int value) => value.toString().padLeft(2, '0');
  return '${two(local.month)}-${two(local.day)} '
      '${two(local.hour)}:${two(local.minute)}:${two(local.second)}';
}
