import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/database/env_audit.dart';
import 'package:fl_clash/features/env_inspector/env_ai_guard.dart';
import 'package:fl_clash/features/env_inspector/env_checkup.dart';
import 'package:fl_clash/features/env_inspector/env_labels.dart';
import 'package:fl_clash/features/ip_quality/labels.dart';
import 'package:fl_clash/l10n/l10n.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/env_inspector.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/widgets.dart';

class EnvOverviewTab extends StatelessWidget {
  final EnvCheckupState state;
  final EnvAuditStats auditStats;
  final EnvGuardSettings guardSettings;
  final bool isDesktop;
  final VoidCallback onRunCheckup;
  final VoidCallback? onCopyAiPrompt;
  final VoidCallback? onCopyYamlPatch;
  final VoidCallback? onCopyJsScript;
  final ValueChanged<bool>? onToggleGuardAlert;
  final ValueChanged<bool>? onToggleGuardAutoClose;

  const EnvOverviewTab({
    super.key,
    required this.state,
    required this.auditStats,
    this.guardSettings = const EnvGuardSettings(),
    this.isDesktop = true,
    required this.onRunCheckup,
    this.onCopyAiPrompt,
    this.onCopyYamlPatch,
    this.onCopyJsScript,
    this.onToggleGuardAlert,
    this.onToggleGuardAutoClose,
  });

  @override
  Widget build(BuildContext context) {
    final report = state.report;
    if (report == null && !state.running) {
      return _IdleOverview(
        auditStats: auditStats,
        guardSettings: guardSettings,
        error: state.error,
        onRunCheckup: onRunCheckup,
        onToggleGuardAlert: onToggleGuardAlert,
        onToggleGuardAutoClose: onToggleGuardAutoClose,
      );
    }
    return ListView(
      padding: context.listInsets.page(
        top: 8,
        bottom: 20 + context.bottomInset,
      ),
      children: [
        _HeroGradeCard(
          report: report,
          running: state.running,
          error: state.error,
          onRunCheckup: onRunCheckup,
          onCopyAiPrompt: onCopyAiPrompt,
          onCopyYamlPatch: onCopyYamlPatch,
          onCopyJsScript: onCopyJsScript,
        ),
        if (report != null) ...[
          const SizedBox(height: 16),
          _ExitMatrixSection(report: report, isDesktop: isDesktop),
          const SizedBox(height: 16),
          _FindingsSection(findings: report.findings),
        ],
        const SizedBox(height: 16),
        _AiGuardSection(
          settings: guardSettings,
          onToggleAlert: onToggleGuardAlert,
          onToggleAutoClose: onToggleGuardAutoClose,
        ),
      ],
    );
  }
}

class _IdleOverview extends StatelessWidget {
  final EnvAuditStats auditStats;
  final EnvGuardSettings guardSettings;
  final String? error;
  final VoidCallback onRunCheckup;
  final ValueChanged<bool>? onToggleGuardAlert;
  final ValueChanged<bool>? onToggleGuardAutoClose;

  const _IdleOverview({
    required this.auditStats,
    required this.guardSettings,
    required this.error,
    required this.onRunCheckup,
    this.onToggleGuardAlert,
    this.onToggleGuardAutoClose,
  });

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    final host = EnvHostContext.current();
    return ListView(
      padding: context.listInsets.page(
        top: 8,
        bottom: 20 + context.bottomInset,
      ),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(20),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 12,
              children: [
                Row(
                  spacing: 10,
                  children: [
                    GlyphIcon(
                      AppGlyphs.radar,
                      color: context.colorScheme.primary,
                    ),
                    Expanded(
                      child: Text(
                        l.envNotCheckedYet,
                        style: AppTextStyle.title3.of(
                          context,
                          emphasized: true,
                        ),
                      ),
                    ),
                  ],
                ),
                Text(
                  l.envNotCheckedHint,
                  style: AppTextStyle.subheadline
                      .of(context)
                      .copyWith(color: context.colorScheme.onSurfaceVariant),
                ),
                if (error != null)
                  Text(
                    error!,
                    style: AppTextStyle.footnote
                        .of(context)
                        .copyWith(color: context.colorScheme.error),
                  ),
                Row(
                  spacing: 12,
                  children: [
                    FilledButton.icon(
                      onPressed: onRunCheckup,
                      icon: const GlyphIcon(AppGlyphs.radar, fill: 1),
                      label: Text(l.envRunCheckup),
                    ),
                    if (auditStats.total > 0)
                      RecordLabel(
                        label: l.envFamilyLeakCount(auditStats.total),
                        tone: auditStats.highCount > 0
                            ? envSeverityTone(EnvSeverity.high)
                            : envSeverityTone(EnvSeverity.medium),
                      ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 16),
        _AiGuardSection(
          settings: guardSettings,
          onToggleAlert: onToggleGuardAlert,
          onToggleAutoClose: onToggleGuardAutoClose,
        ),
        const SizedBox(height: 16),
        generateSection(
          title: l.envExitMatrix,
          items: [
            DetailRow.text(
              title: l.envHostLocale,
              value: '${host.localeTag} · ${host.timeZoneName}',
            ),
          ],
        ),
      ],
    );
  }
}

class _HeroGradeCard extends StatelessWidget {
  final EnvCheckupReport? report;
  final bool running;
  final String? error;
  final VoidCallback onRunCheckup;
  final VoidCallback? onCopyAiPrompt;
  final VoidCallback? onCopyYamlPatch;
  final VoidCallback? onCopyJsScript;

  const _HeroGradeCard({
    required this.report,
    required this.running,
    required this.error,
    required this.onRunCheckup,
    this.onCopyAiPrompt,
    this.onCopyYamlPatch,
    this.onCopyJsScript,
  });

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    final current = report;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          spacing: 12,
          children: [
            Row(
              spacing: 14,
              children: [
                if (current != null)
                  _GradeBadge(grade: current.grade)
                else
                  const ActivityIndicator(size: 28),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    spacing: 4,
                    children: [
                      Text(
                        running
                            ? l.envChecking
                            : current == null || current.findings.isEmpty
                            ? l.envNoFindingsTitle
                            : l.envFindingsSummary(current.findings.length),
                        style: AppTextStyle.title3.of(
                          context,
                          emphasized: true,
                        ),
                      ),
                      if (current != null)
                        Text(
                          '${l.envGradeLabel(envGradeLetter(current.grade))} · '
                          '${current.score}/100 · '
                          '${formatEnvTime(current.checkedAt)}',
                          style: AppTextStyle.footnote
                              .of(context)
                              .copyWith(
                                color: context.colorScheme.onSurfaceVariant,
                              ),
                        ),
                    ],
                  ),
                ),
                TonalButton(
                  size: TonalButtonSize.bar,
                  glyph: AppGlyphs.refresh,
                  label: l.envRunCheckup,
                  onPressed: running ? null : onRunCheckup,
                ),
              ],
            ),
            if (current != null &&
                (onCopyAiPrompt != null ||
                    onCopyYamlPatch != null ||
                    onCopyJsScript != null))
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  if (onCopyAiPrompt != null)
                    TonalButton(
                      size: TonalButtonSize.bar,
                      glyph: AppGlyphs.copy,
                      label: l.envCopyAiPrompt,
                      onPressed: onCopyAiPrompt,
                    ),
                  if (onCopyYamlPatch != null)
                    TonalButton(
                      size: TonalButtonSize.bar,
                      glyph: AppGlyphs.code,
                      label: l.envCopyYamlPatch,
                      onPressed: onCopyYamlPatch,
                    ),
                  if (onCopyJsScript != null)
                    TonalButton(
                      size: TonalButtonSize.bar,
                      glyph: AppGlyphs.code,
                      label: l.envCopyJsScript,
                      onPressed: onCopyJsScript,
                    ),
                ],
              ),
            if (error != null)
              Text(
                error!,
                style: AppTextStyle.footnote
                    .of(context)
                    .copyWith(color: context.colorScheme.error),
              ),
          ],
        ),
      ),
    );
  }
}

class _GradeBadge extends StatelessWidget {
  final EnvGrade grade;

  const _GradeBadge({required this.grade});

  @override
  Widget build(BuildContext context) {
    return SizedBox.square(
      dimension: 48,
      child: DecoratedBox(
        decoration: ShapeDecoration(
          color: envGradeFillColor(context, grade),
          shape: AppShape.lg,
        ),
        child: Center(
          child: Text(
            envGradeLetter(grade),
            style: AppTextStyle.title2
                .of(context, emphasized: true)
                .copyWith(color: envGradeOnFillColor(context, grade)),
          ),
        ),
      ),
    );
  }
}

class _ExitMatrixSection extends StatelessWidget {
  final EnvCheckupReport report;
  final bool isDesktop;

  const _ExitMatrixSection({required this.report, required this.isDesktop});

  String _formatExit(AppLocalizations l, EnvExitReading? reading) {
    if (reading == null || !reading.ok) {
      return l.envUnavailable;
    }
    return [
      reading.ip,
      if (reading.country.isNotEmpty) reading.country,
      if (reading.node.isNotEmpty) reading.node,
      if (reading.delayMs > 0) '${reading.delayMs} ms',
    ].join(' · ');
  }

  String _formatIpv6(AppLocalizations l) {
    final v6 = report.ipv6Exit;
    if (v6 == null || !v6.ok) {
      return l.envIpv6SafeNone;
    }
    return _formatExit(l, v6);
  }

  String _formatEdns(AppLocalizations l) {
    final edns = report.edns;
    if (edns == null || !edns.ok) {
      return l.envUnavailable;
    }
    return [
      edns.ip,
      if (edns.country.isNotEmpty) edns.country,
      if (edns.geo.isNotEmpty) edns.geo,
    ].join(' · ');
  }

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    final proxyText = report.proxyExit?.ok == true
        ? [
            _formatExit(l, report.proxyExit),
            if (report.proxyQuality case final quality?)
              quality.type.shortLabel(context),
            if (report.proxyQuality?.score case final score?) '$score/100',
          ].join(' · ')
        : l.envUnavailable;
    return generateSection(
      title: l.envExitMatrix,
      items: [
        DetailRow.stacked(
          title: l.envDirectExit,
          value: _formatExit(l, report.directExit),
          copyable: report.directExit?.ok == true,
        ),
        DetailRow.stacked(
          title: l.envProxyExit,
          value: proxyText,
          copyable: report.proxyExit?.ok == true,
        ),
        DetailRow.stacked(
          title: l.envIpv6Exit,
          value: _formatIpv6(l),
          copyable: report.ipv6Exit?.ok == true,
        ),
        DetailRow.stacked(
          title: l.envEdnsResolver,
          value: _formatEdns(l),
          copyable: report.edns?.ok == true,
        ),
        DetailRow.text(
          title: l.envHostLocale,
          value:
              '${report.hostContext.localeTag} · '
              '${report.hostContext.timeZoneName}',
        ),
        if (isDesktop || report.hostContext.proxyEnvVars.isNotEmpty)
          DetailRow.text(
            title: l.envProxyEnvVars,
            value: report.hostContext.proxyEnvVars.isEmpty
                ? l.envProxyEnvClean
                : report.hostContext.proxyEnvVars.join(', '),
          ),
        if (report.desktopProbes.anthropicApi.status !=
            EnvApiEndpointStatus.skipped)
          DetailRow.stacked(
            title: l.envAnthropicApi,
            value: _formatAnthropicApi(l, report.desktopProbes.anthropicApi),
          ),
        if (report.desktopProbes.claudeProxy.configured)
          DetailRow.text(
            title: l.envClaudeCliProxy,
            value: _formatClaudeProxy(l, report.desktopProbes.claudeProxy),
          ),
        if (report.desktopProbes.wsl.installed)
          DetailRow.text(
            title: l.envWslNetwork,
            value: report.desktopProbes.wsl.mirrored
                ? l.envWslMirrored
                : l.envWslNat,
          ),
      ],
    );
  }

  String _formatAnthropicApi(AppLocalizations l, EnvApiProbeReading api) {
    if (api.ok) {
      return [
        if (api.statusCode > 0) 'HTTP ${api.statusCode}',
        if (api.cfPop.isNotEmpty) api.cfPop,
        if (api.delayMs > 0) '${api.delayMs} ms',
        if (api.via.isNotEmpty) api.via,
      ].join(' · ');
    }
    return [
      l.envUnavailable,
      if (api.via.isNotEmpty) api.via,
      if (api.error.isNotEmpty) api.error,
    ].join(' · ');
  }

  String _formatClaudeProxy(AppLocalizations l, EnvClaudeProxyCheck check) {
    return switch (check.status) {
      EnvClaudeProxyStatus.listening => l.envClaudeProxyListening(
        check.endpoint,
      ),
      EnvClaudeProxyStatus.unreachable => l.envClaudeProxyUnreachable(
        check.endpoint,
      ),
      EnvClaudeProxyStatus.nonLoopback => check.endpoint,
      EnvClaudeProxyStatus.none => l.envProxyEnvClean,
    };
  }
}

class _AiGuardSection extends StatelessWidget {
  final EnvGuardSettings settings;
  final ValueChanged<bool>? onToggleAlert;
  final ValueChanged<bool>? onToggleAutoClose;

  const _AiGuardSection({
    required this.settings,
    this.onToggleAlert,
    this.onToggleAutoClose,
  });

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    return generateSection(
      title: l.envGuardSection,
      items: [
        ListItem.toggle(
          title: Text(l.envGuardAlertTitle),
          subtitle: Text(l.envGuardAlertDesc),
          value: settings.alertEnabled,
          onChanged: onToggleAlert,
        ),
        ListItem.toggle(
          title: Text(l.envGuardAutoCloseTitle),
          subtitle: Text(l.envGuardAutoCloseDesc),
          value: settings.autoCloseLeakingAi,
          onChanged: onToggleAutoClose,
        ),
      ],
    );
  }
}

class _FindingsSection extends StatelessWidget {
  final List<EnvFinding> findings;

  const _FindingsSection({required this.findings});

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    if (findings.isEmpty) {
      return generateSection(
        title: l.envFindingsSection,
        items: [
          DecorationListItem(
            leading: GlyphIcon(
              AppGlyphs.checkCircle,
              color: context.colorScheme.success,
            ),
            title: Text(l.envNoFindingsTitle),
          ),
        ],
      );
    }
    return generateSection(
      title: l.envFindingsSection,
      items: [
        for (final finding in findings)
          DecorationListItem(
            title: Text(envFindingTitle(l, finding)),
            subtitle: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 6,
              children: [
                Text(envFindingDescription(l, finding)),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: [
                    RecordLabel(
                      label: envSeverityLabel(l, finding.severity),
                      tone: envSeverityTone(finding.severity),
                    ),
                    RecordLabel(
                      label: envImpactLabel(l, finding.impact),
                      tone: envImpactTone(finding.impact),
                    ),
                  ],
                ),
              ],
            ),
          ),
      ],
    );
  }
}
