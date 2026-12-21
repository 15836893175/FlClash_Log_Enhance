import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/service_probe.dart';
import 'package:fl_clash/database/env_audit.dart';
import 'package:fl_clash/database/env_audit_recorder.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/features/env_inspector/env_checkup.dart';
import 'package:fl_clash/features/env_inspector/env_watch_rules.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/widgets.dart';

class EnvWatchlistTab extends StatelessWidget {
  final EnvCheckupReport? report;
  final EnvAuditStats auditStats;
  final Map<String, FamilyObservation> observations;
  final List<String> customDomains;
  final ValueChanged<String> onOpenFamilyLeaks;
  final VoidCallback onAddCustomDomain;
  final ValueChanged<String> onRemoveCustomDomain;

  const EnvWatchlistTab({
    super.key,
    required this.report,
    required this.auditStats,
    required this.observations,
    required this.customDomains,
    required this.onOpenFamilyLeaks,
    required this.onAddCustomDomain,
    required this.onRemoveCustomDomain,
  });

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    return ListView(
      padding: context.listInsets.page(
        top: 8,
        bottom: 20 + context.bottomInset,
      ),
      children: [
        generateSection(
          title: l.envWatchlistHeader,
          items: [
            for (final family in envWatchFamilies)
              _FamilyRow(
                family: family,
                check: family.probeTarget == null
                    ? null
                    : report?.serviceChecks[family.probeTarget!],
                observation: observations[family.id],
                autoGroup: report?.autoGroupWarnings[family.id],
                leakCount: auditStats.byFamily[family.id] ?? 0,
                onTap: () => onOpenFamilyLeaks(family.id),
              ),
          ],
        ),
        const SizedBox(height: 16),
        generateSection(
          title: l.envCustomDomains,
          actions: [
            IconButtonData(
              glyph: AppGlyphs.add,
              tooltip: l.envAddCustomDomain,
              onPressed: onAddCustomDomain,
            ),
          ],
          items: customDomains.isEmpty
              ? [
                  DecorationListItem(
                    title: Text(l.envNoCustomDomains),
                    subtitle: Text(l.envCustomDomainHint),
                    onPressed: onAddCustomDomain,
                  ),
                ]
              : [
                  for (final domain in customDomains)
                    DecorationListItem(
                      title: Text(domain),
                      trailing: IconButton(
                        tooltip: l.delete,
                        onPressed: () => onRemoveCustomDomain(domain),
                        icon: const GlyphIcon(AppGlyphs.delete),
                      ),
                    ),
                ],
        ),
      ],
    );
  }
}

class _FamilyRow extends StatelessWidget {
  final EnvWatchFamily family;
  final ServiceCheck? check;
  final FamilyObservation? observation;
  final String? autoGroup;
  final int leakCount;
  final VoidCallback onTap;

  const _FamilyRow({
    required this.family,
    required this.check,
    required this.observation,
    required this.autoGroup,
    required this.leakCount,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    final region = normalizeCountryCode(check?.region ?? '');
    final restricted =
        region.isNotEmpty && family.restrictedRegions.contains(region);
    final exit = (check?.node ?? '').isNotEmpty
        ? check!.node!
        : (observation?.lastExit ?? '');
    final preview = family.domains.take(4).join(', ');
    final more = family.domains.length > 4
        ? ' +${family.domains.length - 4}'
        : '';

    return DecorationListItem(
      onPressed: onTap,
      title: Text(family.label),
      subtitle: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        spacing: 6,
        children: [
          Text(
            '$preview$more',
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: AppTextStyle.footnote
                .of(context)
                .toJetBrainsMono
                .copyWith(color: context.colorScheme.onSurfaceVariant),
          ),
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              if (check != null &&
                  ((check!.ip ?? '').isNotEmpty || region.isNotEmpty))
                RecordLabel(
                  label: [
                    if (region.isNotEmpty) region,
                    if ((check!.ip ?? '').isNotEmpty) check!.ip!,
                  ].join(' · '),
                  tone: restricted ? RecordTone.error : RecordTone.success,
                ),
              if (exit.isNotEmpty)
                RecordLabel(label: l.envFamilyLastExit(exit))
              else
                RecordLabel(label: l.envFamilyNoTraffic),
              if (autoGroup != null)
                RecordLabel(
                  label: l.envFamilyAutoGroup(autoGroup!),
                  tone: RecordTone.warning,
                )
              else if (exit.isNotEmpty)
                RecordLabel(label: l.envFamilyPinned, tone: RecordTone.success),
              if (leakCount > 0)
                RecordLabel(
                  label: l.envFamilyLeakCount(leakCount),
                  tone: RecordTone.error,
                ),
            ],
          ),
        ],
      ),
    );
  }
}
