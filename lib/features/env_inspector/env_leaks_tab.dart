import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/database/env_audit.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/features/env_inspector/env_labels.dart';
import 'package:fl_clash/l10n/l10n.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/widgets.dart';

enum EnvLeakFilter {
  all,
  request,
  dns,
  drift,
  stunDoh;

  Set<EnvLeakKind> get kinds => switch (this) {
    EnvLeakFilter.all => const {},
    EnvLeakFilter.request => const {EnvLeakKind.sensitiveDirect},
    EnvLeakFilter.dns => const {EnvLeakKind.dnsDomesticLeak},
    EnvLeakFilter.drift => const {EnvLeakKind.sensitiveExitDrift},
    EnvLeakFilter.stunDoh => const {
      EnvLeakKind.stunDirect,
      EnvLeakKind.dnsBypass,
    },
  };

  String label(AppLocalizations l) => switch (this) {
    EnvLeakFilter.all => l.envLeakFilterAll,
    EnvLeakFilter.request => l.envLeakFilterRequest,
    EnvLeakFilter.dns => l.envLeakFilterDns,
    EnvLeakFilter.drift => l.envLeakFilterDrift,
    EnvLeakFilter.stunDoh => l.envLeakFilterStunDoh,
  };
}

class EnvLeaksTab extends StatelessWidget {
  final List<EnvAuditEvent> events;
  final EnvLeakFilter filter;
  final String familyFilter;
  final bool scanningHistory;
  final ValueChanged<EnvLeakFilter> onFilterChanged;
  final VoidCallback onClearFamilyFilter;
  final VoidCallback onScanHistory;

  const EnvLeaksTab({
    super.key,
    required this.events,
    required this.filter,
    required this.familyFilter,
    required this.scanningHistory,
    required this.onFilterChanged,
    required this.onClearFamilyFilter,
    required this.onScanHistory,
  });

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    final horizontal = context.listInsets.margin;
    return Column(
      children: [
        Padding(
          padding: EdgeInsets.fromLTRB(horizontal, 8, horizontal, 8),
          child: Row(
            spacing: 8,
            children: [
              Expanded(
                child: SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  child: Row(
                    spacing: 6,
                    children: [
                      for (final option in EnvLeakFilter.values)
                        _FilterPill(
                          label: option.label(l),
                          selected: filter == option,
                          onPressed: () => onFilterChanged(option),
                        ),
                      if (familyFilter.isNotEmpty)
                        RecordLabel(
                          label: '${envFamilyLabel(l, familyFilter)} ×',
                          tone: RecordTone.warning,
                          onPressed: onClearFamilyFilter,
                        ),
                    ],
                  ),
                ),
              ),
              TonalButton(
                size: TonalButtonSize.bar,
                glyph: AppGlyphs.search,
                label: l.envScanHistory,
                onPressed: scanningHistory ? null : onScanHistory,
              ),
            ],
          ),
        ),
        Expanded(
          child: events.isEmpty
              ? NullStatus(
                  label: l.envNoLeaks,
                  description: l.envNoLeaksHint,
                  illustration: NullStatusIllustration.requests,
                )
              : PrismListView(
                  padding: context.listInsets.page(
                    top: 4,
                    bottom: 20 + context.bottomInset,
                  ),
                  gap: 8,
                  estimatedItemExtent: 96,
                  itemCount: events.length,
                  itemBuilder: (context, index) =>
                      _LeakEventCard(event: events[index]),
                ),
        ),
      ],
    );
  }
}

class _FilterPill extends StatelessWidget {
  final String label;
  final bool selected;
  final VoidCallback onPressed;

  const _FilterPill({
    required this.label,
    required this.selected,
    required this.onPressed,
  });

  @override
  Widget build(BuildContext context) {
    final scheme = context.colorScheme;
    return TonalChip(
      label: label,
      color: selected
          ? scheme.primary
          : RecordTone.neutral.labelContainerColor(context),
      foregroundColor: selected
          ? scheme.onPrimary
          : RecordTone.neutral.labelColor(context),
      onPressed: onPressed,
    );
  }
}

class _LeakEventCard extends StatelessWidget {
  final EnvAuditEvent event;

  const _LeakEventCard({required this.event});

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    final styles = RecordTextStyles.of(context);
    final family = envFamilyLabel(l, event.familyId);
    final target = event.upstream.isNotEmpty
        ? event.upstream
        : (event.outbound.isNotEmpty ? event.outbound : event.detail);

    return Card(
      radius: AppCorner.xl,
      onPressed: () => _showEventDetail(context, event),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          spacing: 6,
          children: [
            Row(
              spacing: 8,
              children: [
                Expanded(
                  child: Text(
                    event.host.isNotEmpty ? event.host : event.destinationIp,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: styles.title,
                  ),
                ),
                Text(formatEnvTime(event.lastSeenAt), style: styles.secondary),
              ],
            ),
            RecordLabelLine(
              text: event.process,
              labels: [
                RecordLabel(
                  label: envLeakKindLabel(l, event.kind),
                  tone: envSeverityTone(event.severity),
                ),
                if (family.isNotEmpty) RecordLabel(label: family),
                if (target.isNotEmpty) RecordLabel(label: target),
                if (event.hitCount > 1)
                  RecordLabel(label: l.envHitCount(event.hitCount)),
              ],
            ),
            if (event.detail.isNotEmpty && event.detail != target)
              Text(
                event.detail,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: styles.secondary.toJetBrainsMono,
              ),
          ],
        ),
      ),
    );
  }
}

void _showEventDetail(BuildContext context, EnvAuditEvent event) {
  showNestedSheet<void>(
    context,
    builder: (context) {
      final l = context.appLocalizations;
      final family = envFamilyLabel(l, event.familyId);
      return DetailSheet(
        title: l.envEventDetail,
        child: ListView(
          padding: context.listInsets.page(
            top: context.contentTopPadding,
            bottom: 20 + context.bottomInset,
          ),
          children: [
            generateSection(
              items: [
                DetailRow.text(
                  title: l.contentKind,
                  value: envLeakKindLabel(l, event.kind),
                ),
                DetailRow.text(
                  title: l.status,
                  value: envSeverityLabel(l, event.severity),
                ),
                if (family.isNotEmpty)
                  DetailRow.text(title: l.rule, value: family),
                if (event.host.isNotEmpty)
                  DetailRow.stacked(
                    title: l.host,
                    value: event.host,
                    copyable: true,
                  ),
                if (event.destinationIp.isNotEmpty)
                  DetailRow.text(
                    title: l.destination,
                    value: event.destinationPort.isNotEmpty
                        ? '${event.destinationIp}:${event.destinationPort}'
                        : event.destinationIp,
                    copyable: true,
                  ),
                if (event.process.isNotEmpty)
                  DetailRow.text(
                    title: l.process,
                    value: event.process,
                    copyable: true,
                  ),
                if (event.outbound.isNotEmpty)
                  DetailRow.text(
                    title: l.outbound,
                    value: event.outbound,
                    copyable: true,
                  ),
                if (event.upstream.isNotEmpty)
                  DetailRow.text(
                    title: l.envUpstreamDns,
                    value: event.upstream,
                    copyable: true,
                  ),
                if (event.rule.isNotEmpty)
                  DetailRow.text(title: l.rule, value: event.rule),
                if (event.detail.isNotEmpty)
                  DetailRow.stacked(
                    title: l.value,
                    value: event.detail,
                    copyable: true,
                  ),
                DetailRow.text(
                  title: l.envFirstSeen,
                  value: formatEnvTime(event.createdAt),
                ),
                DetailRow.text(
                  title: l.envLastSeen,
                  value: formatEnvTime(event.lastSeenAt),
                ),
              ],
            ),
          ],
        ),
      );
    },
  );
}

class EnvExitLogTab extends StatelessWidget {
  final List<EnvExitSnapshot> snapshots;

  const EnvExitLogTab({super.key, required this.snapshots});

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    if (snapshots.isEmpty) {
      return NullStatus(
        label: l.envNoExitSnapshots,
        description: l.envNoExitSnapshotsHint,
        illustration: NullStatusIllustration.proxies,
      );
    }
    return PrismListView(
      padding: context.listInsets.page(
        top: 8,
        bottom: 20 + context.bottomInset,
      ),
      gap: 8,
      estimatedItemExtent: 76,
      itemCount: snapshots.length,
      itemBuilder: (context, index) {
        final item = snapshots[index];
        final styles = RecordTextStyles.of(context);
        return Card(
          radius: AppCorner.xl,
          onPressed: item.ip.isEmpty ? null : () => dialogs.copy(item.ip),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 6,
              children: [
                Row(
                  spacing: 8,
                  children: [
                    Expanded(
                      child: Text(
                        item.ip.isNotEmpty ? item.ip : item.target,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: styles.title.toTabular,
                      ),
                    ),
                    Text(
                      formatEnvTime(item.checkedAt),
                      style: styles.secondary,
                    ),
                  ],
                ),
                RecordLabelLine(
                  labels: [
                    RecordLabel(label: item.target.toUpperCase()),
                    if (item.country.isNotEmpty)
                      RecordLabel(label: item.country),
                    if (item.node.isNotEmpty) RecordLabel(label: item.node),
                    if (item.status.isNotEmpty)
                      RecordLabel(
                        label: item.status,
                        tone: item.status == 'ok' || item.status == 'available'
                            ? RecordTone.success
                            : RecordTone.warning,
                      ),
                  ],
                ),
              ],
            ),
          ),
        );
      },
    );
  }
}
