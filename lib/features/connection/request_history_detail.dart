import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/database/request_history.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/l10n/l10n.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/widgets.dart';

import 'detail_tabs.dart';
import 'tracker_app_well.dart';
import 'tracker_detail_parts.dart';
import 'tracker_texts.dart';
import 'tracker_timeline.dart';

TrackerInfo historyTracker(RequestHistoryEntry entry) => TrackerInfo(
  id: entry.seq,
  start: entry.start,
  closedAt: entry.end,
  upload: entry.upload,
  download: entry.download,
  metadata: Metadata(
    network: entry.network,
    host: entry.host,
    destinationIP: entry.destinationIP,
    destinationPort: entry.destinationPort,
    process: entry.process,
    processPath: entry.processPath,
  ),
  chains: entry.chains,
  rule: entry.rule,
  rulePayload: entry.rulePayload,
  failure: entry.status == 'failed'
      ? ConnectionFailure(
          kind: ConnectionFailureKind.other,
          message: entry.failure,
        )
      : null,
);

String historyStatusLabel(AppLocalizations l, String status) =>
    switch (status) {
      '' => l.connectionsAll,
      'active' => l.connectionsActive,
      'closed' => l.connectionClosed,
      'failed' => l.connectionsFailed,
      'interrupted' => l.historyInterrupted,
      _ => status,
    };

class RequestHistoryDetail extends StatelessWidget {
  final RequestHistoryEntry entry;
  final bool inPane;

  const RequestHistoryDetail({
    super.key,
    required this.entry,
    this.inPane = false,
  });

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    final tracker = historyTracker(entry);
    final status = historyStatusLabel(l, entry.status);
    final title = tracker.title.isEmpty ? entry.id : tracker.title;
    final detail = ListTextScope(
      scale: ListTextScale.compact,
      child: DetailTabs(
        key: ValueKey(entry.id),
        header: DetailHeader(
          well: (size) => TrackerAppWell(
            trackerInfo: tracker,
            size: size,
            showsState: entry.status == 'active',
          ),
          title: title,
          subtitle: RecordLabelLine(
            text: entry.process,
            labels: [
              if (entry.chains.isNotEmpty)
                RecordLabel(label: entry.chains.reversed.join(' › ')),
              if (entry.network.isNotEmpty)
                RecordLabel(label: entry.network.toUpperCase()),
              if (entry.end case final end?)
                RecordLabel(
                  label: trackerDurationText(end.difference(entry.start)),
                ),
              RecordLabel(
                label: status,
                tone: entry.status == 'failed'
                    ? RecordTone.error
                    : RecordTone.neutral,
              ),
            ],
          ),
        ),
        tabs: [
          (l.timeline, (context) => _timeline(context, tracker, status)),
          (l.connectionInfo, (context) => _info(context, tracker, status)),
        ],
      ),
    );
    return inPane
        ? DetailPane(child: detail)
        : DetailSheet(title: l.details(l.connection), child: detail);
  }

  Widget _timeline(BuildContext context, TrackerInfo tracker, String status) {
    final l = context.appLocalizations;
    final endpoint = trackerEndpointText(
      entry.destinationIP.isNotEmpty ? entry.destinationIP : entry.host,
      entry.destinationPort,
    );
    final connection = [
      entry.network.toUpperCase(),
      endpoint,
    ].where((part) => part.isNotEmpty).join(' ');
    return ListView(
      padding: detailTabPaddingOf(context),
      children: [
        TrackerTimelineSection(
          trackerInfo: tracker,
          timed: true,
          events: [
            TimelineEvent(
              kind: l.creationTime,
              title: connection.isEmpty ? l.connection : connection,
              at: entry.start,
            ),
            if (entry.rule.isNotEmpty)
              TimelineEvent(kind: l.rule, title: trackerRuleLine(l, tracker)),
            if (entry.chains.isNotEmpty)
              TimelineEvent(
                kind: l.proxyChains,
                title: entry.chains.reversed.join(' → '),
              ),
            TimelineEvent(
              kind: l.status,
              title: status,
              at: entry.end,
              notes: [
                if (entry.failure.isNotEmpty) (entry.failure, RecordTone.error),
                (
                  '${l.download} ${entry.download.traffic.show}',
                  RecordTone.neutral,
                ),
                (
                  '${l.upload} ${entry.upload.traffic.show}',
                  RecordTone.neutral,
                ),
              ],
              mark: entry.status == 'failed' ? RailMark.error : RailMark.end,
            ),
          ],
        ),
      ],
    );
  }

  Widget _info(BuildContext context, TrackerInfo tracker, String status) {
    final l = context.appLocalizations;
    final path = [
      if (entry.process.isNotEmpty) (l.process, entry.process),
      if (entry.rule.isNotEmpty || entry.rulePayload.isNotEmpty)
        (
          l.rule,
          entry.rule.isEmpty ? entry.rulePayload : trackerRuleLine(l, tracker),
        ),
      for (final hop in entry.chains.reversed) (l.proxyChains, hop),
    ];
    final fields = [
      ('ID', entry.id),
      (l.host, entry.host),
      (l.ipAddress, entry.destinationIP),
      (l.port, entry.destinationPort),
      (l.networkType, entry.network),
      (l.processPath, entry.processPath),
      (l.status, status),
      (l.creationTime, entry.start.showFull),
      (l.closingTime, entry.end?.showFull ?? ''),
    ];
    return ListView(
      padding: detailTabPaddingOf(context),
      children: [
        if (entry.failure.isNotEmpty)
          generateSection(
            title: l.connectionsFailed,
            atTop: true,
            items: [
              DetailRow.stacked(
                title: l.error,
                value: entry.failure,
                copyable: true,
              ),
            ],
          ),
        if (path.isNotEmpty)
          generateSection(
            title: l.connectionPath,
            atTop: entry.failure.isEmpty,
            items: [
              for (final (index, (label, value)) in path.indexed)
                TrackerRailRow(
                  title: value,
                  subtitle: label,
                  first: index == 0,
                  last: index == path.length - 1,
                  mark: index == path.length - 1 ? RailMark.end : RailMark.step,
                ),
            ],
          ),
        ListHeader(title: l.traffic),
        TrackerTrafficSummary(trackerInfo: tracker, showSpeed: false),
        generateSection(
          title: l.address,
          items: [
            for (final (label, value) in fields)
              if (value.isNotEmpty)
                DetailRow.text(title: label, value: value, copyable: true),
          ],
        ),
      ],
    );
  }
}
