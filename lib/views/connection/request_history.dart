import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/error_message.dart';
import 'package:fl_clash/database/request_history.dart';
import 'package:fl_clash/database/request_history_recorder.dart';
import 'package:fl_clash/features/connection/request_history_detail.dart';
import 'package:fl_clash/features/features.dart';
import 'package:fl_clash/l10n/l10n.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:fl_clash/state.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

part 'request_history_forms.dart';

class RequestHistoryController extends ChangeNotifier {
  final RequestHistoryRecorder Function() recorder;
  final selectedId = ValueNotifier<String?>(null);
  final _cursors = [''];
  var _filter = const _HistoryFilter();
  var _query = '';
  RequestHistoryPage? _page;
  Object? _error;
  int? _total;
  var _generation = 0;

  RequestHistoryController(this.recorder);

  RequestHistoryEntry? get selected => entryOf(selectedId.value);

  RequestHistoryEntry? entryOf(String? id) => id == null
      ? null
      : _page?.items.where((item) => item.id == id).firstOrNull;

  void open() {
    if (_generation == 0) {
      refresh();
    }
  }

  void search(String text) {
    final query = text.trim();
    if (query == _query) {
      return;
    }
    _query = query;
    _firstPage(debounce: query.isNotEmpty);
  }

  Future<void> refresh() => _firstPage();

  Future<void> _firstPage({bool debounce = false}) {
    _cursors.length = 1;
    _total = null;
    return _read(includeTotal: true, debounce: debounce);
  }

  Future<void> _read({bool includeTotal = false, bool debounce = false}) async {
    debouncer.cancel(this);
    final generation = ++_generation;
    selectedId.value = null;
    _page = null;
    _error = null;
    notifyListeners();
    if (debounce) {
      debouncer.call(
        this,
        () => _fetch(generation, includeTotal),
        duration: renderThrottleDuration,
      );
    } else {
      await _fetch(generation, includeTotal);
    }
  }

  Future<void> _fetch(int generation, bool includeTotal) async {
    final through = _filter.through;
    try {
      final page = await recorder().query(
        RequestHistoryQuery(
          from: _filter.from,
          to: through == null
              ? null
              : DateTime(through.year, through.month, through.day + 1),
          q: _query,
          hostContains: _filter.host,
          processContains: _filter.process,
          status: _filter.status,
          cursor: _cursors.last,
          includeTotal: includeTotal,
        ),
      );
      if (generation != _generation) {
        return;
      }
      _page = page;
      if (includeTotal) {
        _total = page.total;
      }
    } catch (error) {
      if (generation != _generation) {
        return;
      }
      _error = error;
    }
    notifyListeners();
  }

  void _turnPage(String? next) {
    if (_page == null && _error == null) {
      return;
    }
    if (next == null) {
      if (_cursors.length == 1) {
        return;
      }
      _cursors.removeLast();
    } else {
      _cursors.add(next);
    }
    _read();
  }

  Future<void> chooseFilter(BuildContext context) async {
    final filter = await showFormSheet<_HistoryFilter>(
      context: context,
      builder: (_) => _FilterForm(initial: _filter),
    );
    if (!context.mounted || filter == null) {
      return;
    }
    _filter = filter;
    await refresh();
  }

  Future<void> chooseRetention(BuildContext context) async {
    final settings = await globalState.safeRun(recorder().getSettings);
    if (!context.mounted || settings == null) {
      return;
    }
    final saved = await showFormSheet<bool>(
      context: context,
      builder: (_) => _RetentionForm(initial: settings),
    );
    if (context.mounted && saved == true) {
      await refresh();
    }
  }

  @override
  void dispose() {
    _generation++;
    debouncer.cancel(this);
    selectedId.dispose();
    super.dispose();
  }
}

class RequestHistoryHeader extends StatelessWidget {
  final RequestHistoryController history;

  const RequestHistoryHeader({super.key, required this.history});

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: history,
    builder: (context, _) {
      final l = context.appLocalizations;
      final summary = history._filter.summary(l);
      final total = history._total;
      final previous =
          history._cursors.length > 1 &&
          (history._page != null || history._error != null);
      final next = history._page?.nextCursor ?? '';
      final style = AppTextStyle.footnote.of(context);
      return Padding(
        padding: EdgeInsets.symmetric(horizontal: context.listInsets.margin),
        child: Row(
          children: [
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  if (total != null)
                    Text(l.historyResultCount(total), style: style),
                  if (summary.isNotEmpty)
                    Text(
                      summary,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: style,
                    ),
                ],
              ),
            ),
            IconButton(
              key: ValueKey(('previous', previous)),
              tooltip: l.previousPage,
              onPressed: previous ? () => history._turnPage(null) : null,
              icon: const GlyphIcon(AppGlyphs.chevronBack),
            ),
            Text(l.historyPage(history._cursors.length), style: style),
            IconButton(
              key: ValueKey(('next', next.isNotEmpty)),
              tooltip: l.nextPage,
              onPressed: next.isEmpty ? null : () => history._turnPage(next),
              icon: const GlyphIcon(AppGlyphs.chevronForward),
            ),
          ],
        ),
      );
    },
  );
}

class RequestHistoryList extends StatelessWidget {
  final RequestHistoryController history;
  final ScrollController scrollController;
  final ValueChanged<String> onSelect;

  const RequestHistoryList({
    super.key,
    required this.history,
    required this.scrollController,
    required this.onSelect,
  });

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: history,
    builder: (context, _) {
      final l = context.appLocalizations;
      final page = history._page;
      if (history._error case final error?) {
        return NullStatus(
          illustration: NullStatusIllustration.error,
          label: userFacingErrorMessage(error, l),
          action: TextButton(
            onPressed: () =>
                history._read(includeTotal: history._cursors.length == 1),
            child: Text(l.retry),
          ),
        );
      }
      if (page == null) {
        return const Center(child: ActivityIndicator());
      }
      final entries = page.items;
      if (entries.isEmpty) {
        return NullStatus(
          illustration: NullStatusIllustration.connections,
          label: history._query.isEmpty && history._filter.summary(l).isEmpty
              ? l.noConnectionHistory
              : l.noSearchResults,
        );
      }
      final rows = GroupedMinuteRows<RequestHistoryEntry>(
        recordMinuteGroups(
          entries.reversed.toList(growable: false),
          (entry) => entry.start,
          DateTime.now(),
        ),
        (entry) => ValueKey(entry.id),
      );
      return FloatingScrollbar(
        controller: scrollController,
        hintBuilder: (fraction) =>
            recordAtFraction(entries, fraction).start.showFull,
        child: PrismListView(
          key: ObjectKey(page),
          controller: scrollController,
          padding: context.listInsets.page(
            top: context.contentTopPadding,
            bottom: 16 + context.bottomInset,
          ),
          itemCount: rows.length,
          estimatedItemExtent: recordListEstimatedExtent,
          itemBuilder: (context, index) =>
              switch (rows.rowAt(rows.length - 1 - index)) {
                MinuteHeader(:final key, :final label, :final count) =>
                  RecordMinuteHeader(key: key, label: label, count: count),
                MinuteRecord(:final item, :final position) =>
                  RecordSelected<String>(
                    key: rows.keyOf(item),
                    selected: history.selectedId,
                    holds: (selected) => selected == item.id,
                    builder: (context, selected) => ItemPositionProvider(
                      position: position,
                      child: TrackerInfoItem(
                        trackerInfo: historyTracker(item),
                        archivedStatus: (
                          label: historyStatusLabel(l, item.status),
                          active: item.status == 'active',
                        ),
                        selected: selected,
                        onPressed: () => onSelect(item.id),
                        titleFallback: item.id,
                        detailTitle: l.details(l.connection),
                      ),
                    ),
                  ),
              },
        ),
      );
    },
  );
}
