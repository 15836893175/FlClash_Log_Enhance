import 'dart:async';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/api/core_api.dart';
import 'package:fl_clash/core/api/dto.dart';
import 'package:fl_clash/core/api/mapping.dart';
import 'package:fl_clash/database/request_history.dart';
import 'package:fl_clash/enum/enum.dart';

class RequestHistoryRecorder {
  static const _flushDelay = Duration(milliseconds: 500);
  static const _flushBatchSize = 64;
  static const _pruneInterval = Duration(hours: 1);

  final RequestHistoryStore _store;
  final DateTime Function() _now;
  final String Function() _nextSession;

  final _open = <int, RequestHistoryEntry>{};
  final _pending = <String, RequestHistoryEntry>{};

  String? _session;
  Timer? _flushTimer;
  Timer? _pruneTimer;
  Future<void>? _writeChain;
  var _prunedOnce = false;
  var _disposed = false;

  RequestHistoryRecorder(
    this._store, {
    DateTime Function()? now,
    String Function()? nextSession,
  }) : _now = now ?? DateTime.now,
       _nextSession = nextSession ?? (() => uniqueId);

  void startSession() {
    if (_disposed) {
      return;
    }
    _markOpenInterrupted();
    _session = _nextSession();
  }

  void apply(ConnectionUpdate update) {
    if (_disposed) {
      return;
    }
    _session ??= _nextSession();
    switch (update) {
      case ConnectionsReset(:final snapshot):
        _applyReset(snapshot);
      case ConnectionsChanged(:final delta):
        _applyDelta(delta);
    }
  }

  Future<void> endSession() async {
    _session = null;
    if (_open.isEmpty && _pending.isEmpty) {
      return;
    }
    _markOpenInterrupted();
    await flush();
  }

  Future<void> flush() async {
    _flushTimer?.cancel();
    _flushTimer = null;
    if (_pending.isEmpty) {
      await _writeChain;
      return;
    }
    final batch = _pending.values.toList(growable: false);
    _pending.clear();
    await _enqueue(() => _writeBatch(batch));
  }

  Future<RequestHistoryPage> query(RequestHistoryQuery query) async {
    await flush();
    return _store.query(query);
  }

  Future<RequestHistorySettings> getSettings() => _store.getSettings();

  Future<void> setSettings({required int days, required int maxRecords}) async {
    await flush();
    await _store.setSettings(days: days, maxRecords: maxRecords);
    await _enqueue(() => _store.prune(now: _now()));
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _flushTimer?.cancel();
    _flushTimer = null;
    _pruneTimer?.cancel();
    _pruneTimer = null;
    if (_open.isNotEmpty || _pending.isNotEmpty) {
      _markOpenInterrupted();
      unawaited(flush());
    }
  }

  void _applyReset(ConnectionSnapshot snapshot) {
    final previous = Map.of(_open);
    _open.clear();
    for (final info in snapshot.connections) {
      final known = previous.remove(info.id);
      if (known != null) {
        final updated = _withCounters(known, info.upload, info.download);
        _open[info.id] = updated;
        if (!identical(updated, known)) {
          _stage(updated);
        }
        continue;
      }
      final entry = _entryFromInfo(info);
      if (entry.status == 'active') {
        _open[info.id] = entry;
      }
      _stage(entry);
    }
    for (final gone in previous.values) {
      _stage(gone.copyWith(status: 'interrupted', clearEnd: true));
    }
  }

  void _applyDelta(ConnectionDelta delta) {
    for (final info in delta.opened) {
      final entry = _entryFromInfo(info);
      _open[info.id] = entry;
      _stage(entry);
    }
    for (final counter in delta.counters) {
      final known = _open[counter.id];
      if (known == null) {
        continue;
      }
      final updated = _withCounters(known, counter.upload, counter.download);
      if (!identical(updated, known)) {
        _open[counter.id] = updated;
        _stage(updated);
      }
    }
    if (delta.closed.isEmpty) {
      return;
    }
    final endedById = {
      for (final end in delta.ended) end.id: connectionEndOf(end),
    };
    final fallbackEnd = _now();
    for (final id in delta.closed) {
      final known = _open.remove(id);
      if (known == null) {
        continue;
      }
      final end = endedById[id];
      final failed =
          known.status == 'failed' || end?.reason == ConnectionEndReason.failed;
      final failure = failed
          ? (known.failure.isNotEmpty
                ? known.failure
                : (end?.message.isNotEmpty == true ? end!.message : 'failed'))
          : '';
      _stage(
        known.copyWith(
          status: failed ? 'failed' : 'closed',
          failure: failure,
          end: end?.endedAt ?? fallbackEnd,
        ),
      );
    }
    _open.removeWhere((_, entry) => entry.status != 'active');
  }

  RequestHistoryEntry _entryFromInfo(ConnectionInfo info) {
    final host = info.host?.isNotEmpty == true
        ? info.host!
        : (info.sniffHost ?? '');
    final failure = info.failure;
    final start = DateTime.fromMillisecondsSinceEpoch(info.start);
    return RequestHistoryEntry(
      id: '${_session!}:${info.id}',
      host: host,
      destinationIP: info.destinationIp ?? '',
      destinationPort: '${info.destinationPort}',
      process: info.process ?? '',
      processPath: info.processPath ?? '',
      network: info.network,
      rule: info.rule,
      rulePayload: info.rulePayload,
      chains: List<String>.unmodifiable(info.chains),
      start: start,
      end: failure == null ? null : start,
      upload: info.upload,
      download: info.download,
      status: failure == null ? 'active' : 'failed',
      failure: failure == null
          ? ''
          : (failure.message.isNotEmpty ? failure.message : failure.kind),
    );
  }

  RequestHistoryEntry _withCounters(
    RequestHistoryEntry entry,
    int upload,
    int download,
  ) {
    final nextUpload = upload > entry.upload ? upload : entry.upload;
    final nextDownload = download > entry.download ? download : entry.download;
    if (nextUpload == entry.upload && nextDownload == entry.download) {
      return entry;
    }
    return entry.copyWith(upload: nextUpload, download: nextDownload);
  }

  void _markOpenInterrupted() {
    if (_open.isEmpty) {
      return;
    }
    for (final entry in _open.values) {
      _stage(entry.copyWith(status: 'interrupted', clearEnd: true));
    }
    _open.clear();
  }

  void _stage(RequestHistoryEntry entry) {
    _pending[entry.id] = entry;
    if (_pending.length >= _flushBatchSize) {
      unawaited(flush());
      return;
    }
    _flushTimer ??= Timer(_flushDelay, () {
      _flushTimer = null;
      unawaited(flush());
    });
  }

  Future<void> _writeBatch(List<RequestHistoryEntry> batch) async {
    try {
      await _store.write(batch);
      if (!_prunedOnce) {
        _prunedOnce = true;
        _schedulePrune();
        await _store.prune(now: _now());
      }
    } catch (error) {
      commonPrint.log(
        'request history write: $error',
        logLevel: LogLevel.warning,
      );
    }
  }

  void _schedulePrune() {
    if (_disposed || _pruneTimer != null) {
      return;
    }
    _pruneTimer = Timer.periodic(_pruneInterval, (_) {
      unawaited(
        _enqueue(() async {
          try {
            await _store.prune(now: _now());
          } catch (error) {
            commonPrint.log(
              'request history prune: $error',
              logLevel: LogLevel.warning,
            );
          }
        }),
      );
    });
  }

  Future<void> _enqueue(Future<void> Function() task) {
    final previous = _writeChain;
    final next = previous == null ? task() : previous.then((_) => task());
    _writeChain = next.catchError((Object _) {});
    return next;
  }
}
