import 'dart:async';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/api/core_api.dart';
import 'package:fl_clash/database/env_audit.dart';
import 'package:fl_clash/database/request_history.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/features/env_inspector/env_ai_guard.dart';
import 'package:fl_clash/features/env_inspector/env_watch_rules.dart';
import 'package:fl_clash/models/models.dart';
import 'package:flutter/foundation.dart';

class FamilyObservation {
  final String familyId;
  final String lastExit;
  final List<String> lastChains;
  final DateTime lastSeen;
  final Set<String> recentHosts;
  final Set<String> recentExits;

  const FamilyObservation({
    required this.familyId,
    required this.lastExit,
    required this.lastChains,
    required this.lastSeen,
    required this.recentHosts,
    required this.recentExits,
  });
}

class EnvAuditRecorder extends ChangeNotifier {
  static const _flushDelay = Duration(milliseconds: 600);
  static const _driftWindow = Duration(minutes: 30);
  static const _maxBatch = 64;

  final EnvAuditStore _store;

  final _pending = <EnvAuditEvent>[];
  final _observations = <String, FamilyObservation>{};
  String _lastGoogleAuthExit = '';
  List<String> _customDomains = const [];
  var _customLoaded = false;
  var _version = 0;
  var _disposed = false;
  Timer? _flushTimer;
  Future<void>? _writeChain;

  EnvAuditRecorder(this._store);

  int get version => _version;

  List<String> get customDomains => _customDomains;

  Map<String, FamilyObservation> get observations =>
      Map.unmodifiable(_observations);

  String get lastGoogleAuthExit => _lastGoogleAuthExit;

  Future<void> ensureLoaded() async {
    if (_customLoaded || _disposed) {
      return;
    }
    _customLoaded = true;
    try {
      _customDomains = await _store.listCustomDomains();
      _bump();
    } catch (error) {
      _customLoaded = false;
      commonPrint.log(
        'env audit load domains: $error',
        logLevel: LogLevel.warning,
      );
    }
  }

  List<EnvLiveLeakAlert> applyConnections(ConnectionUpdate update) {
    if (_disposed) {
      return const [];
    }
    final isLiveDelta = update is ConnectionsChanged;
    final items = switch (update) {
      ConnectionsReset(:final snapshot) => snapshot.connections,
      ConnectionsChanged(:final delta) => delta.opened,
    };
    if (items.isEmpty) {
      return const [];
    }
    var observedChanged = false;
    final alerts = <EnvLiveLeakAlert>[];
    for (final info in items) {
      final host = info.host?.isNotEmpty == true
          ? info.host!
          : (info.sniffHost ?? '');
      final record = EnvConnectionRecord(
        host: host,
        destinationIp: info.destinationIp ?? '',
        destinationPort: '${info.destinationPort}',
        network: info.network,
        process: info.process ?? '',
        rule: info.rule,
        chains: info.chains,
        timestamp: DateTime.fromMillisecondsSinceEpoch(info.start),
      );
      final (:changed, :events) = _inspectRecord(record);
      if (changed) {
        observedChanged = true;
      }
      if (isLiveDelta && events.isNotEmpty) {
        for (final event in events) {
          alerts.add(
            EnvLiveLeakAlert(
              connectionId: info.id,
              event: event,
              isCoreAi: isCoreAiGuardFamily(event.familyId),
            ),
          );
        }
      }
    }
    if (observedChanged) {
      _bump();
    }
    return alerts;
  }

  void applyDnsQueries(List<DnsQuery> queries) {
    if (_disposed || queries.isEmpty) {
      return;
    }
    for (final query in queries) {
      final event = evaluateDnsLeak(query, customDomains: _customDomains);
      if (event != null) {
        _stage(event);
      }
    }
  }

  Future<int> scanRequestHistory(
    RequestHistoryStore history, {
    int limit = 1000,
  }) async {
    await ensureLoaded();
    final collected = <RequestHistoryEntry>[];
    var cursor = '';
    while (collected.length < limit) {
      final remaining = limit - collected.length;
      final pageSize = remaining > 500 ? 500 : remaining;
      final page = await history.query(
        RequestHistoryQuery(cursor: cursor, limit: pageSize),
      );
      if (page.items.isEmpty) {
        break;
      }
      collected.addAll(page.items);
      if (page.nextCursor.isEmpty) {
        break;
      }
      cursor = page.nextCursor;
    }
    final entries = collected.reversed.toList(growable: false);
    final lastExitByFamily = <String, ({String exit, DateTime at})>{};
    final found = <EnvAuditEvent>[];

    for (final entry in entries) {
      final record = EnvConnectionRecord(
        host: entry.host,
        destinationIp: entry.destinationIP,
        destinationPort: entry.destinationPort,
        network: entry.network,
        process: entry.process,
        rule: entry.rule,
        chains: entry.chains,
        timestamp: entry.start,
      );
      final familyId = matchWatchedFamilyId(
        record.host,
        customDomains: _customDomains,
      );
      String? previousExit;
      if (familyId != null) {
        final prev = lastExitByFamily[familyId];
        if (prev != null &&
            record.timestamp.difference(prev.at) <= _driftWindow) {
          previousExit = prev.exit;
        }
      }
      final events = evaluateConnectionLeak(
        record,
        customDomains: _customDomains,
        previousFamilyExit: previousExit,
      );
      found.addAll(events);
      if (familyId != null &&
          !isRejectedOutbound(record.chains) &&
          !isDirectOutbound(record.chains)) {
        final exit = exitNodeOf(record.chains);
        if (exit.isNotEmpty) {
          lastExitByFamily[familyId] = (exit: exit, at: record.timestamp);
        }
      }
    }
    if (found.isNotEmpty) {
      await _enqueue(() => _store.recordEvents(found));
      _bump();
    }
    return found.length;
  }

  Future<void> recordExitSnapshot(EnvExitSnapshot snapshot) async {
    if (_disposed) {
      return;
    }
    await _enqueue(() => _store.recordExitSnapshot(snapshot));
    _bump();
  }

  Future<List<EnvAuditEvent>> queryEvents([
    EnvAuditQuery query = const EnvAuditQuery(),
  ]) async {
    await flush();
    return _store.queryEvents(query);
  }

  Future<EnvAuditStats> stats() async {
    await flush();
    return _store.stats();
  }

  Future<List<EnvExitSnapshot>> queryExitSnapshots({
    String target = '',
    int limit = 100,
  }) async {
    await flush();
    return _store.queryExitSnapshots(target: target, limit: limit);
  }

  Future<void> clearEvents() async {
    _pending.clear();
    _flushTimer?.cancel();
    _flushTimer = null;
    await _enqueue(_store.clearEvents);
    _bump();
  }

  Future<void> clearExitSnapshots() async {
    await _enqueue(_store.clearExitSnapshots);
    _bump();
  }

  Future<void> addCustomDomain(String domain) async {
    final normalized = normalizeWatchedDomain(domain);
    if (normalized.isEmpty) {
      return;
    }
    await _enqueue(() => _store.addCustomDomain(normalized));
    _customDomains = await _store.listCustomDomains();
    _customLoaded = true;
    _bump();
  }

  Future<void> removeCustomDomain(String domain) async {
    final normalized = normalizeWatchedDomain(domain);
    if (normalized.isEmpty) {
      return;
    }
    await _enqueue(() => _store.removeCustomDomain(normalized));
    _customDomains = await _store.listCustomDomains();
    _customLoaded = true;
    _bump();
  }

  Future<void> flush() async {
    _flushTimer?.cancel();
    _flushTimer = null;
    if (_pending.isEmpty) {
      await _writeChain;
      return;
    }
    final batch = List<EnvAuditEvent>.of(_pending);
    _pending.clear();
    await _enqueue(() => _writeBatch(batch));
    _bump();
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _flushTimer?.cancel();
    _flushTimer = null;
    if (_pending.isNotEmpty) {
      unawaited(flush());
    }
    super.dispose();
  }

  ({bool changed, List<EnvAuditEvent> events}) _inspectRecord(
    EnvConnectionRecord record,
  ) {
    final familyId = matchWatchedFamilyId(
      record.host,
      customDomains: _customDomains,
    );
    final prev = familyId == null ? null : _observations[familyId];
    final previousExit =
        prev != null &&
            record.timestamp.difference(prev.lastSeen).abs() <= _driftWindow
        ? prev.lastExit
        : null;
    final events = evaluateConnectionLeak(
      record,
      customDomains: _customDomains,
      previousFamilyExit: previousExit,
    );
    for (final event in events) {
      _stage(event);
    }
    if (!isRejectedOutbound(record.chains) && isGoogleAuthHost(record.host)) {
      final authExit = exitNodeOf(record.chains);
      if (authExit.isNotEmpty) {
        _lastGoogleAuthExit = authExit;
      }
    }
    if (familyId == null || isRejectedOutbound(record.chains)) {
      return (changed: false, events: events);
    }
    final outbound = exitNodeOf(record.chains);
    if (outbound.isEmpty) {
      return (changed: false, events: events);
    }
    final nextHosts = {
      ...?prev?.recentHosts,
      if (record.host.isNotEmpty) record.host,
    };
    final nextExits = {...?prev?.recentExits, outbound};
    _observations[familyId] = FamilyObservation(
      familyId: familyId,
      lastExit: isDirectOutbound(record.chains)
          ? (prev?.lastExit ?? '')
          : outbound,
      lastChains: List<String>.unmodifiable(record.chains),
      lastSeen: record.timestamp.isAfter(prev?.lastSeen ?? DateTime(1970))
          ? record.timestamp
          : prev!.lastSeen,
      recentHosts: nextHosts.take(12).toSet(),
      recentExits: nextExits.take(8).toSet(),
    );
    return (changed: true, events: events);
  }

  void _stage(EnvAuditEvent event) {
    _pending.add(event);
    if (_pending.length >= _maxBatch) {
      unawaited(flush());
      return;
    }
    _flushTimer ??= Timer(_flushDelay, () {
      _flushTimer = null;
      unawaited(flush());
    });
  }

  Future<void> _writeBatch(List<EnvAuditEvent> batch) async {
    try {
      await _store.recordEvents(batch);
    } catch (error) {
      commonPrint.log('env audit write: $error', logLevel: LogLevel.warning);
    }
  }

  Future<void> _enqueue(Future<void> Function() task) {
    final previous = _writeChain ?? Future<void>.value();
    late final Future<void> next;
    next = previous.then((_) => task()).whenComplete(() {
      if (identical(_writeChain, next)) {
        _writeChain = null;
      }
    });
    _writeChain = next;
    return next;
  }

  void _bump() {
    if (_disposed) {
      return;
    }
    _version++;
    notifyListeners();
  }
}
