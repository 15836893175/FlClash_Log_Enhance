import 'dart:async';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/database/env_audit.dart';
import 'package:fl_clash/database/env_audit_recorder.dart';
import 'package:fl_clash/database/request_history.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/features/env_inspector/env_inspector.dart';
import 'package:fl_clash/providers/config.dart';
import 'package:fl_clash/providers/env_inspector.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

enum _EnvInspectorTab { overview, watchlist, leaks, exitLog }

class EnvInspectorView extends ConsumerStatefulWidget {
  const EnvInspectorView({super.key});

  @override
  ConsumerState<EnvInspectorView> createState() => _EnvInspectorViewState();
}

class _EnvInspectorViewState extends ConsumerState<EnvInspectorView> {
  static const _segmentWidth = 420.0;

  late final EnvAuditRecorder _recorder = ref.read(envAuditRecorderProvider);
  var _tab = _EnvInspectorTab.overview;
  var _leakFilter = EnvLeakFilter.all;
  var _familyFilter = '';
  var _search = '';
  var _scanningHistory = false;
  var _loadSeq = 0;

  var _stats = const EnvAuditStats();
  List<EnvAuditEvent> _events = const [];
  List<EnvExitSnapshot> _snapshots = const [];

  @override
  void initState() {
    super.initState();
    _recorder.addListener(_onRecorderChanged);
    unawaited(_initLoad());
  }

  @override
  void dispose() {
    _recorder.removeListener(_onRecorderChanged);
    super.dispose();
  }

  Future<void> _initLoad() async {
    await _recorder.ensureLoaded();
    await _reloadAuditData();
  }

  void _onRecorderChanged() {
    if (!mounted) {
      return;
    }
    unawaited(_reloadAuditData());
  }

  Future<void> _reloadAuditData() async {
    final seq = ++_loadSeq;
    try {
      final (stats, events, snapshots) = await (
        _recorder.stats(),
        _recorder.queryEvents(
          EnvAuditQuery(
            kinds: _leakFilter.kinds,
            familyId: _familyFilter,
            search: _search,
          ),
        ),
        _recorder.queryExitSnapshots(),
      ).wait;
      if (!mounted || seq != _loadSeq) {
        return;
      }
      setState(() {
        _stats = stats;
        _events = events;
        _snapshots = snapshots;
      });
    } catch (error) {
      commonPrint.log('env inspector load: $error', logLevel: LogLevel.warning);
    }
  }

  Future<void> _runCheckup() async {
    await ref.read(envCheckupProvider.notifier).run();
    if (mounted) {
      await _reloadAuditData();
    }
  }

  Future<void> _scanHistory() async {
    if (_scanningHistory) {
      return;
    }
    setState(() => _scanningHistory = true);
    try {
      final found = await _recorder.scanRequestHistory(requestHistoryDatabase);
      if (!mounted) {
        return;
      }
      await _reloadAuditData();
      if (!mounted) {
        return;
      }
      dialogs.showBanner(
        context.appLocalizations.envScanHistoryDone(found),
        level: found > 0 ? BannerLevel.warning : BannerLevel.info,
      );
    } finally {
      if (mounted) {
        setState(() => _scanningHistory = false);
      }
    }
  }

  Future<void> _addCustomDomain() async {
    final l = context.appLocalizations;
    final raw = await dialogs.showCommonDialog<String>(
      context: context,
      child: InputDialog(
        title: l.envAddCustomDomain,
        value: '',
        labelText: l.envCustomDomainHint,
        keyboardType: TextInputType.url,
        inputFormatters: TextInputLimits.limit(TextInputLimits.domain),
        validator: (value) {
          final normalized = normalizeWatchedDomain(value ?? '');
          if (normalized.isEmpty || !normalized.contains('.')) {
            return l.envCustomDomainHint;
          }
          return null;
        },
      ),
    );
    if (!mounted || raw == null) {
      return;
    }
    await _recorder.addCustomDomain(raw);
  }

  Future<void> _removeCustomDomain(String domain) async {
    await _recorder.removeCustomDomain(domain);
  }

  Future<void> _clearActiveLog() async {
    final l = context.appLocalizations;
    final isExit = _tab == _EnvInspectorTab.exitLog;
    final ok = await dialogs.showMessage(
      context: context,
      title: l.tip,
      message: TextSpan(
        text: isExit ? l.envClearExitsConfirm : l.envClearLeaksConfirm,
      ),
      destructive: true,
      confirmText: l.delete,
    );
    if (ok != true || !mounted) {
      return;
    }
    if (isExit) {
      await _recorder.clearExitSnapshots();
    } else {
      await _recorder.clearEvents();
    }
  }

  void _openFamilyLeaks(String familyId) {
    setState(() {
      _tab = _EnvInspectorTab.leaks;
      _familyFilter = familyId;
      _leakFilter = EnvLeakFilter.all;
    });
    unawaited(_reloadAuditData());
  }

  void _handleSearch(String value) {
    final next = value.trim();
    if (next == _search) {
      return;
    }
    _search = next;
    unawaited(_reloadAuditData());
  }

  Future<void> _copyAiPrompt(EnvCheckupReport report) async {
    final prompt = EnvPromptExporter.build(
      l: context.appLocalizations,
      report: report,
      config: ref.read(patchClashConfigProvider),
      isDesktop: system.isDesktop,
      recentLeaks: _events,
    );
    await dialogs.copy(prompt);
  }

  Future<void> _copyHardeningSnippet(
    EnvCheckupReport report, {
    required bool jsScript,
  }) async {
    final snippets = EnvHardeningSnippets.build(
      report: report,
      observations: _recorder.observations,
      recentLeaks: _events,
    );
    await dialogs.copy(jsScript ? snippets.script : snippets.yaml);
  }

  Widget _buildTabBody(
    EnvCheckupState checkup,
    EnvGuardSettings guardSettings,
  ) {
    final report = checkup.report;
    return switch (_tab) {
      _EnvInspectorTab.overview => EnvOverviewTab(
        state: checkup,
        auditStats: _stats,
        guardSettings: guardSettings,
        isDesktop: system.isDesktop,
        onRunCheckup: () => unawaited(_runCheckup()),
        onCopyAiPrompt: report == null
            ? null
            : () => unawaited(_copyAiPrompt(report)),
        onCopyYamlPatch: report == null
            ? null
            : () => unawaited(_copyHardeningSnippet(report, jsScript: false)),
        onCopyJsScript: report == null
            ? null
            : () => unawaited(_copyHardeningSnippet(report, jsScript: true)),
        onToggleGuardAlert: (value) => unawaited(
          ref.read(envGuardSettingsProvider.notifier).setAlertEnabled(value),
        ),
        onToggleGuardAutoClose: (value) => unawaited(
          ref
              .read(envGuardSettingsProvider.notifier)
              .setAutoCloseLeakingAi(value),
        ),
      ),
      _EnvInspectorTab.watchlist => EnvWatchlistTab(
        report: checkup.report,
        auditStats: _stats,
        observations: _recorder.observations,
        customDomains: _recorder.customDomains,
        onOpenFamilyLeaks: _openFamilyLeaks,
        onAddCustomDomain: () => unawaited(_addCustomDomain()),
        onRemoveCustomDomain: (domain) =>
            unawaited(_removeCustomDomain(domain)),
      ),
      _EnvInspectorTab.leaks => EnvLeaksTab(
        events: _events,
        filter: _leakFilter,
        familyFilter: _familyFilter,
        scanningHistory: _scanningHistory,
        onFilterChanged: (filter) {
          setState(() => _leakFilter = filter);
          unawaited(_reloadAuditData());
        },
        onClearFamilyFilter: () {
          setState(() => _familyFilter = '');
          unawaited(_reloadAuditData());
        },
        onScanHistory: () => unawaited(_scanHistory()),
      ),
      _EnvInspectorTab.exitLog => EnvExitLogTab(snapshots: _snapshots),
    };
  }

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    final checkup = ref.watch(envCheckupProvider);
    final guardSettings = ref.watch(envGuardSettingsProvider);
    final showClear =
        (_tab == _EnvInspectorTab.leaks && _events.isNotEmpty) ||
        (_tab == _EnvInspectorTab.exitLog && _snapshots.isNotEmpty);

    return Scaffold(
      title: PageLabel.envInspector.label,
      searchState: _tab == _EnvInspectorTab.leaks
          ? AppBarSearchState(onSearch: _handleSearch)
          : null,
      iconActions: [
        IconButtonData(
          glyph: AppGlyphs.refresh,
          tooltip: l.envRunCheckup,
          isLoading: checkup.running,
          onPressed: checkup.running ? null : () => unawaited(_runCheckup()),
        ),
        if (_tab == _EnvInspectorTab.watchlist)
          IconButtonData(
            glyph: AppGlyphs.add,
            tooltip: l.envAddCustomDomain,
            onPressed: () => unawaited(_addCustomDomain()),
          ),
        if (showClear)
          IconButtonData(
            glyph: AppGlyphs.delete,
            tooltip: l.delete,
            onPressed: () => unawaited(_clearActiveLog()),
          ),
      ],
      body: Builder(
        builder: (context) {
          final horizontal = context.listInsets.margin;
          final segments = SegmentedControl<_EnvInspectorTab>(
            segments: [
              (_EnvInspectorTab.overview, l.envTabOverview),
              (_EnvInspectorTab.watchlist, l.envTabWatchlist),
              (_EnvInspectorTab.leaks, l.envTabLeaks),
              (_EnvInspectorTab.exitLog, l.envTabExitLog),
            ],
            value: _tab,
            onChanged: (next) {
              setState(() => _tab = next);
              if (next == _EnvInspectorTab.leaks ||
                  next == _EnvInspectorTab.exitLog) {
                unawaited(_reloadAuditData());
              }
            },
          );
          return Column(
            children: [
              Padding(
                padding: EdgeInsets.fromLTRB(
                  horizontal,
                  context.contentTopPadding,
                  horizontal,
                  8,
                ),
                child: Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: _segmentWidth),
                    child: segments,
                  ),
                ),
              ),
              Expanded(child: _buildTabBody(checkup, guardSettings)),
            ],
          );
        },
      ),
    );
  }
}
