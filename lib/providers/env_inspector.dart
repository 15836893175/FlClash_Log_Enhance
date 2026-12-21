import 'package:fl_clash/common/system.dart';
import 'package:fl_clash/database/env_audit.dart';
import 'package:fl_clash/database/env_audit_recorder.dart';
import 'package:fl_clash/features/env_inspector/env_checkup.dart';
import 'package:fl_clash/providers/app.dart';
import 'package:fl_clash/providers/config.dart';
import 'package:fl_clash/providers/core.dart';
import 'package:fl_clash/providers/state.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

final envAuditRecorderProvider = Provider<EnvAuditRecorder>((ref) {
  final recorder = EnvAuditRecorder(envAuditDatabase);
  ref.onDispose(recorder.dispose);
  return recorder;
});

class EnvCheckupState {
  final bool running;
  final EnvCheckupReport? report;
  final String? error;

  const EnvCheckupState({this.running = false, this.report, this.error});
}

class EnvCheckupNotifier extends Notifier<EnvCheckupState> {
  var _generation = 0;

  @override
  EnvCheckupState build() => const EnvCheckupState();

  Future<void> run({bool? isDesktop}) async {
    final generation = ++_generation;
    state = EnvCheckupState(running: true, report: state.report);
    try {
      final recorder = ref.read(envAuditRecorderProvider);
      await recorder.ensureLoaded();
      final profileId = ref.read(currentProfileIdProvider);
      final report = await runEnvCheckup(
        core: ref.read(coreHandlerProvider),
        recorder: recorder,
        config: ref.read(patchClashConfigProvider),
        groups: ref.read(groupsProvider),
        isDesktop: isDesktop ?? system.isDesktop,
        systemProxyEnabled: ref.read(networkSettingProvider).systemProxy,
        activeProfile: profileId == null
            ? null
            : ref.read(profileProvider(profileId)),
      );
      if (generation != _generation) {
        return;
      }
      state = EnvCheckupState(running: false, report: report);
    } catch (error) {
      if (generation != _generation) {
        return;
      }
      state = EnvCheckupState(
        running: false,
        report: state.report,
        error: '$error',
      );
    }
  }
}

final envCheckupProvider =
    NotifierProvider<EnvCheckupNotifier, EnvCheckupState>(
      EnvCheckupNotifier.new,
    );
