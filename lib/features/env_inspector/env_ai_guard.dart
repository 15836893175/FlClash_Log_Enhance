import 'package:fl_clash/database/env_audit.dart';

const coreAiGuardFamilyIds = <String>{'claude', 'openai', 'gemini', 'ai_flags'};

bool isCoreAiGuardFamily(String familyId) =>
    coreAiGuardFamilyIds.contains(familyId);

class EnvGuardSettings {
  final bool alertEnabled;
  final bool autoCloseLeakingAi;

  const EnvGuardSettings({
    this.alertEnabled = true,
    this.autoCloseLeakingAi = false,
  });

  EnvGuardSettings copyWith({bool? alertEnabled, bool? autoCloseLeakingAi}) =>
      EnvGuardSettings(
        alertEnabled: alertEnabled ?? this.alertEnabled,
        autoCloseLeakingAi: autoCloseLeakingAi ?? this.autoCloseLeakingAi,
      );

  @override
  bool operator ==(Object other) =>
      other is EnvGuardSettings &&
      other.alertEnabled == alertEnabled &&
      other.autoCloseLeakingAi == autoCloseLeakingAi;

  @override
  int get hashCode => Object.hash(alertEnabled, autoCloseLeakingAi);
}

class EnvLiveLeakAlert {
  final int connectionId;
  final EnvAuditEvent event;
  final bool isCoreAi;

  const EnvLiveLeakAlert({
    required this.connectionId,
    required this.event,
    required this.isCoreAi,
  });
}

typedef EnvGuardDecision = ({
  List<int> closeConnectionIds,
  List<EnvLiveLeakAlert> bannerAlerts,
});

class EnvAiGuardController {
  static const defaultCooldown = Duration(seconds: 15);

  final Duration cooldown;
  final _lastNotifiedAt = <String, DateTime>{};

  EnvAiGuardController({this.cooldown = defaultCooldown});

  EnvGuardDecision evaluate(
    List<EnvLiveLeakAlert> alerts, {
    required EnvGuardSettings settings,
    DateTime? now,
  }) {
    if (alerts.isEmpty) {
      return (closeConnectionIds: const [], bannerAlerts: const []);
    }
    final clock = now ?? DateTime.now();
    final closeIds = <int>{};
    final banners = <EnvLiveLeakAlert>[];
    for (final alert in alerts) {
      if (!alert.isCoreAi) {
        continue;
      }
      final isDirectLeak = alert.event.kind == EnvLeakKind.sensitiveDirect;
      final isDrift = alert.event.kind == EnvLeakKind.sensitiveExitDrift;
      if (!isDirectLeak && !isDrift) {
        continue;
      }
      if (settings.autoCloseLeakingAi &&
          isDirectLeak &&
          alert.connectionId > 0) {
        closeIds.add(alert.connectionId);
      }
      if (!settings.alertEnabled) {
        continue;
      }
      final key = '${alert.event.familyId}:${alert.event.kind.id}';
      final prev = _lastNotifiedAt[key];
      if (prev != null && clock.difference(prev) < cooldown) {
        continue;
      }
      _lastNotifiedAt[key] = clock;
      banners.add(alert);
    }
    return (
      closeConnectionIds: closeIds.toList(growable: false),
      bannerAlerts: banners,
    );
  }
}
