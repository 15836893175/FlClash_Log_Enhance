import 'dart:convert';
import 'dart:io';

import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:path/path.dart' as p;

enum EnvApiEndpointStatus { ok, blocked, unreachable, skipped }

class EnvApiProbeReading {
  final String host;
  final EnvApiEndpointStatus status;
  final int statusCode;
  final int delayMs;
  final String cfPop;
  final String via;
  final String error;

  const EnvApiProbeReading({
    this.host = 'api.anthropic.com',
    this.status = EnvApiEndpointStatus.skipped,
    this.statusCode = 0,
    this.delayMs = 0,
    this.cfPop = '',
    this.via = '',
    this.error = '',
  });

  bool get ok => status == EnvApiEndpointStatus.ok;
}

enum EnvClaudeProxyStatus { none, listening, unreachable, nonLoopback }

class EnvClaudeProxyCheck {
  final EnvClaudeProxyStatus status;
  final String envKey;
  final String host;
  final int port;
  final String scheme;
  final bool subscriptionUntrusted;

  const EnvClaudeProxyCheck({
    this.status = EnvClaudeProxyStatus.none,
    this.envKey = '',
    this.host = '',
    this.port = 0,
    this.scheme = '',
    this.subscriptionUntrusted = false,
  });

  bool get configured => status != EnvClaudeProxyStatus.none;

  String get endpoint => host.isNotEmpty && port > 0 ? '$host:$port' : host;
}

class EnvWslCheck {
  final bool installed;
  final bool mirrored;
  final bool configExists;
  final int distroCount;

  const EnvWslCheck({
    this.installed = false,
    this.mirrored = false,
    this.configExists = false,
    this.distroCount = 0,
  });

  bool get needsMirroredMode => installed && !mirrored;
}

class EnvDesktopProbeBundle {
  final EnvApiProbeReading anthropicApi;
  final EnvClaudeProxyCheck claudeProxy;
  final EnvWslCheck wsl;

  const EnvDesktopProbeBundle({
    this.anthropicApi = const EnvApiProbeReading(),
    this.claudeProxy = const EnvClaudeProxyCheck(),
    this.wsl = const EnvWslCheck(),
  });
}

typedef ParsedClaudeProxy = ({
  String envKey,
  String scheme,
  String host,
  int port,
  bool isLoopback,
});

const _claudeProxyKeys = ['HTTPS_PROXY', 'HTTP_PROXY', 'ALL_PROXY'];

ParsedClaudeProxy? parseClaudeSettingsProxy(String content) {
  if (content.trim().isEmpty) {
    return null;
  }
  try {
    final decoded = jsonDecode(content);
    if (decoded is! Map) {
      return null;
    }
    final env = decoded['env'];
    if (env is! Map) {
      return null;
    }
    final normalized = <String, String>{};
    for (final entry in env.entries) {
      final key = '${entry.key}'.trim().toUpperCase();
      final value = '${entry.value ?? ''}'.trim();
      if (value.isNotEmpty) {
        normalized[key] = value;
      }
    }
    for (final key in _claudeProxyKeys) {
      final raw = normalized[key];
      if (raw == null || raw.isEmpty) {
        continue;
      }
      final withScheme = raw.contains('://') ? raw : 'http://$raw';
      final uri = Uri.tryParse(withScheme);
      if (uri == null || uri.host.isEmpty) {
        continue;
      }
      final scheme = uri.scheme.toLowerCase();
      final host = uri.host.toLowerCase();
      final port = uri.hasPort
          ? uri.port
          : switch (scheme) {
              'https' => 443,
              'socks5' || 'socks5h' || 'socks' => 1080,
              _ => 80,
            };
      final loopback =
          host == '127.0.0.1' || host == 'localhost' || host == '::1';
      return (
        envKey: key,
        scheme: scheme,
        host: host,
        port: port,
        isLoopback: loopback,
      );
    }
  } catch (_) {}
  return null;
}

bool parseWslConfigMirrored(String content) {
  var inWsl2 = false;
  for (final raw in content.split(RegExp(r'\r?\n'))) {
    final line = raw.split(RegExp(r'[#;]')).first.trim();
    if (line.isEmpty) {
      continue;
    }
    if (line.startsWith('[') && line.endsWith(']')) {
      final section = line.substring(1, line.length - 1).trim().toLowerCase();
      inWsl2 = section == 'wsl2';
      continue;
    }
    if (!inWsl2) {
      continue;
    }
    final eq = line.indexOf('=');
    if (eq <= 0) {
      continue;
    }
    final key = line.substring(0, eq).trim().toLowerCase();
    final value = line.substring(eq + 1).trim().toLowerCase();
    if (key == 'networkingmode') {
      return value == 'mirrored';
    }
  }
  return false;
}

EnvApiProbeReading parseAnthropicApiResponse({
  required int statusCode,
  String cfRay = '',
  int delayMs = 0,
  String via = '',
}) {
  final pop = _extractCfPop(cfRay);
  if (statusCode == 403 || statusCode == 451) {
    return EnvApiProbeReading(
      status: EnvApiEndpointStatus.blocked,
      statusCode: statusCode,
      delayMs: delayMs,
      cfPop: pop,
      via: via,
      error: 'HTTP $statusCode',
    );
  }
  if (statusCode >= 200 && statusCode < 500) {
    return EnvApiProbeReading(
      status: EnvApiEndpointStatus.ok,
      statusCode: statusCode,
      delayMs: delayMs,
      cfPop: pop,
      via: via,
    );
  }
  return EnvApiProbeReading(
    status: EnvApiEndpointStatus.unreachable,
    statusCode: statusCode,
    delayMs: delayMs,
    cfPop: pop,
    via: via,
    error: 'HTTP $statusCode',
  );
}

String _extractCfPop(String cfRay) {
  final trimmed = cfRay.trim();
  final dash = trimmed.lastIndexOf('-');
  if (dash < 0 || dash + 1 >= trimmed.length) {
    return '';
  }
  return trimmed.substring(dash + 1).toUpperCase();
}

String? _userHomeDir([Map<String, String>? environment]) {
  final env = environment ?? Platform.environment;
  if (Platform.isWindows) {
    final profile = env['USERPROFILE']?.trim();
    if (profile != null && profile.isNotEmpty) {
      return profile;
    }
  }
  final home = env['HOME']?.trim();
  return home != null && home.isNotEmpty ? home : null;
}

Future<bool> _tcpPortReachable(String host, int port) async {
  try {
    final socket = await Socket.connect(
      host,
      port,
      timeout: const Duration(milliseconds: 500),
    );
    socket.destroy();
    return true;
  } catch (_) {
    return false;
  }
}

Future<EnvClaudeProxyCheck> probeClaudeSettingsProxy({
  String? settingsPath,
  bool subscriptionUntrusted = false,
  Future<bool> Function(String host, int port)? canConnect,
}) async {
  final path =
      settingsPath ??
      (_userHomeDir() == null
          ? null
          : p.join(_userHomeDir()!, '.claude', 'settings.json'));
  if (path == null) {
    return const EnvClaudeProxyCheck();
  }
  final file = File(path);
  if (!file.existsSync()) {
    return const EnvClaudeProxyCheck();
  }
  String content;
  try {
    content = await file.readAsString();
  } catch (_) {
    return const EnvClaudeProxyCheck();
  }
  final parsed = parseClaudeSettingsProxy(content);
  if (parsed == null) {
    return const EnvClaudeProxyCheck();
  }
  if (!parsed.isLoopback) {
    return EnvClaudeProxyCheck(
      status: EnvClaudeProxyStatus.nonLoopback,
      envKey: parsed.envKey,
      host: parsed.host,
      port: parsed.port,
      scheme: parsed.scheme,
      subscriptionUntrusted: subscriptionUntrusted,
    );
  }
  final reachable = await (canConnect ?? _tcpPortReachable)(
    parsed.host,
    parsed.port,
  );
  return EnvClaudeProxyCheck(
    status: reachable
        ? EnvClaudeProxyStatus.listening
        : EnvClaudeProxyStatus.unreachable,
    envKey: parsed.envKey,
    host: parsed.host,
    port: parsed.port,
    scheme: parsed.scheme,
    subscriptionUntrusted: subscriptionUntrusted,
  );
}

Future<EnvApiProbeReading> probeAnthropicApi({
  EnvClaudeProxyCheck claudeProxy = const EnvClaudeProxyCheck(),
}) async {
  final useHttpProxy =
      claudeProxy.status == EnvClaudeProxyStatus.listening &&
      (claudeProxy.scheme == 'http' || claudeProxy.scheme == 'https');
  final via = useHttpProxy ? claudeProxy.endpoint : 'TUN/host';
  final watch = Stopwatch()..start();
  final client = HttpClient()
    ..connectionTimeout = const Duration(seconds: 5)
    ..findProxy = (_) => useHttpProxy
        ? 'PROXY ${claudeProxy.host}:${claudeProxy.port}'
        : 'DIRECT';
  try {
    final req = await client
        .getUrl(Uri.parse('https://api.anthropic.com/'))
        .timeout(const Duration(seconds: 5));
    req.headers.set(HttpHeaders.userAgentHeader, 'FlClash-EnvInspector/1.0');
    final resp = await req.close().timeout(const Duration(seconds: 5));
    await resp.drain<void>();
    watch.stop();
    return parseAnthropicApiResponse(
      statusCode: resp.statusCode,
      cfRay: resp.headers.value('cf-ray') ?? '',
      delayMs: watch.elapsedMilliseconds,
      via: via,
    );
  } catch (error) {
    watch.stop();
    return EnvApiProbeReading(
      status: EnvApiEndpointStatus.unreachable,
      delayMs: watch.elapsedMilliseconds,
      via: via,
      error: _shortNetError(error),
    );
  } finally {
    client.close(force: true);
  }
}

String _shortNetError(Object error) {
  final text = '$error'.replaceAll(RegExp(r'\s+'), ' ').trim();
  if (text.length <= 80) {
    return text;
  }
  return '${text.substring(0, 77)}...';
}

Future<int> _queryWindowsWslDistroCount() async {
  if (!Platform.isWindows) {
    return 0;
  }
  try {
    final result = await Process.run('reg', const [
      'query',
      r'HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss',
    ]).timeout(const Duration(milliseconds: 1500));
    if (result.exitCode != 0) {
      return 0;
    }
    final out = '${result.stdout}';
    return RegExp(
      r'\\Lxss\\\{[^}]+\}',
      caseSensitive: false,
    ).allMatches(out).length;
  } catch (_) {
    return 0;
  }
}

Future<EnvWslCheck> probeWindowsWsl({
  String? userHome,
  Future<int> Function()? countDistros,
}) async {
  if (!Platform.isWindows && countDistros == null) {
    return const EnvWslCheck();
  }
  final distros = await (countDistros ?? _queryWindowsWslDistroCount)();
  if (distros <= 0) {
    return const EnvWslCheck();
  }
  final home = userHome ?? _userHomeDir();
  if (home == null) {
    return EnvWslCheck(installed: true, distroCount: distros);
  }
  final configFile = File(p.join(home, '.wslconfig'));
  if (!configFile.existsSync()) {
    return EnvWslCheck(installed: true, distroCount: distros);
  }
  try {
    final content = await configFile.readAsString();
    return EnvWslCheck(
      installed: true,
      configExists: true,
      mirrored: parseWslConfigMirrored(content),
      distroCount: distros,
    );
  } catch (_) {
    return EnvWslCheck(
      installed: true,
      configExists: true,
      distroCount: distros,
    );
  }
}

Future<EnvDesktopProbeBundle> runDesktopProbes({
  required bool isDesktop,
  Profile? activeProfile,
}) async {
  if (!isDesktop) {
    return const EnvDesktopProbeBundle();
  }
  final untrustedUrlProfile =
      activeProfile != null &&
      activeProfile.type == ProfileType.url &&
      !activeProfile.trustInbounds;
  final claudeProxy = await probeClaudeSettingsProxy(
    subscriptionUntrusted: untrustedUrlProfile,
  );
  final (anthropicApi, wsl) = await (
    probeAnthropicApi(claudeProxy: claudeProxy),
    probeWindowsWsl(),
  ).wait;
  return EnvDesktopProbeBundle(
    anthropicApi: anthropicApi,
    claudeProxy: claudeProxy,
    wsl: wsl,
  );
}
