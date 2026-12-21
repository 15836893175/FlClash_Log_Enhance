import 'package:fl_clash/features/env_inspector/env_watch_rules.dart';
import 'package:yaml/yaml.dart';

enum EnvRuleAuditSource { none, profileYaml, liveRules }

class EnvRuleAudit {
  final bool hasRules;
  final EnvRuleAuditSource source;
  final bool matchIsDirect;
  final bool desktopGeoipCnMissingNoResolve;
  final bool lanMissingNoResolve;
  final bool wechatMainProcessDirect;
  final bool quicBlocked;
  final List<String> domesticDoh3Upstreams;

  const EnvRuleAudit({
    this.hasRules = false,
    this.source = EnvRuleAuditSource.none,
    this.matchIsDirect = false,
    this.desktopGeoipCnMissingNoResolve = false,
    this.lanMissingNoResolve = false,
    this.wechatMainProcessDirect = false,
    this.quicBlocked = false,
    this.domesticDoh3Upstreams = const [],
  });

  static EnvRuleAudit fromConfigYaml(String content) {
    if (content.trim().isEmpty) {
      return const EnvRuleAudit();
    }
    try {
      final decoded = loadYaml(content);
      if (decoded is! Map) {
        return const EnvRuleAudit();
      }
      final rawRules = decoded['rules'];
      final lines = <String>[
        if (rawRules is List)
          for (final item in rawRules)
            if (item is String && item.trim().isNotEmpty) item.trim(),
      ];
      final doh3 = _extractDomesticDoh3(decoded['dns']);
      return fromRuleLines(lines, domesticDoh3Upstreams: doh3);
    } catch (_) {
      return const EnvRuleAudit();
    }
  }

  static EnvRuleAudit fromRuleEntries(Object? raw) {
    if (raw is! Map || raw['rules'] is! List) {
      return const EnvRuleAudit();
    }
    final entries = raw['rules'] as List;
    if (entries.isEmpty) {
      return const EnvRuleAudit();
    }
    var matchIsDirect = false;
    var wechatMainDirect = false;
    var quicBlocked = false;
    for (final entry in entries) {
      if (entry is! Map) {
        continue;
      }
      final type = '${entry['type'] ?? ''}'.trim().toUpperCase();
      final payload = '${entry['payload'] ?? ''}'.trim();
      final target = '${entry['target'] ?? entry['proxy'] ?? ''}'
          .trim()
          .toUpperCase();
      if (type == 'MATCH' || type == 'FINAL') {
        matchIsDirect = target == 'DIRECT';
      }
      if (_isBroadWechatDirect(type, payload, target)) {
        wechatMainDirect = true;
      }
      if (_isQuicReject(type, payload, target)) {
        quicBlocked = true;
      }
    }
    return EnvRuleAudit(
      hasRules: true,
      source: EnvRuleAuditSource.liveRules,
      matchIsDirect: matchIsDirect,
      wechatMainProcessDirect: wechatMainDirect,
      quicBlocked: quicBlocked,
    );
  }

  static EnvRuleAudit fromRuleLines(
    List<String> lines, {
    List<String> domesticDoh3Upstreams = const [],
  }) {
    if (lines.isEmpty) {
      return EnvRuleAudit(domesticDoh3Upstreams: domesticDoh3Upstreams);
    }
    var matchIsDirect = false;
    var geoipCnResolving = false;
    var lanResolving = false;
    var wechatMainDirect = false;
    var quicBlocked = false;

    for (final raw in lines) {
      final line = raw.trim();
      if (line.isEmpty || line.startsWith('#')) {
        continue;
      }
      final parsed = _parseRuleLine(line);
      if (parsed == null) {
        continue;
      }
      final (:type, :payload, :target, :noResolve) = parsed;
      if (type == 'MATCH' || type == 'FINAL') {
        matchIsDirect = target == 'DIRECT';
        continue;
      }
      if (type == 'GEOIP' &&
          payload.toUpperCase() == 'CN' &&
          target == 'DIRECT' &&
          !noResolve) {
        geoipCnResolving = true;
      } else if (type == 'RULE-SET' &&
          target == 'DIRECT' &&
          !noResolve &&
          _isChinaIpRuleSetName(payload)) {
        geoipCnResolving = true;
      }
      if ((type == 'GEOIP' && payload.toUpperCase() == 'LAN' ||
              type == 'RULE-SET' && _isLanIpRuleSetName(payload)) &&
          target == 'DIRECT' &&
          !noResolve) {
        lanResolving = true;
      }
      if (_isBroadWechatDirect(type, payload, target)) {
        wechatMainDirect = true;
      }
      if (_isQuicReject(type, payload, target)) {
        quicBlocked = true;
      }
    }
    return EnvRuleAudit(
      hasRules: true,
      source: EnvRuleAuditSource.profileYaml,
      matchIsDirect: matchIsDirect,
      desktopGeoipCnMissingNoResolve: geoipCnResolving,
      lanMissingNoResolve: lanResolving,
      wechatMainProcessDirect: wechatMainDirect,
      quicBlocked: quicBlocked,
      domesticDoh3Upstreams: domesticDoh3Upstreams,
    );
  }
}

typedef _ParsedRule = ({
  String type,
  String payload,
  String target,
  bool noResolve,
});

_ParsedRule? _parseRuleLine(String line) {
  final parts = _splitRuleTokens(line);
  if (parts.length < 2) {
    return null;
  }
  final type = parts[0].trim().toUpperCase();
  if (type == 'MATCH' || type == 'FINAL') {
    return (
      type: type,
      payload: '',
      target: parts[1].trim().toUpperCase(),
      noResolve: false,
    );
  }
  if (parts.length < 3) {
    return null;
  }
  final payload = parts[1].trim();
  final target = parts[2].trim().toUpperCase();
  final noResolve = parts
      .skip(3)
      .any((token) => token.trim().toLowerCase() == 'no-resolve');
  return (type: type, payload: payload, target: target, noResolve: noResolve);
}

List<String> _splitRuleTokens(String line) {
  final tokens = <String>[];
  final buffer = StringBuffer();
  var depth = 0;
  for (var i = 0; i < line.length; i++) {
    final ch = line[i];
    if (ch == '(') {
      depth++;
      buffer.write(ch);
    } else if (ch == ')') {
      if (depth > 0) {
        depth--;
      }
      buffer.write(ch);
    } else if (ch == ',' && depth == 0) {
      tokens.add(buffer.toString());
      buffer.clear();
    } else {
      buffer.write(ch);
    }
  }
  tokens.add(buffer.toString());
  return tokens;
}

bool _isChinaIpRuleSetName(String payload) {
  final lower = payload.trim().toLowerCase();
  return lower == 'cncidr' ||
      lower == 'cn_ip' ||
      lower == 'cn-ip' ||
      lower == 'china_ip' ||
      lower == 'china-ip' ||
      lower == 'chinaip' ||
      lower.endsWith('_cn_ip') ||
      lower.endsWith('-cn-ip');
}

bool _isLanIpRuleSetName(String payload) {
  final lower = payload.trim().toLowerCase();
  return lower == 'lan' ||
      lower == 'lancidr' ||
      lower == 'private' ||
      lower == 'private_ip' ||
      lower == 'private-ip';
}

bool _isBroadWechatDirect(String type, String payload, String target) {
  if (target != 'DIRECT') {
    return false;
  }
  if (type != 'PROCESS-NAME' &&
      type != 'PROCESS-NAME-WILDCARD' &&
      type != 'PROCESS-PATH') {
    return false;
  }
  final lower = payload.trim().toLowerCase();
  if (lower.contains('wechatappex')) {
    return false;
  }
  return lower == 'wechat' ||
      lower == 'wechat.exe' ||
      lower == 'weixin' ||
      lower == 'weixin.exe' ||
      lower.endsWith('/wechat') ||
      lower.endsWith(r'\wechat.exe') ||
      lower.endsWith('/wechat.app');
}

bool _isQuicReject(String type, String payload, String target) {
  if (target != 'REJECT' &&
      target != 'REJECT-DROP' &&
      target != 'REJECT-NO-DROP') {
    return false;
  }
  final lower = payload.toLowerCase();
  if (type == 'AND') {
    final hasUdp = lower.contains('network,udp') || lower.contains('udp');
    final has443 = lower.contains('dst-port,443');
    return hasUdp && has443;
  }
  return type == 'PROTOCOL' && lower == 'quic';
}

List<String> _extractDomesticDoh3(Object? rawDns) {
  if (rawDns is! Map) {
    return const [];
  }
  final found = <String>{};
  void collect(Object? value) {
    if (value is String) {
      if (isDomesticDoh3Upstream(value)) {
        found.add(value.trim());
      }
    } else if (value is List) {
      for (final item in value) {
        collect(item);
      }
    } else if (value is Map) {
      for (final item in value.values) {
        collect(item);
      }
    }
  }

  for (final key in const [
    'nameserver',
    'direct-nameserver',
    'proxy-server-nameserver',
    'fallback',
    'default-nameserver',
    'nameserver-policy',
  ]) {
    collect(rawDns[key]);
  }
  return found.toList(growable: false);
}
