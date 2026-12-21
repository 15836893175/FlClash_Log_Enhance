import 'package:fl_clash/core/service_probe.dart';
import 'package:fl_clash/database/env_audit.dart';
import 'package:fl_clash/models/models.dart';

class EnvWatchFamily {
  final String id;
  final String label;
  final List<String> domains;
  final Set<String> restrictedRegions;
  final ServiceTarget? probeTarget;

  const EnvWatchFamily({
    required this.id,
    required this.label,
    required this.domains,
    this.restrictedRegions = const {},
    this.probeTarget,
  });
}

const envWatchCustomFamilyId = 'custom';

/// Ordered specific-before-general so `gemini.google.com` matches Gemini
/// before the broader Google family.
const List<EnvWatchFamily> envWatchFamilies = [
  EnvWatchFamily(
    id: 'claude',
    label: 'Claude',
    domains: [
      'claude.ai',
      'anthropic.com',
      'claude.com',
      'clau.de',
      'claudeusercontent.com',
    ],
    restrictedRegions: {
      'CN',
      'HK',
      'MO',
      'RU',
      'BY',
      'IR',
      'KP',
      'CU',
      'SY',
      'AF',
    },
    probeTarget: ServiceTarget.claude,
  ),
  EnvWatchFamily(
    id: 'openai',
    label: 'OpenAI',
    domains: [
      'openai.com',
      'chatgpt.com',
      'oaistatic.com',
      'oaiusercontent.com',
      'sora.com',
    ],
    restrictedRegions: {'CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP', 'CU', 'SY'},
    probeTarget: ServiceTarget.chatgpt,
  ),
  EnvWatchFamily(
    id: 'gemini',
    label: 'Gemini',
    domains: [
      'gemini.google.com',
      'aistudio.google.com',
      'generativelanguage.googleapis.com',
      'antigravity.google',
      'cloudcode-pa.googleapis.com',
      'makersuite.google.com',
      'bard.google.com',
      'deepmind.google',
      'labs.google',
    ],
    restrictedRegions: {'CN', 'RU', 'BY', 'IR', 'KP', 'CU', 'SY'},
    probeTarget: ServiceTarget.gemini,
  ),
  EnvWatchFamily(
    id: 'ai_flags',
    label: 'AI Flags',
    domains: ['statsigapi.net', 'featuregates.org'],
    restrictedRegions: {'CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP', 'CU', 'SY'},
  ),
  EnvWatchFamily(
    id: 'muse',
    label: 'Muse',
    domains: [
      'muse.ai',
      'muses.ai',
      'musescore.com',
      'musescore.org',
      'musehub.com',
      'muse.dev',
    ],
    restrictedRegions: {'CN'},
  ),
  EnvWatchFamily(
    id: 'meta',
    label: 'Meta',
    domains: [
      'instagram.com',
      'cdninstagram.com',
      'facebook.com',
      'fb.com',
      'fbcdn.net',
      'fbsbx.com',
      'messenger.com',
      'threads.net',
      'threads.com',
      'meta.com',
      'meta.ai',
      'whatsapp.com',
      'whatsapp.net',
      'oculus.com',
    ],
    restrictedRegions: {'CN'},
  ),
  EnvWatchFamily(
    id: 'google',
    label: 'Google',
    domains: [
      'google.com',
      'googleapis.com',
      'googleusercontent.com',
      'gstatic.com',
      'googlevideo.com',
      'youtube.com',
      'youtu.be',
      'ytimg.com',
      'gmail.com',
      'g.co',
      'goo.gl',
      'android.com',
      'google.co.jp',
      'google.co.uk',
    ],
    restrictedRegions: {'CN'},
    probeTarget: ServiceTarget.google,
  ),
  EnvWatchFamily(
    id: 'x',
    label: 'X',
    domains: ['x.com', 'twitter.com', 'twimg.com', 't.co', 'grok.com', 'x.ai'],
    restrictedRegions: {'CN'},
  ),
  EnvWatchFamily(
    id: 'github',
    label: 'GitHub',
    domains: [
      'github.com',
      'githubusercontent.com',
      'githubassets.com',
      'github.dev',
      'github.io',
      'githubcopilot.com',
      'githubstatus.com',
    ],
    probeTarget: ServiceTarget.github,
  ),
];

const Set<String> _knownThirdPartyDohHosts = {
  'dns.google',
  'dns.google.com',
  'cloudflare-dns.com',
  '1dot1dot1dot1.cloudflare-dns.com',
  'mozilla.cloudflare-dns.com',
  'chrome.cloudflare-dns.com',
  'doh.pub',
  'dns.alidns.com',
  'dns.quad9.net',
  'doh.opendns.com',
  'dns.nextdns.io',
  'dns.adguard-dns.com',
  'dns.adguard.com',
  'doh.360.cn',
};

const Set<String> _domesticDnsExactHosts = {
  '223.5.5.5',
  '223.6.6.6',
  '119.29.29.29',
  '119.28.28.28',
  '114.114.114.114',
  '114.114.115.115',
  '180.76.76.76',
  '1.2.4.8',
  '210.2.4.8',
  '101.226.4.6',
  '218.30.118.6',
  '123.125.81.6',
};

const List<String> _domesticDnsHostPatterns = [
  'doh.pub',
  'dot.pub',
  'dns.pub',
  'alidns.com',
  'dnspod',
  'doh.360.cn',
  'dot.360.cn',
  'baidubce.com',
];

const Set<String> _rejectOutbounds = {'REJECT', 'REJECT-DROP', 'PASS'};

const List<String> _googleAuthDomains = [
  'accounts.google.com',
  'oauth2.googleapis.com',
];

const List<String> _aiSentryProcessPatterns = [
  'claude',
  'anthropic',
  'codex',
  'chatgpt',
  'cursor',
  'antigravity',
];

bool isGoogleAuthHost(String host) {
  final clean = normalizeWatchedDomain(host);
  if (clean.isEmpty) {
    return false;
  }
  for (final domain in _googleAuthDomains) {
    if (domainMatchesSuffix(clean, domain)) {
      return true;
    }
  }
  return false;
}

bool isAiSentryHost({required String host, required String process}) {
  if (!domainMatchesSuffix(host, 'sentry.io')) {
    return false;
  }
  final proc = process.trim().toLowerCase();
  if (proc.isEmpty) {
    return false;
  }
  for (final pattern in _aiSentryProcessPatterns) {
    if (proc.contains(pattern)) {
      return true;
    }
  }
  return false;
}

bool isDomesticDoh3Upstream(String upstream) {
  final trimmed = upstream.trim().toLowerCase();
  return trimmed.startsWith('h3://') && isDomesticDnsUpstream(trimmed);
}

EnvWatchFamily? envWatchFamilyById(String id) {
  for (final family in envWatchFamilies) {
    if (family.id == id) {
      return family;
    }
  }
  return null;
}

bool domainMatchesSuffix(String host, String suffix) {
  final cleanHost = normalizeWatchedDomain(host);
  final cleanSuffix = normalizeWatchedDomain(suffix);
  if (cleanHost.isEmpty || cleanSuffix.isEmpty) {
    return false;
  }
  return cleanHost == cleanSuffix || cleanHost.endsWith('.$cleanSuffix');
}

String? matchWatchedFamilyId(
  String host, {
  Iterable<String> customDomains = const [],
}) {
  final clean = normalizeWatchedDomain(host);
  if (clean.isEmpty) {
    return null;
  }
  for (final domain in customDomains) {
    if (domainMatchesSuffix(clean, domain)) {
      return envWatchCustomFamilyId;
    }
  }
  for (final family in envWatchFamilies) {
    for (final domain in family.domains) {
      if (domainMatchesSuffix(clean, domain)) {
        return family.id;
      }
    }
  }
  return null;
}

bool isStunConnection({
  required String host,
  required String port,
  required String network,
}) {
  final portNum = int.tryParse(port);
  final isStunPort =
      portNum == 3478 ||
      portNum == 3479 ||
      portNum == 5349 ||
      (portNum != null && portNum >= 19302 && portNum <= 19309);
  if (isStunPort) {
    return true;
  }
  final lower = host.trim().toLowerCase();
  return network.toLowerCase() == 'udp' &&
      (lower.startsWith('stun.') ||
          lower.startsWith('turn.') ||
          lower.contains('.stun.') ||
          lower.contains('.turn.'));
}

bool isDnsBypassConnection({required String host, required String port}) {
  if (port == '853') {
    return true;
  }
  if (port != '443') {
    return false;
  }
  final clean = normalizeWatchedDomain(host);
  return _knownThirdPartyDohHosts.contains(clean);
}

bool isDomesticDnsUpstream(String upstream) {
  final lower = upstream.trim().toLowerCase();
  if (lower.isEmpty ||
      lower == 'fake-ip' ||
      lower == 'hosts' ||
      lower == 'cache') {
    return false;
  }
  for (final ip in _domesticDnsExactHosts) {
    if (lower.contains(ip)) {
      return true;
    }
  }
  for (final pattern in _domesticDnsHostPatterns) {
    if (lower.contains(pattern)) {
      return true;
    }
  }
  return false;
}

bool isDirectOutbound(List<String> chains) {
  if (chains.isEmpty) {
    return false;
  }
  return chains.first.toUpperCase() == 'DIRECT';
}

bool isRejectedOutbound(List<String> chains) {
  if (chains.isEmpty) {
    return false;
  }
  return _rejectOutbounds.contains(chains.first.toUpperCase());
}

String exitNodeOf(List<String> chains) => chains.isEmpty ? '' : chains.first;

class EnvConnectionRecord {
  final String host;
  final String destinationIp;
  final String destinationPort;
  final String network;
  final String process;
  final String rule;
  final List<String> chains;
  final DateTime timestamp;

  const EnvConnectionRecord({
    required this.host,
    required this.destinationIp,
    required this.destinationPort,
    required this.network,
    required this.process,
    required this.rule,
    required this.chains,
    required this.timestamp,
  });
}

List<EnvAuditEvent> evaluateConnectionLeak(
  EnvConnectionRecord record, {
  Iterable<String> customDomains = const [],
  String? previousFamilyExit,
}) {
  if (isRejectedOutbound(record.chains)) {
    return const [];
  }
  final events = <EnvAuditEvent>[];
  final outbound = exitNodeOf(record.chains);
  final direct = isDirectOutbound(record.chains);
  final host = record.host.isNotEmpty ? record.host : record.destinationIp;
  var familyId = matchWatchedFamilyId(
    record.host,
    customDomains: customDomains,
  );
  if (familyId == null && isAiSentryHost(host: host, process: record.process)) {
    familyId = 'claude';
  }

  if (familyId != null && direct) {
    events.add(
      EnvAuditEvent(
        dedupeKey: 'direct:$familyId:${host.toLowerCase()}:${record.process}',
        kind: EnvLeakKind.sensitiveDirect,
        severity: EnvSeverity.high,
        familyId: familyId,
        host: host,
        destinationIp: record.destinationIp,
        destinationPort: record.destinationPort,
        network: record.network,
        process: record.process,
        rule: record.rule,
        outbound: outbound,
        detail: record.chains.join(' -> '),
        createdAt: record.timestamp,
      ),
    );
  } else if (familyId != null &&
      !direct &&
      outbound.isNotEmpty &&
      previousFamilyExit != null &&
      previousFamilyExit.isNotEmpty &&
      previousFamilyExit != outbound) {
    events.add(
      EnvAuditEvent(
        dedupeKey: 'drift:$familyId:$previousFamilyExit->$outbound',
        kind: EnvLeakKind.sensitiveExitDrift,
        severity: EnvSeverity.medium,
        familyId: familyId,
        host: host,
        destinationIp: record.destinationIp,
        destinationPort: record.destinationPort,
        network: record.network,
        process: record.process,
        rule: record.rule,
        outbound: outbound,
        detail: '$previousFamilyExit -> $outbound',
        createdAt: record.timestamp,
      ),
    );
  }

  if (direct &&
      isStunConnection(
        host: host,
        port: record.destinationPort,
        network: record.network,
      )) {
    events.add(
      EnvAuditEvent(
        dedupeKey:
            'stun:${host.toLowerCase()}:${record.destinationPort}:${record.process}',
        kind: EnvLeakKind.stunDirect,
        severity: EnvSeverity.medium,
        familyId: familyId ?? '',
        host: host,
        destinationIp: record.destinationIp,
        destinationPort: record.destinationPort,
        network: record.network,
        process: record.process,
        rule: record.rule,
        outbound: outbound,
        detail: '${record.network.toUpperCase()}:${record.destinationPort}',
        createdAt: record.timestamp,
      ),
    );
  }

  if (isDnsBypassConnection(host: host, port: record.destinationPort)) {
    events.add(
      EnvAuditEvent(
        dedupeKey:
            'dnsbypass:${host.toLowerCase()}:${record.destinationPort}:${record.process}:$outbound',
        kind: EnvLeakKind.dnsBypass,
        severity: EnvSeverity.medium,
        familyId: familyId ?? '',
        host: host,
        destinationIp: record.destinationIp,
        destinationPort: record.destinationPort,
        network: record.network,
        process: record.process,
        rule: record.rule,
        outbound: outbound,
        detail: '${record.network.toUpperCase()}:${record.destinationPort}',
        createdAt: record.timestamp,
      ),
    );
  }

  return events;
}

EnvAuditEvent? evaluateDnsLeak(
  DnsQuery query, {
  Iterable<String> customDomains = const [],
}) {
  if (query.cached || query.isFailed) {
    return null;
  }
  final familyId = matchWatchedFamilyId(
    query.domain,
    customDomains: customDomains,
  );
  if (familyId == null || !isDomesticDnsUpstream(query.upstream)) {
    return null;
  }
  return EnvAuditEvent(
    dedupeKey:
        'dns:$familyId:${query.domain.toLowerCase()}:${query.upstream.toLowerCase()}',
    kind: EnvLeakKind.dnsDomesticLeak,
    severity: EnvSeverity.high,
    familyId: familyId,
    host: query.domain,
    network: query.type,
    upstream: query.upstream,
    detail: query.answers.join(', '),
    createdAt: query.time,
  );
}
