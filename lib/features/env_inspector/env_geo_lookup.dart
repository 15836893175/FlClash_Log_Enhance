const envCountryOffsets = <String, (double min, double max)>{
  'US': (-10, -4),
  'CA': (-8, -3.5),
  'GB': (0, 1),
  'DE': (1, 2),
  'FR': (1, 2),
  'NL': (1, 2),
  'JP': (9, 9),
  'KR': (9, 9),
  'SG': (8, 8),
  'HK': (8, 8),
  'TW': (8, 8),
  'CN': (8, 8),
  'AU': (8, 11),
  'IN': (5.5, 5.5),
  'BR': (-5, -2),
  'RU': (2, 12),
};

const envCountryLanguages = <String, Set<String>>{
  'US': {'en', 'es'},
  'CA': {'en', 'fr'},
  'GB': {'en'},
  'AU': {'en'},
  'JP': {'ja'},
  'KR': {'ko'},
  'DE': {'de'},
  'FR': {'fr'},
  'NL': {'nl'},
  'CN': {'zh'},
  'HK': {'zh', 'en'},
  'TW': {'zh'},
  'SG': {'en', 'zh'},
};

const _geoCountryPatterns = <String, String>{
  'china': 'CN',
  'hong kong': 'HK',
  'macao': 'MO',
  'macau': 'MO',
  'taiwan': 'TW',
  'united states': 'US',
  'japan': 'JP',
  'singapore': 'SG',
  'united kingdom': 'GB',
  'germany': 'DE',
  'france': 'FR',
  'netherlands': 'NL',
  'canada': 'CA',
  'australia': 'AU',
  'south korea': 'KR',
  'korea': 'KR',
  'russia': 'RU',
  'india': 'IN',
  'brazil': 'BR',
};

String normalizeCountryCode(String raw) {
  final trimmed = raw.trim();
  if (trimmed.isEmpty) {
    return '';
  }
  final upper = trimmed.toUpperCase();
  if (upper.length == 2 && RegExp(r'^[A-Z]{2}$').hasMatch(upper)) {
    return upper;
  }
  final lower = trimmed.toLowerCase();
  if (lower.startsWith('中国') || lower.contains('中国')) {
    if (lower.contains('香港')) {
      return 'HK';
    }
    if (lower.contains('台湾')) {
      return 'TW';
    }
    if (lower.contains('澳门')) {
      return 'MO';
    }
    return 'CN';
  }
  for (final MapEntry(:key, :value) in _geoCountryPatterns.entries) {
    if (lower.contains(key)) {
      return value;
    }
  }
  return '';
}
