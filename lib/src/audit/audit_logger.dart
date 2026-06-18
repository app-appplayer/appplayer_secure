/// MOD-SECURE-AUDIT — BLAKE3 hash chain audit log + CEF export + PII guard.
library secure.audit;

abstract class AuditEvent {
  /// Event identifier (snake_case · caller-defined).
  String get name;

  /// Event payload (included in the chain after PIIGuard is applied).
  Map<String, Object?> get payload;

  Map<String, Object?> toJson() => {'name': name, ...payload};
}

class AuditEntry {
  final DateTime timestamp;
  final String prevHash; // hashChain of the previous entry (or "")
  final String hashChain; // BLAKE3(prevHash || canonicalPayload)
  final Map<String, Object?> payload; // {name, ...properties}

  const AuditEntry({
    required this.timestamp,
    required this.prevHash,
    required this.hashChain,
    required this.payload,
  });
}

class ChainVerification {
  final bool valid;
  final int? brokenAt; // index of the invalid entry
  final String? reason;

  const ChainVerification({required this.valid, this.brokenAt, this.reason});
}

abstract class AuditLogger {
  /// Record an event — append to the chain, queue a push to both sinks.
  /// Never throws on any failure (silent fail · does not block business logic).
  void record(AuditEvent event);

  /// Force a flush (remote sink).
  Future<void> flush();

  /// Verify chain integrity.
  Future<ChainVerification> verifyChain(List<AuditEntry> entries);

  /// CEF (Common Event Format) export.
  String exportCEF(List<AuditEntry> entries);

  /// Query local entries.
  Future<List<AuditEntry>> readLocal({
    DateTime? from,
    DateTime? to,
    int? limit,
  });
}

abstract class LocalSink {
  Future<void> write(AuditEntry entry);
  Future<List<AuditEntry>> read({DateTime? from, DateTime? to, int? limit});
  Future<void> clear();
}

abstract class RemoteSink {
  Future<void> push(List<AuditEntry> batch);
}

/// PII blocking — the caller can register additional keys.
class PIIGuard {
  static final Set<String> _blockedKeys = {
    'email',
    'password',
    'token',
    'access_token',
    'refresh_token',
    'phone',
    'address',
    'name',
    'ip',
    'filename',
    'filepath',
  };

  /// The caller (e.g. AppPlayerEventPIIGuard) registers domain-specific additional blocked keys.
  static void registerBlocked(Set<String> keys) {
    _blockedKeys.addAll(keys);
  }

  static bool isBlocked(String key) => _blockedKeys.contains(key.toLowerCase());

  /// Sanitize the payload — drop blocked keys, truncate strings over 200 chars. Recurses into nested Maps / Lists.
  static Map<String, Object?> sanitize(Map<String, Object?> raw) {
    final out = <String, Object?>{};
    raw.forEach((k, v) {
      if (isBlocked(k)) return;
      out[k] = _sanitizeValue(v);
    });
    return out;
  }

  static Object? _sanitizeValue(Object? v) {
    if (v is String) {
      return v.length > 200 ? v.substring(0, 200) : v;
    }
    if (v is Map) {
      return sanitize(Map<String, Object?>.from(v));
    }
    if (v is List) {
      return v.map(_sanitizeValue).toList(growable: false);
    }
    return v;
  }
}
