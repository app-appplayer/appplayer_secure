/// MOD-SECURE-AUDIT · SecureStorageLocalSink — a persistent LocalSink backed by secure storage.
///
/// Stores entries under sequence keys in the SecureStorage namespace 'secure.audit'.
/// The chain can be restored after an app restart (the caller reads + verifyChain on boot).
library secure.audit.secure_storage_sink;

import 'dart:convert';

import '../secure_storage/secure_storage.dart';
import 'audit_logger.dart';

class SecureStorageLocalSink implements LocalSink {
  final SecureStorage _storage;
  final String _namespace;
  final int _maxEntries;
  int _seq = 0;
  Future<void>? _bootstrapFuture;

  /// writeChain — a serializer that awaits completion of the preceding write.
  Future<void> _writeChain = Future<void>.value();

  SecureStorageLocalSink(
    this._storage, {
    String namespace = 'secure.audit',
    int maxEntries = 5000,
  }) : _namespace = namespace,
       _maxEntries = maxEntries;

  /// Once on boot — restore _seq to the max seq among existing entries. Returns the same Future for concurrent callers.
  Future<void> bootstrap() {
    return _bootstrapFuture ??= _doBootstrap();
  }

  Future<void> _doBootstrap() async {
    final keys = await _storage.listKeys(namespace: _namespace, prefix: 'e_');
    if (keys.isEmpty) {
      _seq = 0;
    } else {
      final seqs = keys.map(_parseSeq).whereType<int>().toList()..sort();
      _seq = seqs.isEmpty ? 0 : seqs.last;
    }
  }

  @override
  Future<void> write(AuditEntry entry) {
    // Run after the previous write completes — guarantees storage write order even under consecutive record() calls.
    final task = _writeChain.then((_) => _writeEntry(entry));
    // Prevent error propagation (the caller's ignore path) — the chain itself swallows errors.
    _writeChain = task.catchError((_) {});
    return task;
  }

  Future<void> _writeEntry(AuditEntry entry) async {
    await bootstrap();
    _seq++;
    final key = 'e_${_seq.toString().padLeft(10, '0')}';
    await _storage.write(key, _encode(entry), namespace: _namespace);
    if (_seq > _maxEntries) {
      await _trimOldest();
    }
  }

  @override
  Future<List<AuditEntry>> read({
    DateTime? from,
    DateTime? to,
    int? limit,
  }) async {
    // drain pending writes first — for test visibility.
    await _writeChain;
    await bootstrap();
    final keys = await _storage.listKeys(namespace: _namespace, prefix: 'e_');
    final sortedKeys = List<String>.from(keys)..sort();
    final entries = <AuditEntry>[];
    for (final k in sortedKeys) {
      final raw = await _storage.read(k, namespace: _namespace);
      if (raw == null) continue;
      try {
        final e = _decode(raw);
        if (from != null && e.timestamp.isBefore(from)) continue;
        if (to != null && e.timestamp.isAfter(to)) continue;
        entries.add(e);
        if (limit != null && entries.length >= limit) break;
      } catch (_) {
        // skip corrupted entries.
      }
    }
    return entries;
  }

  @override
  Future<void> clear() async {
    await _writeChain;
    await _storage.wipeNamespace(_namespace);
    _seq = 0;
    _bootstrapFuture = null;
  }

  // === helpers ===

  String _encode(AuditEntry e) => jsonEncode({
    'timestamp': e.timestamp.toIso8601String(),
    'prevHash': e.prevHash,
    'hashChain': e.hashChain,
    'payload': e.payload,
  });

  AuditEntry _decode(String raw) {
    final j = jsonDecode(raw) as Map<String, Object?>;
    return AuditEntry(
      timestamp: DateTime.parse(j['timestamp'] as String),
      prevHash: j['prevHash'] as String,
      hashChain: j['hashChain'] as String,
      payload: (j['payload'] as Map).cast<String, Object?>(),
    );
  }

  int? _parseSeq(String key) {
    if (!key.startsWith('e_')) return null;
    return int.tryParse(key.substring(2));
  }

  /// When _maxEntries is exceeded, delete the oldest (lowest seq) entries first.
  /// The head of the hash chain is kept in memory, so trimming does not affect new records.
  Future<void> _trimOldest() async {
    final keys = await _storage.listKeys(namespace: _namespace, prefix: 'e_');
    final sortedKeys = List<String>.from(keys)..sort();
    final excess = sortedKeys.length - _maxEntries;
    if (excess <= 0) return;
    for (final k in sortedKeys.take(excess)) {
      await _storage.delete(k, namespace: _namespace);
    }
  }
}
