/// MOD-SECURE-AUDIT — default implementation. Hash chain defaults to BLAKE3
/// per PRD (external auditor verifies chain with standard BLAKE3 tooling).
library secure.audit.default_logger;

import 'dart:async';
import 'dart:convert';

import '../cryptography/crypto_provider.dart';
import '../types/types.dart';
import 'audit_logger.dart';

class DefaultAuditLogger implements AuditLogger {
  final CryptoProvider _crypto;
  final LocalSink _local;
  final RemoteSink? _remote;
  final HashAlgorithm _chainHash;
  final int _maxQueueSize;

  /// hashChain of the previous chain entry (in-memory) — guarantees sequential record.
  String _prevHash = '';
  final List<AuditEntry> _pendingRemote = [];

  DefaultAuditLogger(
    this._crypto,
    this._local, {
    RemoteSink? remote,
    HashAlgorithm chainHash = HashAlgorithm.blake3,
    int maxQueueSize = 1000,
  }) : _remote = remote,
       _chainHash = chainHash,
       _maxQueueSize = maxQueueSize;

  @override
  void record(AuditEvent event) {
    // silent fail — does not block business logic.
    try {
      final sanitized = PIIGuard.sanitize(event.payload);
      final ts = DateTime.now();
      final canonical = _canonical(_prevHash, ts, event.name, sanitized);
      final hash = _crypto.hashHexSync(
        Bytes.fromList(utf8.encode(canonical)),
        _chainHash,
      );
      final entry = AuditEntry(
        timestamp: ts,
        prevHash: _prevHash,
        hashChain: hash,
        payload: {'name': event.name, ...sanitized},
      );
      _prevHash = hash;
      // best-effort local write (sync)
      _local.write(entry).ignore();
      if (_remote != null) {
        _pendingRemote.add(entry);
        if (_pendingRemote.length > _maxQueueSize) {
          // drop the oldest (warning only)
          _pendingRemote.removeRange(0, _pendingRemote.length - _maxQueueSize);
        }
      }
    } catch (_) {
      // ignore — an audit failure does not block business logic.
    }
  }

  @override
  Future<void> flush() async {
    if (_remote == null || _pendingRemote.isEmpty) return;
    final batch = _pendingRemote.take(50).toList();
    try {
      await _remote.push(batch);
      _pendingRemote.removeRange(0, batch.length);
    } catch (_) {
      // failure — keep the queue, retry on the next flush.
    }
  }

  @override
  Future<ChainVerification> verifyChain(List<AuditEntry> entries) async {
    String prev = '';
    for (int i = 0; i < entries.length; i++) {
      final e = entries[i];
      if (e.prevHash != prev) {
        return ChainVerification(
          valid: false,
          brokenAt: i,
          reason: 'prevHash mismatch',
        );
      }
      // separate name from the payload (to match the chain canonical form)
      final payloadCopy = Map<String, Object?>.from(e.payload);
      final name = payloadCopy.remove('name') as String? ?? '';
      final canonical = _canonical(e.prevHash, e.timestamp, name, payloadCopy);
      final expected = _crypto.hashHexSync(
        Bytes.fromList(utf8.encode(canonical)),
        _chainHash,
      );
      if (expected != e.hashChain) {
        return ChainVerification(
          valid: false,
          brokenAt: i,
          reason: 'hash mismatch',
        );
      }
      prev = e.hashChain;
    }
    return const ChainVerification(valid: true);
  }

  @override
  String exportCEF(List<AuditEntry> entries) {
    final sb = StringBuffer();
    for (final e in entries) {
      final name = (e.payload['name'] as String?) ?? 'unknown';
      final msg = _cefEscape('${e.payload}');
      final ts = e.timestamp.toUtc().toIso8601String();
      // CEF:Version|DeviceVendor|DeviceProduct|DeviceVersion|SignatureID|Name|Severity|Extensions
      sb.writeln(
        'CEF:0|MakeMind|secure|0.1|${_cefEscape(name)}|${_cefEscape(name)}|5|rt=$ts msg=$msg',
      );
    }
    return sb.toString();
  }

  @override
  Future<List<AuditEntry>> readLocal({
    DateTime? from,
    DateTime? to,
    int? limit,
  }) => _local.read(from: from, to: to, limit: limit);

  // === helpers ===

  /// Canonical string — input to the chain hash. Ordered as prevHash|ts|name|sortedPayloadJson for determinism.
  String _canonical(
    String prev,
    DateTime ts,
    String name,
    Map<String, Object?> payload,
  ) {
    final sortedKeys = payload.keys.toList()..sort();
    final sortedMap = {for (final k in sortedKeys) k: payload[k]};
    return '$prev|${ts.toUtc().toIso8601String()}|$name|${jsonEncode(sortedMap)}';
  }

  static String _cefEscape(String s) => s
      .replaceAll('\\', r'\\')
      .replaceAll('|', r'\|')
      .replaceAll('\n', r'\n')
      .replaceAll('=', r'\=');
}

/// In-memory LocalSink — for testing / initial implementation.
class InMemoryLocalSink implements LocalSink {
  final List<AuditEntry> _entries = [];

  @override
  Future<void> write(AuditEntry entry) async {
    _entries.add(entry);
  }

  @override
  Future<List<AuditEntry>> read({
    DateTime? from,
    DateTime? to,
    int? limit,
  }) async {
    var result = _entries.where((e) {
      if (from != null && e.timestamp.isBefore(from)) return false;
      if (to != null && e.timestamp.isAfter(to)) return false;
      return true;
    });
    if (limit != null) result = result.take(limit);
    return result.toList(growable: false);
  }

  @override
  Future<void> clear() async {
    _entries.clear();
  }

  int get length => _entries.length;
}
