/// MOD-SECURE-TRUST — in-memory implementation for testing / simulation.
///
/// Performs only fingerprint matching against the root cert registered by the
/// caller, without real X.509 chain validation.
/// Production builds replace this with a dedicated X.509 parser-based
/// implementation (e.g. `backend_x509.dart`).
library secure.trust_chain.in_memory;

import 'dart:async';

import '../types/types.dart';
import 'trust_chain_validator.dart';

class InMemoryTrustChainValidator implements TrustChainValidator {
  final Map<String, Certificate> _roots = {};
  final Map<String, List<CRLEntry>> _crls = {};
  final StreamController<List<CRLEntry>> _crlChangesCtrl =
      StreamController<List<CRLEntry>>.broadcast();

  @override
  void registerRoot(String roleId, Certificate rootCA) {
    _roots[roleId] = rootCA;
  }

  @override
  Certificate? rootCAFor(String roleId) => _roots[roleId];

  @override
  List<String> get registeredRoles => _roots.keys.toList(growable: false);

  @override
  Future<bool> validateChain(List<Certificate> chain, String roleId) async {
    final root = _roots[roleId];
    if (root == null) return false;
    if (chain.isEmpty) return false;
    if (chain.length > 10) return false; // DoS defense

    // Expiry / CRL
    for (final c in chain) {
      if (c.isExpired) return false;
      if (_revoked(roleId, c.serial)) return false;
    }
    // Simple match: last cert fingerprint in the chain == root fingerprint
    return chain.last.fingerprint == root.fingerprint;
  }

  bool _revoked(String roleId, String serial) {
    final list = _crls[roleId];
    if (list == null) return false;
    return list.any((e) => e.licenseId == serial);
  }

  @override
  Future<void> refreshCRL(String roleId) async {
    // The in-memory implementation performs no external fetch — the caller
    // injects directly into _crls.
  }

  /// For testing — adds a CRL entry and emits on the changes stream.
  void addCRLEntry(String roleId, CRLEntry entry) {
    _crls.putIfAbsent(roleId, () => []).add(entry);
    _crlChangesCtrl.add([entry]);
  }

  @override
  Stream<List<CRLEntry>> get crlChanges => _crlChangesCtrl.stream;

  @override
  Future<void> addRoot(
    String roleId,
    Certificate addingCert, {
    required String signedByRoleId,
  }) async {
    final ok = await validateChain([addingCert], signedByRoleId);
    if (!ok) {
      throw StateError(
        'addRoot denied: chain invalid (signedBy=$signedByRoleId)',
      );
    }
    _roots[roleId] = addingCert;
  }

  Future<void> dispose() async {
    await _crlChangesCtrl.close();
  }
}
