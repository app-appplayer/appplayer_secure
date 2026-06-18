/// MOD-SECURE-TRUST — X.509 chain validation + Root CA registry + CRL.
library secure.trust_chain;

import 'dart:async';
import '../types/types.dart';

abstract class TrustChainValidator {
  // === Root CA registry ===

  /// Registers a Root CA per roleId (called by the caller at compile time or
  /// runtime).
  void registerRoot(String roleId, Certificate rootCA);

  /// Looks up the registered Root CA (null if absent).
  Certificate? rootCAFor(String roleId);

  /// All registered roleIds.
  List<String> get registeredRoles;

  // === Chain validation ===

  /// Validates a chain (leaf -> ... -> root), matching against the Root CA for
  /// roleId.
  /// Checks CRL, expiry, weak algorithms, and depth (<= 10).
  Future<bool> validateChain(List<Certificate> chain, String roleId);

  // === CRL ===

  /// Forces a CRL refresh.
  Future<void> refreshCRL(String roleId);

  /// CRL change stream (emits when a new revocation is registered).
  Stream<List<CRLEntry>> get crlChanges;

  // === Dynamic root ===

  /// Adds a new root cert for roleId. addingCert must be signed by the root of
  /// signedByRoleId.
  Future<void> addRoot(
    String roleId,
    Certificate addingCert, {
    required String signedByRoleId,
  });
}

class CRLEntry {
  final String licenseId; // or cert serial
  final DateTime revokedAt;
  final String reason;

  const CRLEntry({
    required this.licenseId,
    required this.revokedAt,
    required this.reason,
  });
}

class CRL {
  final List<CRLEntry> revoked;
  final DateTime fetchedAt;
  final DateTime nextUpdate;
  final Bytes signature;

  const CRL({
    required this.revoked,
    required this.fetchedAt,
    required this.nextUpdate,
    required this.signature,
  });
}
