/// MOD-SECURE-SIGN — Ed25519 signature verification. Roles are identified by a
/// String roleId (caller-defined).
library secure.signature;

import '../types/types.dart';

abstract class SignatureVerifier {
  /// Basic Ed25519 verification.
  /// Returns true if signature matches.
  Future<bool> verify(Bytes message, Bytes signature, KeyMaterial publicKey);

  /// Verifies a bundle / payload signature — selects the Root CA by roleId,
  /// then performs chain validation + Ed25519 verification.
  /// roleId is caller-defined (e.g. AppPlayer uses "marketplace" / "variant" /
  /// "license" / ...).
  Future<bool> verifyBundle(
    SignedManifest manifest,
    Bytes signatureFile,
    String roleId,
  );

  /// Chained signatures (multi-signature). Validates the cert chain + Ed25519
  /// for each signerRoleId.
  /// If requiredSignerRoleIds is given, entries must include all of them to
  /// pass.
  Future<bool> verifyChain(
    Bytes message,
    List<SignatureEntry> entries,
    String roleId, {
    Set<String>? requiredSignerRoleIds,
  });
}

/// A signed manifest — the caller provides canonical serialization and exposes
/// the signerCert.
abstract class SignedManifest {
  /// Canonical bytes of the signing target (JSON canonicalization · CBOR, etc.,
  /// decided by the caller).
  Bytes canonicalBytes();

  Certificate get signerCert;
}

class SignatureEntry {
  final String
  signerRoleId; // caller-defined (e.g. "makemind", "customer", "variantOperator")
  final Bytes signature;
  final Certificate signerCert;

  const SignatureEntry({
    required this.signerRoleId,
    required this.signature,
    required this.signerCert,
  });
}
