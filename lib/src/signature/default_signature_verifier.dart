/// MOD-SECURE-SIGN — default implementation, built on CryptoProvider +
/// TrustChainValidator.
library secure.signature.default_verifier;

import '../cryptography/crypto_provider.dart';
import '../error/sec_error.dart';
import '../trust_chain/trust_chain_validator.dart';
import '../types/types.dart';
import 'signature_verifier.dart';

class DefaultSignatureVerifier implements SignatureVerifier {
  final CryptoProvider _crypto;
  final TrustChainValidator _trust;

  DefaultSignatureVerifier(this._crypto, this._trust);

  @override
  Future<bool> verify(
    Bytes message,
    Bytes signature,
    KeyMaterial publicKey,
  ) async {
    try {
      return await _crypto.verifySignature(
        message: message,
        signature: signature,
        publicKey: publicKey,
        algorithm: SignatureAlgorithm.ed25519,
      );
    } on SecError {
      rethrow;
    } catch (e) {
      throw SecError(SecErrorCode.signatureInvalid, 'verify failed', cause: e);
    }
  }

  @override
  Future<bool> verifyBundle(
    SignedManifest manifest,
    Bytes signatureFile,
    String roleId,
  ) async {
    final root = _trust.rootCAFor(roleId);
    if (root == null) {
      throw SecError(SecErrorCode.trustRootUnknown, 'no root for $roleId');
    }
    final chainOk = await _trust.validateChain([manifest.signerCert], roleId);
    if (!chainOk) return false;
    return verify(
      manifest.canonicalBytes(),
      signatureFile,
      manifest.signerCert.publicKey,
    );
  }

  @override
  Future<bool> verifyChain(
    Bytes message,
    List<SignatureEntry> entries,
    String roleId, {
    Set<String>? requiredSignerRoleIds,
  }) async {
    if (entries.isEmpty) return false;
    if (requiredSignerRoleIds != null) {
      final got = entries.map((e) => e.signerRoleId).toSet();
      if (!got.containsAll(requiredSignerRoleIds)) return false;
    }
    for (final entry in entries) {
      final chainOk = await _trust.validateChain([entry.signerCert], roleId);
      if (!chainOk) return false;
      final sigOk = await verify(
        message,
        entry.signature,
        entry.signerCert.publicKey,
      );
      if (!sigOk) return false;
    }
    return true;
  }
}
