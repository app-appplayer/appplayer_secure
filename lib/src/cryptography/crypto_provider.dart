/// MOD-SECURE-CRYPTO — AEAD · Ed25519 · X25519 · hash · KDF · CSPRNG.
library secure.cryptography;

import '../types/types.dart';

abstract class CryptoProvider {
  // === AEAD ===
  Future<Bytes> encryptAEAD({
    required Bytes plaintext,
    required Bytes key,
    required Bytes nonce,
    Bytes? aad,
    AEADAlgorithm algorithm = AEADAlgorithm.chacha20Poly1305,
  });

  Future<Bytes> decryptAEAD({
    required Bytes ciphertext,
    required Bytes key,
    required Bytes nonce,
    Bytes? aad,
    AEADAlgorithm algorithm = AEADAlgorithm.chacha20Poly1305,
  });

  // === Ed25519 ===
  Future<Bytes> signSignature({
    required Bytes message,
    required KeyMaterial privateKey,
    SignatureAlgorithm algorithm = SignatureAlgorithm.ed25519,
  });

  Future<bool> verifySignature({
    required Bytes message,
    required Bytes signature,
    required KeyMaterial publicKey,
    SignatureAlgorithm algorithm = SignatureAlgorithm.ed25519,
  });

  // === X25519 (ECDH) ===
  Future<Bytes> keyAgreement({
    required KeyMaterial myPrivate,
    required KeyMaterial peerPublic,
  });

  // === Hash ===
  Future<Bytes> hash(Bytes input, HashAlgorithm algorithm);
  Future<String> hashHex(Bytes input, HashAlgorithm algorithm);

  /// Synchronous BLAKE3 (for inline audit-chain computation).
  String hashHexSync(Bytes input, HashAlgorithm algorithm);

  // === KDF ===
  Future<Bytes> kdf({
    required Bytes ikm, // input key material (HKDF) or password (PBKDF2)
    required Bytes salt,
    Bytes? info, // HKDF only
    int iterations = 100000, // PBKDF2 only
    required int outputLength,
    KdfAlgorithm algorithm = KdfAlgorithm.hkdf,
  });

  // === CSPRNG ===
  Bytes randomBytes(int length);

  // === Key generation ===
  Future<({KeyMaterial publicKey, KeyMaterial privateKey})>
  generateEd25519KeyPair();
  Future<({KeyMaterial publicKey, KeyMaterial privateKey})>
  generateX25519KeyPair();
}
