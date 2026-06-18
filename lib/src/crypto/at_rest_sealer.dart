/// MOD-APSEC-ATREST — at-rest sealer.
///
/// Seals/unseals sensitive data using only [sec.CryptoProvider] (AEAD) +
/// [sec.SecureStorage] (symmetric-key persistence), without any signing
/// identity (cert, keypair, rootCAs). A **lightweight surface** for cases
/// where the host stores data such as cookies or localStorage in sealed form
/// instead of plaintext, and does not need the full `AppPlayerSecure`
/// configuration (mutual-auth, trust chain, etc.).
///
/// [AppPlayerSecure] also delegates its own `sealBytes`/`openBytes` to this
/// class (single source of truth). The utils/secure primitives are reached
/// only through this wrapper (`project_secure_split`).
library appplayer_secure.at_rest_sealer;

import 'dart:convert' show base64Decode, base64Encode, utf8;
import 'dart:typed_data' show Uint8List;

import 'package:appplayer_secure/appplayer_secure.dart' as sec;
import 'package:appplayer_secure/src/cryptography/default_crypto_provider.dart';

class AtRestSealer {
  /// No signing identity required — operates with just [storage]
  /// (symmetric-key persistence) + [crypto] (defaults to
  /// `DefaultCryptoProvider`).
  AtRestSealer({required sec.SecureStorage storage, sec.CryptoProvider? crypto})
    : _storage = storage,
      _crypto = crypto ?? DefaultCryptoProvider();

  final sec.SecureStorage _storage;
  final sec.CryptoProvider _crypto;

  static const String _keyId = 'at_rest_key';
  static const String _namespace = 'appplayer_secure.at_rest';
  // ChaCha20-Poly1305 / AES-GCM = 96-bit nonce.
  static const int _nonceLength = 12;

  /// Seals [plain]. [context] binds the ciphertext to a logical scope
  /// (AEAD AAD) — authentication fails unless [openBytes] supplies the same
  /// context. Sealed payload = `nonce || ciphertext‖mac`. The symmetric key
  /// is generated once and lives only in [sec.SecureStorage]
  /// (the OS keychain in production).
  Future<sec.Bytes> sealBytes(sec.Bytes plain, {String context = ''}) async {
    final key = await _atRestKey();
    final nonce = _crypto.randomBytes(_nonceLength);
    final ct = await _crypto.encryptAEAD(
      plaintext: plain,
      key: key,
      nonce: nonce,
      aad: _contextAad(context),
    );
    return Uint8List.fromList(<int>[...nonce, ...ct]);
  }

  /// Decrypts the result of [sealBytes]. [context] must match the value used
  /// when sealing. Throws [sec.SecError] on tampering, context mismatch, or
  /// key mismatch.
  Future<sec.Bytes> openBytes(sec.Bytes sealed, {String context = ''}) async {
    if (sealed.length <= _nonceLength) {
      throw const sec.SecError(
        sec.SecErrorCode.aeadAuthenticationFailed,
        'sealed payload shorter than nonce',
      );
    }
    final key = await _atRestKey();
    final nonce = Uint8List.sublistView(sealed, 0, _nonceLength);
    final ct = Uint8List.sublistView(sealed, _nonceLength);
    return _crypto.decryptAEAD(
      ciphertext: ct,
      key: key,
      nonce: nonce,
      aad: _contextAad(context),
    );
  }

  /// Get-or-create the at-rest symmetric key — persisted (32 bytes) in
  /// [sec.SecureStorage] as base64.
  Future<sec.Bytes> _atRestKey() async {
    final existing = await _storage.read(_keyId, namespace: _namespace);
    if (existing != null) return base64Decode(existing);
    final key = _crypto.randomBytes(32);
    await _storage.write(_keyId, base64Encode(key), namespace: _namespace);
    return key;
  }

  sec.Bytes? _contextAad(String context) =>
      context.isEmpty ? null : Uint8List.fromList(utf8.encode(context));
}
