/// MOD-APSEC-PASSPHRASE — passphrase-keyed sealer.
///
/// Seals/unseals a `{ref: secret}` map under an operator **passphrase**
/// (PBKDF2 → AEAD), producing a portable, opaque blob.
///
/// Unlike [AtRestSealer] — whose symmetric key is generated once and lives
/// only in the machine [sec.SecureStorage] (the OS keychain in production) and
/// therefore cannot leave the device — this sealer derives its key purely from
/// the passphrase. So the sealed blob can be **migrated to another machine**
/// and reopened there with the same passphrase (e.g. operational-credential
/// portability between operator workstations). The KDF salt and AEAD nonce are
/// embedded in the blob; nothing machine-bound is required.
library appplayer_secure.passphrase_sealer;

import 'dart:convert';
import 'dart:typed_data' show Uint8List;

import 'package:appplayer_secure/appplayer_secure.dart' as sec;
import 'package:appplayer_secure/src/cryptography/default_crypto_provider.dart';

class PassphraseSealer {
  /// [crypto] defaults to [DefaultCryptoProvider]; inject for testing.
  PassphraseSealer({sec.CryptoProvider? crypto})
    : _crypto = crypto ?? DefaultCryptoProvider();

  final sec.CryptoProvider _crypto;

  static const int _version = 1;
  static const int _saltLength = 16;
  static const int _nonceLength = 12; // ChaCha20-Poly1305 / AES-GCM
  static const int _keyLength = 32;
  // PBKDF2-HMAC iteration count (OWASP-aligned floor for SHA-256).
  static const int _iterations = 210000;
  // Bound into the AEAD AAD so the envelope header can't be downgraded.
  static const String _aadContext = 'appplayer_secure.passphrase.v1';

  /// Seals [data] under [passphrase] into a portable, opaque base64 blob that
  /// embeds the KDF salt + AEAD nonce. Safe to move between machines.
  Future<String> seal(Map<String, String> data, String passphrase) async {
    if (passphrase.isEmpty) {
      throw ArgumentError.value(passphrase, 'passphrase', 'must not be empty');
    }
    final salt = _crypto.randomBytes(_saltLength);
    final nonce = _crypto.randomBytes(_nonceLength);
    final key = await _deriveKey(passphrase, salt, _iterations);
    final plaintext = Uint8List.fromList(utf8.encode(jsonEncode(data)));
    final ciphertext = await _crypto.encryptAEAD(
      plaintext: plaintext,
      key: key,
      nonce: nonce,
      aad: _aad,
    );
    final envelope = <String, dynamic>{
      'v': _version,
      'kdf': 'pbkdf2',
      'iter': _iterations,
      'salt': base64Encode(salt),
      'nonce': base64Encode(nonce),
      'ct': base64Encode(ciphertext),
    };
    return base64Encode(utf8.encode(jsonEncode(envelope)));
  }

  /// Opens a blob produced by [seal] with the same [passphrase].
  ///
  /// Throws [FormatException] on a malformed blob, and [sec.SecError]
  /// ([sec.SecErrorCode.aeadAuthenticationFailed]) on a wrong passphrase or
  /// tampering.
  Future<Map<String, String>> open(String sealed, String passphrase) async {
    final Map<String, dynamic> envelope;
    try {
      envelope =
          jsonDecode(utf8.decode(base64Decode(sealed)))
              as Map<String, dynamic>;
    } catch (_) {
      throw const FormatException('malformed sealed blob');
    }
    if (envelope['v'] != _version) {
      throw FormatException('unsupported seal version: ${envelope['v']}');
    }
    final salt = base64Decode(envelope['salt'] as String);
    final nonce = base64Decode(envelope['nonce'] as String);
    final ct = base64Decode(envelope['ct'] as String);
    final iterations = envelope['iter'] as int;
    final key = await _deriveKey(passphrase, salt, iterations);
    final plaintext = await _crypto.decryptAEAD(
      ciphertext: ct,
      key: key,
      nonce: nonce,
      aad: _aad,
    );
    final data = jsonDecode(utf8.decode(plaintext)) as Map<String, dynamic>;
    return data.map((k, v) => MapEntry(k, v as String));
  }

  Future<sec.Bytes> _deriveKey(String passphrase, sec.Bytes salt, int iter) {
    return _crypto.kdf(
      ikm: Uint8List.fromList(utf8.encode(passphrase)),
      salt: salt,
      iterations: iter,
      outputLength: _keyLength,
      algorithm: sec.KdfAlgorithm.pbkdf2,
    );
  }

  sec.Bytes get _aad => Uint8List.fromList(utf8.encode(_aadContext));
}
