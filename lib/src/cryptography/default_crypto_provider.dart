/// MOD-SECURE-CRYPTO — default implementation (backed by the `cryptography` package).
library secure.cryptography.default_provider;

import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:blake3_dart/blake3_dart.dart' as b3;
import 'package:crypto/crypto.dart' as sync_crypto;
import 'package:cryptography/cryptography.dart' as cg;

import '../error/sec_error.dart';
import '../types/types.dart';
import 'crypto_provider.dart';

class DefaultCryptoProvider implements CryptoProvider {
  final cg.Ed25519 _ed25519 = cg.Ed25519();
  final cg.X25519 _x25519 = cg.X25519();
  final cg.Chacha20 _chacha20 = cg.Chacha20.poly1305Aead();
  final cg.AesGcm _aesGcm = cg.AesGcm.with256bits();
  final math.Random _rng = math.Random.secure();

  // === AEAD ===

  @override
  Future<Bytes> encryptAEAD({
    required Bytes plaintext,
    required Bytes key,
    required Bytes nonce,
    Bytes? aad,
    AEADAlgorithm algorithm = AEADAlgorithm.chacha20Poly1305,
  }) async {
    final cipher = _aeadFor(algorithm);
    final secretKey = cg.SecretKey(key);
    final box = await cipher.encrypt(
      plaintext,
      secretKey: secretKey,
      nonce: nonce,
      aad: aad ?? const <int>[],
    );
    return Uint8List.fromList([...box.cipherText, ...box.mac.bytes]);
  }

  @override
  Future<Bytes> decryptAEAD({
    required Bytes ciphertext,
    required Bytes key,
    required Bytes nonce,
    Bytes? aad,
    AEADAlgorithm algorithm = AEADAlgorithm.chacha20Poly1305,
  }) async {
    final cipher = _aeadFor(algorithm);
    final macLen = cipher.macAlgorithm.macLength;
    if (ciphertext.length < macLen) {
      throw const SecError(
        SecErrorCode.aeadAuthenticationFailed,
        'ciphertext shorter than MAC',
      );
    }
    final ct = ciphertext.sublist(0, ciphertext.length - macLen);
    final mac = cg.Mac(ciphertext.sublist(ciphertext.length - macLen));
    final box = cg.SecretBox(ct, nonce: nonce, mac: mac);
    try {
      final plain = await cipher.decrypt(
        box,
        secretKey: cg.SecretKey(key),
        aad: aad ?? const <int>[],
      );
      return Uint8List.fromList(plain);
    } on cg.SecretBoxAuthenticationError catch (e) {
      throw SecError(
        SecErrorCode.aeadAuthenticationFailed,
        'AEAD MAC mismatch',
        cause: e,
      );
    }
  }

  cg.Cipher _aeadFor(AEADAlgorithm a) => switch (a) {
    AEADAlgorithm.chacha20Poly1305 => _chacha20,
    AEADAlgorithm.aesGcm => _aesGcm,
  };

  // === Ed25519 ===

  @override
  Future<Bytes> signSignature({
    required Bytes message,
    required KeyMaterial privateKey,
    SignatureAlgorithm algorithm = SignatureAlgorithm.ed25519,
  }) async {
    if (algorithm != SignatureAlgorithm.ed25519) {
      throw const SecError(
        SecErrorCode.cryptoAlgorithmUnsupported,
        'only ed25519',
      );
    }
    final pair = await _ed25519.newKeyPairFromSeed(privateKey.raw);
    final sig = await _ed25519.sign(message, keyPair: pair);
    return Uint8List.fromList(sig.bytes);
  }

  @override
  Future<bool> verifySignature({
    required Bytes message,
    required Bytes signature,
    required KeyMaterial publicKey,
    SignatureAlgorithm algorithm = SignatureAlgorithm.ed25519,
  }) async {
    if (algorithm != SignatureAlgorithm.ed25519) {
      throw const SecError(
        SecErrorCode.signatureAlgorithmUnsupported,
        'only ed25519',
      );
    }
    final pub = cg.SimplePublicKey(publicKey.raw, type: cg.KeyPairType.ed25519);
    final sig = cg.Signature(signature, publicKey: pub);
    return _ed25519.verify(message, signature: sig);
  }

  // === X25519 (ECDH) ===

  @override
  Future<Bytes> keyAgreement({
    required KeyMaterial myPrivate,
    required KeyMaterial peerPublic,
  }) async {
    final myKp = await _x25519.newKeyPairFromSeed(myPrivate.raw);
    final peer = cg.SimplePublicKey(
      peerPublic.raw,
      type: cg.KeyPairType.x25519,
    );
    final shared = await _x25519.sharedSecretKey(
      keyPair: myKp,
      remotePublicKey: peer,
    );
    final raw = await shared.extractBytes();
    return Uint8List.fromList(raw);
  }

  // === Hash ===

  @override
  Future<Bytes> hash(Bytes input, HashAlgorithm algorithm) async {
    if (algorithm == HashAlgorithm.blake3) {
      return _hexToBytes(b3.blake3Hex(input));
    }
    final h = _hashAlg(algorithm);
    final out = await h.hash(input);
    return Uint8List.fromList(out.bytes);
  }

  @override
  Future<String> hashHex(Bytes input, HashAlgorithm algorithm) async {
    if (algorithm == HashAlgorithm.blake3) {
      return b3.blake3Hex(input);
    }
    final raw = await hash(input, algorithm);
    return _hex(raw);
  }

  @override
  String hashHexSync(Bytes input, HashAlgorithm algorithm) {
    // package:crypto provides sync SHA-256/512;
    // package:blake3_dart provides sync BLAKE3 (pure Dart).
    switch (algorithm) {
      case HashAlgorithm.sha256:
        return sync_crypto.sha256.convert(input).toString();
      case HashAlgorithm.sha512:
        return sync_crypto.sha512.convert(input).toString();
      case HashAlgorithm.blake3:
        return b3.blake3Hex(input);
    }
  }

  cg.HashAlgorithm _hashAlg(HashAlgorithm a) => switch (a) {
    HashAlgorithm.sha256 => cg.Sha256(),
    HashAlgorithm.sha512 => cg.Sha512(),
    HashAlgorithm.blake3 =>
      throw const SecError(
        SecErrorCode.cryptoAlgorithmUnsupported,
        'BLAKE3 routed through blake3_dart, not cryptography package',
      ),
  };

  // === KDF ===

  @override
  Future<Bytes> kdf({
    required Bytes ikm,
    required Bytes salt,
    Bytes? info,
    int iterations = 100000,
    required int outputLength,
    KdfAlgorithm algorithm = KdfAlgorithm.hkdf,
  }) async {
    final cg.SecretKey key;
    switch (algorithm) {
      case KdfAlgorithm.hkdf:
        final hkdf = cg.Hkdf(
          hmac: cg.Hmac.sha256(),
          outputLength: outputLength,
        );
        key = await hkdf.deriveKey(
          secretKey: cg.SecretKey(ikm),
          nonce: salt,
          info: info ?? const <int>[],
        );
        break;
      case KdfAlgorithm.pbkdf2:
        final pbkdf2 = cg.Pbkdf2(
          macAlgorithm: cg.Hmac.sha256(),
          iterations: iterations,
          bits: outputLength * 8,
        );
        key = await pbkdf2.deriveKey(secretKey: cg.SecretKey(ikm), nonce: salt);
        break;
    }
    final raw = await key.extractBytes();
    return Uint8List.fromList(raw);
  }

  // === CSPRNG ===

  @override
  Bytes randomBytes(int length) {
    final out = Uint8List(length);
    for (var i = 0; i < length; i++) {
      out[i] = _rng.nextInt(256);
    }
    return out;
  }

  // === Key generation ===

  @override
  Future<({KeyMaterial publicKey, KeyMaterial privateKey})>
  generateEd25519KeyPair() async {
    final kp = await _ed25519.newKeyPair();
    final priv = Uint8List.fromList(await kp.extractPrivateKeyBytes());
    final pub = await kp.extractPublicKey();
    return (
      publicKey: KeyMaterial(
        raw: Uint8List.fromList(pub.bytes),
        algorithm: 'ed25519',
        isPrivate: false,
      ),
      privateKey: KeyMaterial(raw: priv, algorithm: 'ed25519', isPrivate: true),
    );
  }

  @override
  Future<({KeyMaterial publicKey, KeyMaterial privateKey})>
  generateX25519KeyPair() async {
    final kp = await _x25519.newKeyPair();
    final priv = Uint8List.fromList(await kp.extractPrivateKeyBytes());
    final pub = await kp.extractPublicKey();
    return (
      publicKey: KeyMaterial(
        raw: Uint8List.fromList(pub.bytes),
        algorithm: 'x25519',
        isPrivate: false,
      ),
      privateKey: KeyMaterial(raw: priv, algorithm: 'x25519', isPrivate: true),
    );
  }

  // === helpers ===

  static String _hex(Bytes b) {
    const chars = '0123456789abcdef';
    final sb = StringBuffer();
    for (final v in b) {
      sb.write(chars[(v >> 4) & 0xF]);
      sb.write(chars[v & 0xF]);
    }
    return sb.toString();
  }

  static Uint8List _hexToBytes(String hex) {
    final out = Uint8List(hex.length ~/ 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
    }
    return out;
  }

  // Keeps dart:convert imported for future CEF use.
  // ignore: unused_element
  void _utf8Placeholder() => utf8.encode('');
}
