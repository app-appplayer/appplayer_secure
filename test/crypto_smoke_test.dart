import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:appplayer_secure/appplayer_secure.dart';
import 'package:appplayer_secure/src/cryptography/default_crypto_provider.dart';

void main() {
  late DefaultCryptoProvider crypto;

  setUp(() {
    crypto = DefaultCryptoProvider();
  });

  group('CryptoProvider smoke', () {
    test('Ed25519 sign + verify round-trip', () async {
      final kp = await crypto.generateEd25519KeyPair();
      final msg = Uint8List.fromList('hello'.codeUnits);
      final sig = await crypto.signSignature(
        message: msg,
        privateKey: kp.privateKey,
      );
      final ok = await crypto.verifySignature(
        message: msg,
        signature: sig,
        publicKey: kp.publicKey,
      );
      expect(ok, isTrue);
    });

    test('Ed25519 detects tampered message', () async {
      final kp = await crypto.generateEd25519KeyPair();
      final msg = Uint8List.fromList('hello'.codeUnits);
      final sig = await crypto.signSignature(
        message: msg,
        privateKey: kp.privateKey,
      );
      final tampered = Uint8List.fromList('hellp'.codeUnits);
      final ok = await crypto.verifySignature(
        message: tampered,
        signature: sig,
        publicKey: kp.publicKey,
      );
      expect(ok, isFalse);
    });

    test('X25519 ECDH — both sides derive same shared secret', () async {
      final a = await crypto.generateX25519KeyPair();
      final b = await crypto.generateX25519KeyPair();
      final aShared = await crypto.keyAgreement(
        myPrivate: a.privateKey,
        peerPublic: b.publicKey,
      );
      final bShared = await crypto.keyAgreement(
        myPrivate: b.privateKey,
        peerPublic: a.publicKey,
      );
      expect(aShared, equals(bShared));
      expect(aShared.length, 32);
    });

    test('AEAD ChaCha20-Poly1305 round-trip + AAD', () async {
      final key = crypto.randomBytes(32);
      final nonce = crypto.randomBytes(12);
      final plain = Uint8List.fromList('secret payload'.codeUnits);
      final aad = Uint8List.fromList('context'.codeUnits);
      final ct = await crypto.encryptAEAD(
        plaintext: plain,
        key: key,
        nonce: nonce,
        aad: aad,
      );
      final pt = await crypto.decryptAEAD(
        ciphertext: ct,
        key: key,
        nonce: nonce,
        aad: aad,
      );
      expect(pt, equals(plain));
    });

    test('AEAD detects AAD tamper', () async {
      final key = crypto.randomBytes(32);
      final nonce = crypto.randomBytes(12);
      final plain = Uint8List.fromList('secret'.codeUnits);
      final ct = await crypto.encryptAEAD(
        plaintext: plain,
        key: key,
        nonce: nonce,
        aad: Uint8List.fromList('a'.codeUnits),
      );
      expect(
        () => crypto.decryptAEAD(
          ciphertext: ct,
          key: key,
          nonce: nonce,
          aad: Uint8List.fromList('b'.codeUnits),
        ),
        throwsA(
          isA<SecError>().having(
            (e) => e.code,
            'code',
            SecErrorCode.aeadAuthenticationFailed,
          ),
        ),
      );
    });

    test('SHA-256 hashHex deterministic + RFC vector', () async {
      final input = Uint8List.fromList('abc'.codeUnits);
      final hex = await crypto.hashHex(input, HashAlgorithm.sha256);
      // RFC 6234 — sha256("abc")
      expect(
        hex,
        'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
      );
    });

    test('TC-CRYPTO-031 BLAKE3("abc") matches official test vector', () async {
      final input = Uint8List.fromList('abc'.codeUnits);
      // Official BLAKE3 test vector (256-bit output).
      const expected =
          '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85';
      expect(await crypto.hashHex(input, HashAlgorithm.blake3), expected);
      expect(crypto.hashHexSync(input, HashAlgorithm.blake3), expected);
      final raw = await crypto.hash(input, HashAlgorithm.blake3);
      expect(raw.length, 32);
    });

    test('BLAKE3 empty input produces IV-based digest', () async {
      final input = Uint8List(0);
      // Official BLAKE3 test vector for the empty message.
      const expected =
          'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262';
      expect(await crypto.hashHex(input, HashAlgorithm.blake3), expected);
    });

    test('CSPRNG produces non-repeating output', () {
      final a = crypto.randomBytes(32);
      final b = crypto.randomBytes(32);
      expect(a.length, 32);
      expect(a, isNot(equals(b)));
    });

    test('HKDF derives key of requested length', () async {
      final key = await crypto.kdf(
        ikm: crypto.randomBytes(32),
        salt: crypto.randomBytes(16),
        info: Uint8List.fromList('app-context'.codeUnits),
        outputLength: 32,
      );
      expect(key.length, 32);
    });
  });
}
