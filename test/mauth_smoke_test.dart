import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:appplayer_secure/appplayer_secure.dart';
import 'package:appplayer_secure/src/cryptography/default_crypto_provider.dart';
import 'package:appplayer_secure/src/mutual_auth/default_mutual_auth.dart';
import 'package:appplayer_secure/src/trust_chain/in_memory_trust_chain_validator.dart';

/// Fake peer — this test verifies only sequence-number / encryption / endSession behavior.
/// The full challengeResponse round-trip is covered in a separate IT after the protocol packet (cert serialization) is implemented.
class _NoopPeer implements MAuthPeer {
  @override
  Future<void> send(Bytes message) async {}
  @override
  Stream<Bytes> get incoming => const Stream.empty();
  @override
  Certificate? get presentedCert => null;
}

Certificate _fixtureCert(KeyMaterial pub, String fingerprint) {
  final now = DateTime.now();
  return Certificate(
    derBytes: Uint8List(0),
    serial: 's-1',
    publicKey: pub,
    notBefore: now.subtract(const Duration(minutes: 1)),
    notAfter: now.add(const Duration(days: 365)),
    signatureAlgorithm: 'ed25519',
    fingerprint: fingerprint,
  );
}

void main() {
  late DefaultCryptoProvider crypto;
  late InMemoryTrustChainValidator trust;
  late KeyMaterial localPriv;
  late Certificate localCert;
  late DefaultMutualAuth mauth;

  setUp(() async {
    crypto = DefaultCryptoProvider();
    trust = InMemoryTrustChainValidator();
    final kp = await crypto.generateEd25519KeyPair();
    localPriv = kp.privateKey;
    localCert = _fixtureCert(kp.publicKey, 'fp-local');
    mauth = DefaultMutualAuth(
      crypto: crypto,
      trust: trust,
      localPrivate: localPriv,
      localCert: localCert,
    );
  });

  group('MutualAuth — session ops (handshake protocol in a separate IT)', () {
    test('encryptForPeer / decryptFromPeer round-trip', () async {
      // Inject a session directly (bypassing the handshake) — unit-test encrypt/decrypt.
      final key = crypto.randomBytes(32);
      final session = await _injectSession(mauth, 'sid-1', key);
      expect(session, 'sid-1');

      final msg = Uint8List.fromList('hello vault'.codeUnits);
      final envelope = await mauth.encryptForPeer('sid-1', msg);
      final back = await mauth.decryptFromPeer('sid-1', envelope);
      // First send sequence=1, and the receive matches the same sequence — bidirectional test on the same mauth instance.
      // In production the two sides have separate mauth instances — here we verify only the sequence guard itself.
      expect(back, equals(msg));
    });

    test('decryptFromPeer — rejects sequence replay', () async {
      final key = crypto.randomBytes(32);
      await _injectSession(mauth, 'sid-2', key);
      final msg = Uint8List.fromList('m'.codeUnits);
      final env = await mauth.encryptForPeer('sid-2', msg);
      // First decryption ok
      await mauth.decryptFromPeer('sid-2', env);
      // Decrypt the same envelope again — same sequence → rejected
      expect(
        () => mauth.decryptFromPeer('sid-2', env),
        throwsA(
          isA<SecError>().having(
            (e) => e.code,
            'code',
            SecErrorCode.mauthSequence,
          ),
        ),
      );
    });

    test('endSession — key zeroize + removal from the active list', () async {
      final key = crypto.randomBytes(32);
      await _injectSession(mauth, 'sid-3', key);
      expect(mauth.activeSessions, contains('sid-3'));
      await mauth.endSession('sid-3');
      expect(mauth.activeSessions, isNot(contains('sid-3')));
      // SecError when using an ended session
      expect(
        () => mauth.encryptForPeer('sid-3', Uint8List.fromList([1, 2, 3])),
        throwsA(
          isA<SecError>().having(
            (e) => e.code,
            'code',
            SecErrorCode.sessionNotFound,
          ),
        ),
      );
    });

    test(
      'handshake — challengeResponse throws when there is no response',
      () async {
        // This _NoopPeer never responds → throws on the first nonce receive (StateError or SecError).
        // This test confirms that challengeResponse throws a blocking error when no response arrives.
        expect(
          () =>
              mauth.challengeResponse(_NoopPeer(), peerTrustRoleId: 'partner'),
          throwsA(anything),
        );
      },
      timeout: const Timeout(Duration(seconds: 8)),
    );
  });
}

/// Uses the @visibleForTesting injectSessionForTest.
Future<String> _injectSession(
  DefaultMutualAuth mauth,
  String id,
  Bytes key,
) async {
  mauth.injectSessionForTest(id, key);
  return id;
}
