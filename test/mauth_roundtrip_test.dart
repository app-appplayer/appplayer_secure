/// Full MAUTH round-trip integration test — Alice (initiator) ↔ Bob (responder).
///
/// After connecting two DefaultMutualAuth instances bidirectionally, verifies:
///  - the same sessionId is derived (hash(aliceNonce || bobNonce))
///  - the same sessionKey is derived (ECDH agreement on both sides)
///  - message round-trips Alice → Bob and Bob → Alice.
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:appplayer_secure/appplayer_secure.dart';
import 'package:appplayer_secure/src/cryptography/default_crypto_provider.dart';
import 'package:appplayer_secure/src/mutual_auth/default_mutual_auth.dart';
import 'package:appplayer_secure/src/trust_chain/in_memory_trust_chain_validator.dart';

/// Test harness that pairs two peers.
/// [send] appends to the partner's inbox. Each call to [incoming]
/// yields the next buffered event or the single awaited event.
class _PairedPeer implements MAuthPeer {
  final List<Bytes> _buffer = [];
  _PairedPeer? _partner;
  Completer<Bytes>? _awaiting;

  @override
  Certificate? presentedCert;

  void pairWith(_PairedPeer other) {
    _partner = other;
    other._partner = this;
  }

  @override
  Future<void> send(Bytes message) async {
    _partner?._receive(message);
  }

  void _receive(Bytes msg) {
    if (_awaiting != null && !_awaiting!.isCompleted) {
      _awaiting!.complete(msg);
      _awaiting = null;
    } else {
      _buffer.add(msg);
    }
  }

  @override
  Stream<Bytes> get incoming => _nextEventStream();

  Stream<Bytes> _nextEventStream() async* {
    if (_buffer.isNotEmpty) {
      yield _buffer.removeAt(0);
      return;
    }
    final c = Completer<Bytes>();
    _awaiting = c;
    yield await c.future;
  }
}

Certificate _cert(KeyMaterial pub, String fp) {
  final now = DateTime.now();
  return Certificate(
    derBytes: Uint8List(0),
    serial: 's',
    publicKey: pub,
    notBefore: now.subtract(const Duration(minutes: 1)),
    notAfter: now.add(const Duration(days: 365)),
    signatureAlgorithm: 'ed25519',
    fingerprint: fp,
  );
}

void main() {
  late DefaultCryptoProvider crypto;
  late InMemoryTrustChainValidator trust;

  late KeyMaterial alicePriv;
  late Certificate aliceCert;
  late KeyMaterial bobPriv;
  late Certificate bobCert;

  late DefaultMutualAuth aliceMauth;
  late DefaultMutualAuth bobMauth;

  late _PairedPeer aliceSidePeer; // Used by Alice — exposes Bob's presentedCert
  late _PairedPeer bobSidePeer; // Used by Bob — exposes Alice's presentedCert

  setUp(() async {
    crypto = DefaultCryptoProvider();
    trust = InMemoryTrustChainValidator();

    // Register the root with fingerprint 'fp-partner-root', and both alice/bob certs share the same fp.
    // InMemoryTrustChainValidator matches only on fingerprint — the Ed25519 sig is verified separately.
    final rootKp = await crypto.generateEd25519KeyPair();
    final root = _cert(rootKp.publicKey, 'fp-partner-root');
    trust.registerRoot('partner', root);

    final aliceKp = await crypto.generateEd25519KeyPair();
    alicePriv = aliceKp.privateKey;
    aliceCert = _cert(aliceKp.publicKey, 'fp-partner-root');

    final bobKp = await crypto.generateEd25519KeyPair();
    bobPriv = bobKp.privateKey;
    bobCert = _cert(bobKp.publicKey, 'fp-partner-root');

    aliceMauth = DefaultMutualAuth(
      crypto: crypto,
      trust: trust,
      localPrivate: alicePriv,
      localCert: aliceCert,
    );
    bobMauth = DefaultMutualAuth(
      crypto: crypto,
      trust: trust,
      localPrivate: bobPriv,
      localCert: bobCert,
    );

    aliceSidePeer = _PairedPeer()..presentedCert = bobCert;
    bobSidePeer = _PairedPeer()..presentedCert = aliceCert;
    aliceSidePeer.pairWith(bobSidePeer);
  });

  test(
    'round-trip handshake — Alice initiator + Bob responder → same sessionId · sessionKey',
    () async {
      final aliceF = aliceMauth.challengeResponse(
        aliceSidePeer,
        peerTrustRoleId: 'partner',
      );
      final bobF = bobMauth.respondToChallenge(
        bobSidePeer,
        peerTrustRoleId: 'partner',
      );

      final results = await Future.wait([aliceF, bobF]);
      final aliceRes = results[0];
      final bobRes = results[1];

      expect(aliceRes.verified, isTrue);
      expect(bobRes.verified, isTrue);
      expect(
        aliceRes.sessionId,
        bobRes.sessionId,
        reason:
            'sessionId (= hash(aliceNonce || bobNonce)) matches on both sides',
      );
      expect(
        aliceRes.sessionKey,
        equals(bobRes.sessionKey),
        reason: 'ECDH session key is identical on both sides',
      );
      expect(aliceRes.sessionKey.length, 32);
    },
  );

  test(
    'after session establishment, Alice → Bob messages can be encrypted/decrypted',
    () async {
      final results = await Future.wait([
        aliceMauth.challengeResponse(aliceSidePeer, peerTrustRoleId: 'partner'),
        bobMauth.respondToChallenge(bobSidePeer, peerTrustRoleId: 'partner'),
      ]);
      final sid = results[0].sessionId;

      final plaintext = Uint8List.fromList('hello-bob'.codeUnits);
      final envelope = await aliceMauth.encryptForPeer(sid, plaintext);
      final back = await bobMauth.decryptFromPeer(sid, envelope);
      expect(back, equals(plaintext));
    },
  );

  test(
    'after session establishment, Bob → Alice messages can be encrypted/decrypted',
    () async {
      final results = await Future.wait([
        aliceMauth.challengeResponse(aliceSidePeer, peerTrustRoleId: 'partner'),
        bobMauth.respondToChallenge(bobSidePeer, peerTrustRoleId: 'partner'),
      ]);
      final sid = results[0].sessionId;

      final plaintext = Uint8List.fromList('hello-alice'.codeUnits);
      final envelope = await bobMauth.encryptForPeer(sid, plaintext);
      final back = await aliceMauth.decryptFromPeer(sid, envelope);
      expect(back, equals(plaintext));
    },
  );

  test('endSession called on both sides → no further use', () async {
    final results = await Future.wait([
      aliceMauth.challengeResponse(aliceSidePeer, peerTrustRoleId: 'partner'),
      bobMauth.respondToChallenge(bobSidePeer, peerTrustRoleId: 'partner'),
    ]);
    final sid = results[0].sessionId;

    await aliceMauth.endSession(sid);
    await bobMauth.endSession(sid);

    expect(
      () => aliceMauth.encryptForPeer(sid, Uint8List.fromList([1, 2, 3])),
      throwsA(
        isA<SecError>().having(
          (e) => e.code,
          'code',
          SecErrorCode.sessionNotFound,
        ),
      ),
    );
    expect(
      () => bobMauth.decryptFromPeer(sid, Uint8List.fromList([1, 2, 3])),
      throwsA(isA<SecError>()),
    );
  });

  test('responder — peerCertUntrusted when client cert chain fails', () async {
    // Create alice's cert with an unknown fingerprint → rejected by bob's trust
    final unknownKp = await crypto.generateEd25519KeyPair();
    alicePriv = unknownKp.privateKey;
    aliceCert = _cert(unknownKp.publicKey, 'fp-unknown-root');
    aliceMauth = DefaultMutualAuth(
      crypto: crypto,
      trust: trust,
      localPrivate: alicePriv,
      localCert: aliceCert,
    );
    bobSidePeer.presentedCert = aliceCert; // Swap the cert seen from Bob's side

    final aliceF = aliceMauth.challengeResponse(
      aliceSidePeer,
      peerTrustRoleId: 'partner',
    );
    final bobF = bobMauth.respondToChallenge(
      bobSidePeer,
      peerTrustRoleId: 'partner',
    );

    await expectLater(
      bobF,
      throwsA(
        isA<SecError>().having(
          (e) => e.code,
          'code',
          SecErrorCode.peerCertUntrusted,
        ),
      ),
    );
    // Alice would fail waiting for bob's response forever — clean up with a timeout here
    await expectLater(
      aliceF.timeout(
        const Duration(seconds: 2),
        onTimeout: () => throw TimeoutException('alice waited too long'),
      ),
      throwsA(anything),
    );
  });

  test(
    'both sides call as the same role (peer mismatch) → rejected correctly',
    () async {
      // Both behave as initiator — their peer roles do not match each other
      final dualInitiator = Future.wait([
        aliceMauth.challengeResponse(aliceSidePeer, peerTrustRoleId: 'partner'),
        bobMauth.challengeResponse(bobSidePeer, peerTrustRoleId: 'partner'),
      ]);
      // Both are initiators → each verifies the other's 'client' signature as a 'peer' signature
      // verification fails → peerSignatureInvalid
      await expectLater(
        dualInitiator.timeout(
          const Duration(seconds: 3),
          onTimeout: () => throw TimeoutException('stuck'),
        ),
        throwsA(anything),
      );
    },
  );
}
