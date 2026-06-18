/// MOD-SECURE-MAUTH — default implementation. Ed25519 challenge + X25519 ECDH session key.
library secure.mutual_auth.default_mauth;

import 'dart:convert';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import '../cryptography/crypto_provider.dart';
import '../error/sec_error.dart';
import '../trust_chain/trust_chain_validator.dart';
import '../types/types.dart';
import 'mutual_auth.dart';

class DefaultMutualAuth implements MutualAuth {
  final CryptoProvider _crypto;
  final TrustChainValidator _trust;

  /// This client's long-term Ed25519 keypair (matches the cert).
  final KeyMaterial _localPrivate;
  final Certificate _localCert;

  final Map<String, _Session> _sessions = {};
  final Set<String> _seenChallenges = {};

  /// Default session expiry (15 minutes).
  Duration sessionTtl;

  DefaultMutualAuth({
    required CryptoProvider crypto,
    required TrustChainValidator trust,
    required KeyMaterial localPrivate,
    required Certificate localCert,
    this.sessionTtl = const Duration(minutes: 15),
  }) : _crypto = crypto,
       _trust = trust,
       _localPrivate = localPrivate,
       _localCert = localCert;

  @override
  Future<MAuthResult> challengeResponse(
    MAuthPeer peer, {
    required String peerTrustRoleId,
  }) async {
    // 1) Generate and send client nonce
    final clientNonce = _crypto.randomBytes(32);
    await peer.send(_packetClientNonce(clientNonce));

    // 2) Receive peer nonce + cert
    final peerMsg = await peer.incoming.first.timeout(
      const Duration(seconds: 5),
      onTimeout:
          () =>
              throw const SecError(
                SecErrorCode.handshakeFailed,
                'peer nonce timeout',
              ),
    );
    final peerCert =
        peer.presentedCert ??
        (throw const SecError(
          SecErrorCode.peerCertUntrusted,
          'peer cert missing',
        ));
    final peerNonce = _parsePeerNonce(peerMsg);

    // Replay protection — reject challenge reuse
    final challengeId = _hashChallenge(clientNonce, peerNonce);
    if (_seenChallenges.contains(challengeId)) {
      throw const SecError(SecErrorCode.challengeReused, 'challenge replay');
    }
    _seenChallenges.add(challengeId);

    // 3) Validate peer cert chain (trustRoleId injected by the caller)
    final chainOk = await _trust.validateChain([peerCert], peerTrustRoleId);
    if (!chainOk) {
      throw const SecError(
        SecErrorCode.peerCertUntrusted,
        'peer cert chain rejected',
      );
    }

    // 4) Send client signature
    final ourSignedPayload = Bytes.fromList([
      ...clientNonce,
      ...peerNonce,
      ...'client'.codeUnits,
    ]);
    final clientSig = await _crypto.signSignature(
      message: ourSignedPayload,
      privateKey: _localPrivate,
    );
    await peer.send(_packetClientCertSig(_localCert, clientSig));

    // 5) Receive and verify peer signature
    final peerSigMsg = await peer.incoming.first.timeout(
      const Duration(seconds: 5),
      onTimeout:
          () =>
              throw const SecError(
                SecErrorCode.handshakeFailed,
                'peer sig timeout',
              ),
    );
    final peerSig = _parsePeerSig(peerSigMsg);
    final peerSignedPayload = Bytes.fromList([
      ...peerNonce,
      ...clientNonce,
      ...'peer'.codeUnits,
    ]);
    final sigOk = await _crypto.verifySignature(
      message: peerSignedPayload,
      signature: peerSig,
      publicKey: peerCert.publicKey,
    );
    if (!sigOk) {
      throw const SecError(
        SecErrorCode.peerSignatureInvalid,
        'peer sig invalid',
      );
    }

    // 6) Derive ECDH session key
    final ephemeral = await _crypto.generateX25519KeyPair();
    await peer.send(_packetEphemeralPub(ephemeral.publicKey));
    final peerEphMsg = await peer.incoming.first.timeout(
      const Duration(seconds: 5),
      onTimeout:
          () =>
              throw const SecError(
                SecErrorCode.handshakeFailed,
                'ephemeral timeout',
              ),
    );
    final peerEphPub = _parseEphemeralPub(peerEphMsg);

    final shared = await _crypto.keyAgreement(
      myPrivate: ephemeral.privateKey,
      peerPublic: KeyMaterial(
        raw: peerEphPub,
        algorithm: 'x25519',
        isPrivate: false,
      ),
    );
    final sessionKey = await _crypto.kdf(
      ikm: shared,
      salt: Bytes.fromList([...clientNonce, ...peerNonce]),
      info: Bytes.fromList(utf8.encode('secure.session.v1')),
      outputLength: 32,
    );

    final sessionId = _hashChallenge(clientNonce, peerNonce);
    final result = MAuthResult(
      sessionId: sessionId,
      verified: true,
      sessionKey: sessionKey,
      expiresAt: DateTime.now().add(sessionTtl),
    );
    _sessions[sessionId] = _Session(
      sessionKey: sessionKey,
      expiresAt: result.expiresAt,
    );
    return result;
  }

  @override
  Future<MAuthResult> respondToChallenge(
    MAuthPeer peer, {
    required String peerTrustRoleId,
  }) async {
    // 1) Receive client nonce
    final clientNonceMsg = await peer.incoming.first.timeout(
      const Duration(seconds: 5),
      onTimeout:
          () =>
              throw const SecError(
                SecErrorCode.handshakeFailed,
                'client nonce timeout',
              ),
    );
    final clientNonce = clientNonceMsg.sublist(0, 32);

    // 2) Validate client cert chain (the transport exposes the cert via presentedCert)
    final clientCert =
        peer.presentedCert ??
        (throw const SecError(
          SecErrorCode.peerCertUntrusted,
          'client cert missing',
        ));
    final chainOk = await _trust.validateChain([clientCert], peerTrustRoleId);
    if (!chainOk) {
      throw const SecError(
        SecErrorCode.peerCertUntrusted,
        'client cert chain rejected',
      );
    }

    // 3) Generate our nonce + replay protection + send (matches the initiator's hash ordering)
    final ourNonce = _crypto.randomBytes(32);
    final realChallengeId = _hashChallenge(clientNonce, ourNonce);
    if (_seenChallenges.contains(realChallengeId)) {
      throw const SecError(SecErrorCode.challengeReused, 'challenge replay');
    }
    _seenChallenges.add(realChallengeId);
    await peer.send(_packetClientNonce(ourNonce));

    // 4) Receive client cert+sig → extract sig
    final clientCertSigMsg = await peer.incoming.first.timeout(
      const Duration(seconds: 5),
      onTimeout:
          () =>
              throw const SecError(
                SecErrorCode.handshakeFailed,
                'client sig timeout',
              ),
    );
    final clientSig = _parsePeerSig(clientCertSigMsg);
    final clientSignedPayload = Bytes.fromList([
      ...clientNonce,
      ...ourNonce,
      ...'client'.codeUnits,
    ]);
    final clientSigOk = await _crypto.verifySignature(
      message: clientSignedPayload,
      signature: clientSig,
      publicKey: clientCert.publicKey,
    );
    if (!clientSigOk) {
      throw const SecError(
        SecErrorCode.peerSignatureInvalid,
        'client sig invalid',
      );
    }

    // 5) Send our sig — payload the initiator will verify: [ourNonce + clientNonce + 'peer']
    final ourSignedPayload = Bytes.fromList([
      ...ourNonce,
      ...clientNonce,
      ...'peer'.codeUnits,
    ]);
    final ourSig = await _crypto.signSignature(
      message: ourSignedPayload,
      privateKey: _localPrivate,
    );
    await peer.send(_packetClientCertSig(_localCert, ourSig));

    // 6) Receive client ephemeral pub → send our ephemeral
    final clientEphMsg = await peer.incoming.first.timeout(
      const Duration(seconds: 5),
      onTimeout:
          () =>
              throw const SecError(
                SecErrorCode.handshakeFailed,
                'client ephemeral timeout',
              ),
    );
    final clientEphPub = _parseEphemeralPub(clientEphMsg);

    final ephemeral = await _crypto.generateX25519KeyPair();
    await peer.send(_packetEphemeralPub(ephemeral.publicKey));

    final shared = await _crypto.keyAgreement(
      myPrivate: ephemeral.privateKey,
      peerPublic: KeyMaterial(
        raw: clientEphPub,
        algorithm: 'x25519',
        isPrivate: false,
      ),
    );
    final sessionKey = await _crypto.kdf(
      ikm: shared,
      salt: Bytes.fromList([...clientNonce, ...ourNonce]),
      info: Bytes.fromList(utf8.encode('secure.session.v1')),
      outputLength: 32,
    );

    final result = MAuthResult(
      sessionId: realChallengeId,
      verified: true,
      sessionKey: sessionKey,
      expiresAt: DateTime.now().add(sessionTtl),
    );
    _sessions[realChallengeId] = _Session(
      sessionKey: sessionKey,
      expiresAt: result.expiresAt,
    );
    return result;
  }

  @override
  Future<Bytes> encryptForPeer(String sessionId, Bytes plaintext) async {
    final s = _activeSession(sessionId);
    final nonce = _crypto.randomBytes(12);
    // sequence number prefix (8B big-endian)
    final seq = s.nextOutSequence();
    final seqBytes = _u64Be(seq);
    final body = Bytes.fromList([...seqBytes, ...plaintext]);
    final ct = await _crypto.encryptAEAD(
      plaintext: body,
      key: s.sessionKey,
      nonce: nonce,
    );
    return Bytes.fromList([...nonce, ...ct]);
  }

  @override
  Future<Bytes> decryptFromPeer(String sessionId, Bytes envelope) async {
    final s = _activeSession(sessionId);
    if (envelope.length < 12) {
      throw const SecError(SecErrorCode.handshakeFailed, 'envelope too short');
    }
    final nonce = envelope.sublist(0, 12);
    final ct = envelope.sublist(12);
    final body = await _crypto.decryptAEAD(
      ciphertext: ct,
      key: s.sessionKey,
      nonce: nonce,
    );
    if (body.length < 8) {
      throw const SecError(SecErrorCode.mauthSequence, 'no sequence prefix');
    }
    final seq = _readU64Be(body.sublist(0, 8));
    if (!s.acceptInSequence(seq)) {
      throw const SecError(
        SecErrorCode.mauthSequence,
        'sequence replay or out-of-order',
      );
    }
    return body.sublist(8);
  }

  @override
  Future<void> endSession(String sessionId) async {
    final s = _sessions.remove(sessionId);
    if (s != null) s.zeroize();
  }

  @override
  Set<String> get activeSessions => _sessions.keys.toSet();

  /// Test-only — bypasses the handshake and injects a session directly.
  /// Production code must use [challengeResponse] only.
  @visibleForTesting
  void injectSessionForTest(
    String sessionId,
    Bytes sessionKey, {
    Duration? ttl,
  }) {
    _sessions[sessionId] = _Session(
      sessionKey: Uint8List.fromList(sessionKey),
      expiresAt: DateTime.now().add(ttl ?? sessionTtl),
    );
  }

  // === helpers ===

  _Session _activeSession(String sessionId) {
    final s = _sessions[sessionId];
    if (s == null) {
      throw SecError(SecErrorCode.sessionNotFound, 'session $sessionId');
    }
    if (DateTime.now().isAfter(s.expiresAt)) {
      _sessions.remove(sessionId);
      s.zeroize();
      throw SecError(SecErrorCode.sessionExpired, 'session $sessionId expired');
    }
    return s;
  }

  String _hashChallenge(Bytes clientNonce, Bytes peerNonce) {
    return _crypto.hashHexSync(
      Bytes.fromList([...clientNonce, ...peerNonce]),
      HashAlgorithm.sha256,
    );
  }

  // Packet format (simplified — a real protocol should use protobuf/CBOR):
  //   client_nonce: <32B>
  //   peer_nonce_cert: <32B nonce> | <cert DER>
  //   client_cert_sig: <cert DER> | <sig 64B>
  //   peer_sig: <64B>
  //   ephemeral_pub: <32B>
  // This default implementation uses raw bytes only — the caller must provide a
  // peer implementation compatible with the _parse* helpers.
  Bytes _packetClientNonce(Bytes nonce) => nonce;
  Bytes _parsePeerNonce(Bytes msg) => msg.sublist(0, 32);
  Bytes _packetClientCertSig(Certificate cert, Bytes sig) =>
      Bytes.fromList([...cert.derBytes, ...sig]);
  Bytes _parsePeerSig(Bytes msg) => msg.sublist(0, 64);
  Bytes _packetEphemeralPub(KeyMaterial pub) => pub.raw;
  Bytes _parseEphemeralPub(Bytes msg) => msg.sublist(0, 32);

  static Bytes _u64Be(int n) {
    final b = ByteData(8)..setUint64(0, n, Endian.big);
    return b.buffer.asUint8List();
  }

  static int _readU64Be(Bytes b) =>
      ByteData.sublistView(b).getUint64(0, Endian.big);
}

class _Session {
  Bytes sessionKey;
  final DateTime expiresAt;
  int _outSeq = 0;
  int _lastInSeq = -1;

  _Session({required this.sessionKey, required this.expiresAt});

  int nextOutSequence() => ++_outSeq;

  bool acceptInSequence(int seq) {
    if (seq <= _lastInSeq) return false;
    _lastInSeq = seq;
    return true;
  }

  void zeroize() {
    for (var i = 0; i < sessionKey.length; i++) {
      sessionKey[i] = 0;
    }
  }
}
