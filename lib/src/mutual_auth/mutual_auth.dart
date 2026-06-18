/// MOD-SECURE-MAUTH — Challenge-response (Ed25519) + ECDH session key (X25519).
library secure.mutual_auth;

import '../types/types.dart';

abstract class MutualAuth {
  /// Mutual handshake with a peer — challenge-response + ECDH session key derivation (initiator role).
  /// [peerTrustRoleId] — injected by the caller when validating the peer cert chain (e.g. 'partner', 'customer').
  Future<MAuthResult> challengeResponse(
    MAuthPeer peer, {
    required String peerTrustRoleId,
  });

  /// Respond to a challenge initiated by a peer (responder role — e.g. the USB security device side, or the server side).
  /// Both sides derive the same session key. The sessionId is identical on the initiator and responder.
  Future<MAuthResult> respondToChallenge(
    MAuthPeer peer, {
    required String peerTrustRoleId,
  });

  /// Encrypt a message on an active session (to send to the peer).
  Future<Bytes> encryptForPeer(String sessionId, Bytes plaintext);

  /// Decrypt a message on an active session (received from the peer). The sequence number is verified automatically.
  Future<Bytes> decryptFromPeer(String sessionId, Bytes ciphertext);

  /// End the session — zeroize the key.
  Future<void> endSession(String sessionId);

  /// List active session IDs.
  Set<String> get activeSessions;
}

/// Peer abstraction — USB device, network endpoint, etc.
abstract class MAuthPeer {
  /// Send a message (the caller supplies the concrete USB / TCP / ... transport).
  Future<void> send(Bytes message);

  /// Incoming message stream.
  Stream<Bytes> get incoming;

  /// The cert presented by the peer (received in the first handshake step).
  Certificate? get presentedCert;
}

class MAuthResult {
  final String sessionId;
  final bool verified;
  final Bytes
  sessionKey; // Session encryption key (used internally by encryptForPeer)
  final DateTime expiresAt;

  const MAuthResult({
    required this.sessionId,
    required this.verified,
    required this.sessionKey,
    required this.expiresAt,
  });
}
