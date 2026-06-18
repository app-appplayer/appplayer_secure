/// MOD-APSEC-IDENTITY — device local identity (Ed25519 keypair + self cert).
///
/// First boot: generates an Ed25519 keypair, self-issues a certificate that
/// vouches for the public key, and persists both to the facade's secure
/// storage. Subsequent boots: loads the persisted material.
///
/// The cert returned here is **not** a trust anchor — it is the identity the
/// device presents in mutual-auth handshakes. Trust anchors live in
/// `AppPlayerRootCAs` and are bundled as assets.
library appplayer_secure.local_identity_store;

import 'dart:convert';
import 'dart:typed_data';

import 'package:appplayer_secure/appplayer_secure.dart';
import 'package:appplayer_secure/src/cryptography/default_crypto_provider.dart';

class LocalIdentity {
  const LocalIdentity({required this.privateKey, required this.cert});

  final KeyMaterial privateKey;
  final Certificate cert;
}

class LocalIdentityStore {
  LocalIdentityStore({
    required SecureStorage storage,
    CryptoProvider? crypto,
    this.namespace = 'appplayer.identity',
    this.privateKeyKey = 'ed25519.private',
    this.publicKeyKey = 'ed25519.public',
    this.serialKey = 'cert.serial',
    this.notBeforeKey = 'cert.notBefore',
    this.notAfterKey = 'cert.notAfter',
    this.certValidity = const Duration(days: 365 * 5),
  }) : _storage = storage,
       _crypto = crypto ?? DefaultCryptoProvider();

  final SecureStorage _storage;
  final CryptoProvider _crypto;
  final String namespace;
  final String privateKeyKey;
  final String publicKeyKey;
  final String serialKey;
  final String notBeforeKey;
  final String notAfterKey;
  final Duration certValidity;

  /// Load the persisted identity or generate + persist a new one atomically.
  Future<LocalIdentity> loadOrCreate() async {
    final existing = await _tryLoad();
    if (existing != null) return existing;
    return _generateAndPersist();
  }

  Future<LocalIdentity?> _tryLoad() async {
    final privB64 = await _storage.read(privateKeyKey, namespace: namespace);
    final pubB64 = await _storage.read(publicKeyKey, namespace: namespace);
    final serial = await _storage.read(serialKey, namespace: namespace);
    final notBeforeStr = await _storage.read(
      notBeforeKey,
      namespace: namespace,
    );
    final notAfterStr = await _storage.read(notAfterKey, namespace: namespace);
    if (privB64 == null ||
        pubB64 == null ||
        serial == null ||
        notBeforeStr == null ||
        notAfterStr == null) {
      return null;
    }
    final priv = KeyMaterial(
      raw: Uint8List.fromList(base64.decode(privB64)),
      algorithm: 'ed25519',
      isPrivate: true,
    );
    final pubBytes = Uint8List.fromList(base64.decode(pubB64));
    final pub = KeyMaterial(
      raw: pubBytes,
      algorithm: 'ed25519',
      isPrivate: false,
    );
    return LocalIdentity(
      privateKey: priv,
      cert: _buildCert(
        pub: pub,
        serial: serial,
        notBefore: DateTime.parse(notBeforeStr),
        notAfter: DateTime.parse(notAfterStr),
      ),
    );
  }

  Future<LocalIdentity> _generateAndPersist() async {
    final kp = await _crypto.generateEd25519KeyPair();
    final now = DateTime.now().toUtc();
    final serial = 'local-${now.microsecondsSinceEpoch.toRadixString(16)}';
    final notBefore = now.subtract(const Duration(minutes: 1));
    final notAfter = now.add(certValidity);
    await _storage.write(
      privateKeyKey,
      base64.encode(kp.privateKey.raw),
      namespace: namespace,
    );
    await _storage.write(
      publicKeyKey,
      base64.encode(kp.publicKey.raw),
      namespace: namespace,
    );
    await _storage.write(serialKey, serial, namespace: namespace);
    await _storage.write(
      notBeforeKey,
      notBefore.toIso8601String(),
      namespace: namespace,
    );
    await _storage.write(
      notAfterKey,
      notAfter.toIso8601String(),
      namespace: namespace,
    );
    return LocalIdentity(
      privateKey: kp.privateKey,
      cert: _buildCert(
        pub: kp.publicKey,
        serial: serial,
        notBefore: notBefore,
        notAfter: notAfter,
      ),
    );
  }

  Certificate _buildCert({
    required KeyMaterial pub,
    required String serial,
    required DateTime notBefore,
    required DateTime notAfter,
  }) {
    return Certificate(
      derBytes: Uint8List.fromList(pub.raw),
      serial: serial,
      publicKey: pub,
      notBefore: notBefore,
      notAfter: notAfter,
      signatureAlgorithm: 'ed25519',
      fingerprint: _fingerprintHex(pub.raw),
    );
  }

  static String _fingerprintHex(List<int> bytes) {
    const chars = '0123456789abcdef';
    final sb = StringBuffer();
    for (final v in bytes) {
      sb.write(chars[(v >> 4) & 0xF]);
      sb.write(chars[v & 0xF]);
    }
    return sb.toString();
  }
}
