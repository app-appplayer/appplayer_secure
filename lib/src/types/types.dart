/// Common types — domain-neutral.
library secure.types;

import 'dart:typed_data';

/// Arbitrary byte sequence (alias for Uint8List).
typedef Bytes = Uint8List;

/// Public/private key material.
class KeyMaterial {
  final Bytes raw;
  final String algorithm; // 'ed25519' · 'x25519' · 'aes-256' · 'chacha20'
  final bool isPrivate;

  const KeyMaterial({
    required this.raw,
    required this.algorithm,
    required this.isPrivate,
  });

  KeyMaterial get publicOnly =>
      isPrivate
          ? KeyMaterial(raw: raw, algorithm: algorithm, isPrivate: false)
          : this;
}

/// X.509 certificate wrapper (library-internal representation).
class Certificate {
  final Bytes derBytes; // DER encoding
  final String serial;
  final KeyMaterial publicKey;
  final DateTime notBefore;
  final DateTime notAfter;
  final String signatureAlgorithm; // 'ed25519' · 'rsa-sha256', etc.
  final List<Uri> crlDistributionPoints;
  final String fingerprint; // SHA-256 hex

  const Certificate({
    required this.derBytes,
    required this.serial,
    required this.publicKey,
    required this.notBefore,
    required this.notAfter,
    required this.signatureAlgorithm,
    this.crlDistributionPoints = const [],
    required this.fingerprint,
  });

  bool get isExpired {
    final now = DateTime.now();
    return now.isBefore(notBefore) || now.isAfter(notAfter);
  }

  /// Parses from a PEM (-----BEGIN CERTIFICATE-----) string.
  static Certificate fromPem(String pem) {
    throw UnimplementedError('Certificate.fromPem — backend impl required');
  }

  /// To-Be-Signed bytes — verified against the parent cert's publicKey during
  /// chain validation.
  Bytes get tbsBytes {
    throw UnimplementedError('Certificate.tbsBytes — backend impl required');
  }

  /// This cert's signature (issued by the parent).
  Bytes get signature {
    throw UnimplementedError('Certificate.signature — backend impl required');
  }
}

/// Algorithm identifiers.
enum SignatureAlgorithm { ed25519 }

enum AEADAlgorithm { chacha20Poly1305, aesGcm }

enum HashAlgorithm { sha256, sha512, blake3 }

enum KdfAlgorithm { hkdf, pbkdf2 }
