/// MOD-APSEC-ROLES — MakeMind Root CA registry.
library appplayer_secure.root_cas;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter/services.dart' show rootBundle;
import 'package:appplayer_secure/appplayer_secure.dart';

/// MakeMind's own Root CA format (does not use X.509).
///
/// The build pipeline generates an Ed25519 keypair per role (8 roles), then
/// serializes the public key + metadata to JSON. It is embedded as an app asset
/// and parsed at runtime via [AppPlayerRootCAs.fromJsonSpec].
///
/// JSON shape:
/// ```json
/// {
///   "marketplace": {
///     "publicKeyBase64": "<32B Ed25519 pub>",
///     "serial": "root-marketplace-2026",
///     "notBefore": "2026-01-01T00:00:00Z",
///     "notAfter": "2030-01-01T00:00:00Z"
///   },
///   "variant": { ... },
///   ...
/// }
/// ```
///
/// [fingerprint] is computed automatically as the hex of SHA-256(publicKey raw bytes).
class AppPlayerRootCAs {
  final Map<TrustRole, Certificate> _roots;

  const AppPlayerRootCAs._(this._roots);

  /// Compile-time embedded — includes all 8 certs at build time.
  /// Parses the JSON string the caller generated in the build pipeline.
  /// For staging / test, use [fromJsonSpec] / [fromMap] directly.
  factory AppPlayerRootCAs.compileTime(String embeddedJsonSpec) =>
      AppPlayerRootCAs.fromJsonString(embeddedJsonSpec);

  /// JSON string → AppPlayerRootCAs.
  factory AppPlayerRootCAs.fromJsonString(String jsonSpec) =>
      AppPlayerRootCAs.fromJsonSpec(
        (jsonDecode(jsonSpec) as Map).cast<String, Object?>(),
      );

  /// Load the spec from a Flutter asset (must be declared in the app's
  /// pubspec.yaml under flutter.assets). The file is UTF-8 JSON in the
  /// shape documented on the class.
  static Future<AppPlayerRootCAs> fromAsset(String assetPath) async {
    final raw = await rootBundle.loadString(assetPath);
    return AppPlayerRootCAs.fromJsonString(raw);
  }

  /// Already-parsed JSON Map → AppPlayerRootCAs.
  /// Unspecified roles are skipped (the caller can fill them in via override).
  factory AppPlayerRootCAs.fromJsonSpec(Map<String, Object?> spec) {
    final roots = <TrustRole, Certificate>{};
    for (final role in TrustRole.values) {
      final entry = spec[role.roleId];
      if (entry == null) continue;
      final m = (entry as Map).cast<String, Object?>();
      roots[role] = _certFromSpec(m);
    }
    return AppPlayerRootCAs._(Map.unmodifiable(roots));
  }

  /// Empty registry (for testing).
  factory AppPlayerRootCAs.empty() => const AppPlayerRootCAs._({});

  /// For test / staging / partner contracts — the caller injects the Root CA map directly.
  factory AppPlayerRootCAs.fromMap(Map<TrustRole, Certificate> roots) {
    return AppPlayerRootCAs._(Map.unmodifiable(roots));
  }

  /// Test / staging override — replace a single role.
  AppPlayerRootCAs override({
    required TrustRole role,
    required Certificate cert,
  }) {
    return AppPlayerRootCAs._({..._roots, role: cert});
  }

  Certificate forRole(TrustRole role) =>
      _roots[role] ?? (throw StateError('no Root CA for $role'));

  /// The injected roles (those of TrustRole.values present in the spec).
  Set<TrustRole> get registeredRoles => _roots.keys.toSet();

  /// Register them all with utils/secure during FACADE init.
  void registerAll(TrustChainValidator trust) {
    for (final entry in _roots.entries) {
      trust.registerRoot(entry.key.roleId, entry.value);
    }
  }
}

/// JSON entry → Certificate.
Certificate _certFromSpec(Map<String, Object?> m) {
  final pubB64 = m['publicKeyBase64'] as String?;
  if (pubB64 == null) {
    throw const FormatException('root CA spec missing publicKeyBase64');
  }
  final pubBytes = base64.decode(pubB64);
  if (pubBytes.length != 32) {
    throw FormatException(
      'publicKeyBase64 must decode to 32 bytes (Ed25519) — got ${pubBytes.length}',
    );
  }
  final publicKey = KeyMaterial(
    raw: Uint8List.fromList(pubBytes),
    algorithm: (m['algorithm'] as String?) ?? 'ed25519',
    isPrivate: false,
  );
  final serial =
      (m['serial'] as String?) ??
      (throw const FormatException('root CA spec missing serial'));
  final notBeforeStr = m['notBefore'] as String?;
  final notAfterStr = m['notAfter'] as String?;
  if (notBeforeStr == null || notAfterStr == null) {
    throw const FormatException('root CA spec missing notBefore/notAfter');
  }
  // fingerprint is taken from the spec, or computed automatically as the hex of SHA-256(pub bytes).
  final fingerprint =
      (m['fingerprint'] as String?) ?? sha256.convert(pubBytes).toString();
  return Certificate(
    derBytes: Uint8List.fromList(
      pubBytes,
    ), // self-contained format — stores the raw pub in the DER slot
    serial: serial,
    publicKey: publicKey,
    notBefore: DateTime.parse(notBeforeStr),
    notAfter: DateTime.parse(notAfterStr),
    signatureAlgorithm: (m['algorithm'] as String?) ?? 'ed25519',
    fingerprint: fingerprint,
  );
}
