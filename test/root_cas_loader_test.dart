import 'dart:convert';
import 'dart:typed_data';

import 'package:appplayer_secure/appplayer_secure.dart';
import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter_test/flutter_test.dart';
import 'package:appplayer_secure/appplayer_secure.dart' as sec;
import 'package:appplayer_secure/src/cryptography/default_crypto_provider.dart';

/// JSON spec helper — returns fixed Ed25519 pubkey fixtures for the given roles.
Future<Map<String, Object?>> _buildFixtureSpec(List<TrustRole> roles) async {
  final crypto = DefaultCryptoProvider();
  final spec = <String, Object?>{};
  for (final role in roles) {
    final kp = await crypto.generateEd25519KeyPair();
    spec[role.roleId] = {
      'publicKeyBase64': base64.encode(kp.publicKey.raw),
      'serial': 'root-${role.roleId}-test',
      'notBefore': '2026-01-01T00:00:00Z',
      'notAfter': '2030-01-01T00:00:00Z',
    };
  }
  return spec;
}

void main() {
  group('AppPlayerRootCAs.fromJsonSpec', () {
    test(
      'full 8-role spec → all loaded + accurate TrustRole mapping',
      () async {
        final spec = await _buildFixtureSpec(TrustRole.values);
        final roots = AppPlayerRootCAs.fromJsonSpec(spec);
        expect(roots.registeredRoles.length, TrustRole.values.length);
        for (final role in TrustRole.values) {
          final cert = roots.forRole(role);
          expect(cert.serial, 'root-${role.roleId}-test');
          expect(cert.signatureAlgorithm, 'ed25519');
        }
      },
    );

    test(
      'partial spec (marketplace + partner only) → skips unspecified roles',
      () async {
        final spec = await _buildFixtureSpec([
          TrustRole.marketplace,
          TrustRole.partner,
        ]);
        final roots = AppPlayerRootCAs.fromJsonSpec(spec);
        expect(roots.registeredRoles, {
          TrustRole.marketplace,
          TrustRole.partner,
        });
        expect(() => roots.forRole(TrustRole.variant), throwsStateError);
      },
    );

    test('fingerprint auto-computation — SHA-256(publicKey bytes)', () async {
      final crypto = DefaultCryptoProvider();
      final kp = await crypto.generateEd25519KeyPair();
      final expectedFp = sha256.convert(kp.publicKey.raw).toString();
      final spec = {
        'marketplace': {
          'publicKeyBase64': base64.encode(kp.publicKey.raw),
          'serial': 'serial-1',
          'notBefore': '2026-01-01T00:00:00Z',
          'notAfter': '2030-01-01T00:00:00Z',
        },
      };
      final roots = AppPlayerRootCAs.fromJsonSpec(spec);
      final cert = roots.forRole(TrustRole.marketplace);
      expect(cert.fingerprint, expectedFp);
    });

    test('explicit fingerprint — uses the value from the spec', () async {
      final crypto = DefaultCryptoProvider();
      final kp = await crypto.generateEd25519KeyPair();
      final spec = {
        'marketplace': {
          'publicKeyBase64': base64.encode(kp.publicKey.raw),
          'serial': 'serial-1',
          'notBefore': '2026-01-01T00:00:00Z',
          'notAfter': '2030-01-01T00:00:00Z',
          'fingerprint': 'custom-fp-override',
        },
      };
      final roots = AppPlayerRootCAs.fromJsonSpec(spec);
      expect(
        roots.forRole(TrustRole.marketplace).fingerprint,
        'custom-fp-override',
      );
    });

    test('publicKey not 32B → FormatException', () {
      final spec = {
        'marketplace': {
          'publicKeyBase64': base64.encode(Uint8List(16)), // Wrong length
          'serial': 's', 'notBefore': '2026-01-01T00:00:00Z',
          'notAfter': '2030-01-01T00:00:00Z',
        },
      };
      expect(
        () => AppPlayerRootCAs.fromJsonSpec(spec),
        throwsA(isA<FormatException>()),
      );
    });

    test('missing publicKeyBase64 → FormatException', () {
      final spec = {
        'marketplace': {
          'serial': 's',
          'notBefore': '2026-01-01T00:00:00Z',
          'notAfter': '2030-01-01T00:00:00Z',
        },
      };
      expect(
        () => AppPlayerRootCAs.fromJsonSpec(spec),
        throwsA(isA<FormatException>()),
      );
    });

    test('missing serial / notBefore / notAfter → FormatException', () async {
      final crypto = DefaultCryptoProvider();
      final kp = await crypto.generateEd25519KeyPair();
      final validKey = base64.encode(kp.publicKey.raw);
      // notBefore missing
      expect(
        () => AppPlayerRootCAs.fromJsonSpec({
          'marketplace': {
            'publicKeyBase64': validKey,
            'serial': 's',
            'notAfter': '2030-01-01T00:00:00Z',
          },
        }),
        throwsA(isA<FormatException>()),
      );
      // serial missing
      expect(
        () => AppPlayerRootCAs.fromJsonSpec({
          'marketplace': {
            'publicKeyBase64': validKey,
            'notBefore': '2026-01-01T00:00:00Z',
            'notAfter': '2030-01-01T00:00:00Z',
          },
        }),
        throwsA(isA<FormatException>()),
      );
    });
  });

  group('AppPlayerRootCAs.fromJsonString / compileTime', () {
    test('JSON string → parses successfully', () async {
      final spec = await _buildFixtureSpec([TrustRole.marketplace]);
      final jsonStr = jsonEncode(spec);
      final roots = AppPlayerRootCAs.fromJsonString(jsonStr);
      expect(roots.registeredRoles, {TrustRole.marketplace});
    });

    test('compileTime(jsonStr) — same behavior as fromJsonString', () async {
      final spec = await _buildFixtureSpec([TrustRole.partner]);
      final roots = AppPlayerRootCAs.compileTime(jsonEncode(spec));
      expect(roots.registeredRoles, {TrustRole.partner});
    });
  });

  group('production factory — exposes the audit remote sink', () {
    test('batch is sent via flush when auditRemoteSink is injected', () async {
      final crypto = DefaultCryptoProvider();
      final rootKp = await crypto.generateEd25519KeyPair();
      final rootCert = Certificate(
        derBytes: Uint8List.fromList(rootKp.publicKey.raw),
        serial: 'root',
        publicKey: rootKp.publicKey,
        notBefore: DateTime.utc(2026),
        notAfter: DateTime.utc(2030),
        signatureAlgorithm: 'ed25519',
        fingerprint: 'fp-root',
      );
      final rootCAs = AppPlayerRootCAs.fromMap({
        for (final r in TrustRole.values) r: rootCert,
      });
      final localKp = await crypto.generateEd25519KeyPair();
      final localCert = Certificate(
        derBytes: Uint8List.fromList(localKp.publicKey.raw),
        serial: 'local',
        publicKey: localKp.publicKey,
        notBefore: DateTime.utc(2026),
        notAfter: DateTime.utc(2030),
        signatureAlgorithm: 'ed25519',
        fingerprint: 'fp-local',
      );
      final remote = _MemoryRemoteSink();
      final secure = AppPlayerSecure.production(
        rootCAs: rootCAs,
        localPrivate: localKp.privateKey,
        localCert: localCert,
        storageOverride: _throwawayStorage(),
        auditRemoteSink: remote,
      );
      secure.audit.record(
        AppContractCreated(
          contractId: 'c1',
          customerId: 'cust',
          type: 'industrial',
        ),
      );
      await Future<void>.delayed(Duration.zero);
      await secure.audit.flush();
      expect(remote.pushed.length, 1);
      expect(remote.pushed.first.length, 1);
      expect(remote.pushed.first.first.payload['name'], 'app_contract_created');
    });
  });

  group('registerAll — registers only the injected roles in trust', () {
    test(
      'partial spec → only those roles registered in TrustChainValidator',
      () async {
        final spec = await _buildFixtureSpec([
          TrustRole.marketplace,
          TrustRole.variant,
        ]);
        final roots = AppPlayerRootCAs.fromJsonSpec(spec);
        final crypto = DefaultCryptoProvider();
        final localKp = await crypto.generateEd25519KeyPair();
        final localCert = Certificate(
          derBytes: Uint8List(0),
          serial: 'local',
          publicKey: localKp.publicKey,
          notBefore: DateTime.now().subtract(const Duration(days: 1)),
          notAfter: DateTime.now().add(const Duration(days: 365)),
          signatureAlgorithm: 'ed25519',
          fingerprint: 'fp-local',
        );
        final secure = AppPlayerSecure.production(
          rootCAs: roots,
          localPrivate: localKp.privateKey,
          localCert: localCert,
          storageOverride: _throwawayStorage(),
        );
        expect(secure.trust.registeredRoles.toSet(), {
          TrustRole.marketplace.roleId,
          TrustRole.variant.roleId,
        });
      },
    );
  });
}

sec.SecureStorage _throwawayStorage() => _NoopStorage();

class _MemoryRemoteSink implements sec.RemoteSink {
  final List<List<sec.AuditEntry>> pushed = [];
  @override
  Future<void> push(List<sec.AuditEntry> batch) async {
    pushed.add(List.unmodifiable(batch));
  }
}

class _NoopStorage implements sec.SecureStorage {
  @override
  Future<String?> read(String key, {String namespace = 'default'}) async =>
      null;
  @override
  Future<void> write(
    String key,
    String value, {
    String namespace = 'default',
  }) async {}
  @override
  Future<void> delete(String key, {String namespace = 'default'}) async {}
  @override
  Future<bool> exists(String key, {String namespace = 'default'}) async =>
      false;
  @override
  Future<void> wipeNamespace(String namespacePrefix) async {}
  @override
  Future<void> wipeAll() async {}
  @override
  Future<List<String>> listKeys({
    String namespace = 'default',
    String? prefix,
  }) async => const [];
}
