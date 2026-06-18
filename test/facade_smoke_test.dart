import 'dart:typed_data';

import 'package:appplayer_secure/appplayer_secure.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:appplayer_secure/src/audit/default_audit_logger.dart';
import 'package:appplayer_secure/src/cryptography/default_crypto_provider.dart';
import 'package:appplayer_secure/src/signature/default_signature_verifier.dart';
import 'package:appplayer_secure/src/trust_chain/in_memory_trust_chain_validator.dart';
import 'package:appplayer_secure/src/mutual_auth/default_mutual_auth.dart';
import 'package:appplayer_secure/src/biometric/default_biometric_adapter.dart';

/// Test cert fixture.
Certificate _fixtureCert(KeyMaterial pub, String fingerprint) {
  final now = DateTime.now();
  return Certificate(
    derBytes: Uint8List(0),
    serial: 's-test',
    publicKey: pub,
    notBefore: now.subtract(const Duration(minutes: 1)),
    notAfter: now.add(const Duration(days: 365)),
    signatureAlgorithm: 'ed25519',
    fingerprint: fingerprint,
  );
}

/// Demonstrates how Pro/X/Custom assemble AppPlayerSecure.init in tests.
Future<AppPlayerSecure> _buildSecureForTest() async {
  final crypto = DefaultCryptoProvider();
  final trust = InMemoryTrustChainValidator();

  // All 8 roles share the same testing keypair (production uses 8 separate MakeMind Root CAs)
  final testKp = await crypto.generateEd25519KeyPair();
  final testRoot = _fixtureCert(testKp.publicKey, 'fp-test-root');
  final rootCAs = AppPlayerRootCAs.fromMap({
    for (final role in TrustRole.values) role: testRoot,
  });

  // Local (client) keypair — used by MAUTH and others
  final localKp = await crypto.generateEd25519KeyPair();
  final localCert = _fixtureCert(localKp.publicKey, 'fp-local');

  final storage = InMemorySecureStorage();
  final sign = DefaultSignatureVerifier(crypto, trust);
  final audit = DefaultAuditLogger(crypto, InMemoryLocalSink());
  final mauth = DefaultMutualAuth(
    crypto: crypto,
    trust: trust,
    localPrivate: localKp.privateKey,
    localCert: localCert,
  );
  final bio = DefaultBiometricAdapter();

  return AppPlayerSecure.init(
    rootCAs: rootCAs,
    sign: sign,
    storage: storage,
    crypto: crypto,
    trust: trust,
    audit: audit,
    mauth: mauth,
    bio: bio,
  );
}

class _ManifestStub implements SignedManifest {
  @override
  final Certificate signerCert;
  final Bytes _bytes;
  _ManifestStub(this.signerCert, this._bytes);
  @override
  Bytes canonicalBytes() => _bytes;
}

void main() {
  late AppPlayerSecure secure;

  setUp(() async {
    secure = await _buildSecureForTest();
  });

  group('AppPlayerSecure.init — boot effects', () {
    test('registerAll — all 8 roles registered in trust', () {
      // 8 TrustRoles (marketplace · variant · provisioning · license · customer · update · licenseIssuer · partner)
      expect(secure.trust.registeredRoles.length, TrustRole.values.length);
      for (final r in TrustRole.values) {
        expect(secure.trust.rootCAFor(r.roleId), isNotNull);
      }
    });

    test(
      'PIIGuard registers additional blocked keys — drops member_email / license_token / iap_receipt',
      () {
        final sanitized = PIIGuard.sanitize({
          'member_email': 'a@b.com',
          'license_token': 'eyJ...',
          'iap_receipt': '...',
          'admin_pin': '1234',
          'safe_field': 'kept',
        });
        expect(sanitized.containsKey('member_email'), isFalse);
        expect(sanitized.containsKey('license_token'), isFalse);
        expect(sanitized.containsKey('iap_receipt'), isFalse);
        expect(sanitized.containsKey('admin_pin'), isFalse);
        expect(sanitized['safe_field'], 'kept');
      },
    );
  });

  group('verifyBundle — enum → String conversion', () {
    test('SignatureRole.marketplace passes', () async {
      // Build a signer cert with the same root key and sign the payload
      final kp = await secure.crypto.generateEd25519KeyPair();
      final signerCert = _fixtureCert(kp.publicKey, 'fp-test-root');
      final canonical = Uint8List.fromList('payload'.codeUnits);
      final sig = await secure.crypto.signSignature(
        message: canonical,
        privateKey: kp.privateKey,
      );
      final manifest = _ManifestStub(signerCert, canonical);
      final ok = await secure.verifyBundle(
        manifest,
        sig,
        SignatureRole.marketplace,
      );
      expect(ok, isTrue);
    });
  });

  group('verifyChain — using SignerRole', () {
    test('dual signature (makemind + customer) passes', () async {
      final mmKp = await secure.crypto.generateEd25519KeyPair();
      final csKp = await secure.crypto.generateEd25519KeyPair();
      final mmCert = _fixtureCert(mmKp.publicKey, 'fp-test-root');
      final csCert = _fixtureCert(csKp.publicKey, 'fp-test-root');
      final msg = Uint8List.fromList('license-token'.codeUnits);
      final mmSig = await secure.crypto.signSignature(
        message: msg,
        privateKey: mmKp.privateKey,
      );
      final csSig = await secure.crypto.signSignature(
        message: msg,
        privateKey: csKp.privateKey,
      );
      final ok = await secure.verifyChain(
        msg,
        [
          SignatureEntry(
            signerRole: SignerRole.makemind,
            signature: mmSig,
            signerCert: mmCert,
          ),
          SignatureEntry(
            signerRole: SignerRole.customer,
            signature: csSig,
            signerCert: csCert,
          ),
        ],
        SignatureRole.license,
        requiredSignerRoles: {SignerRole.makemind, SignerRole.customer},
      );
      expect(ok, isTrue);
    });
  });

  group('audit — using the AppPlayer event catalog', () {
    test('AppCustomCapability record → passes chain verification', () async {
      secure.audit.record(
        AppCustomCapability(
          buildId: 'b1',
          contractId: 'c1',
          capabilityId: 'vehicle.can.write',
          args: {
            'channel': 'powertrain',
            'member_email': 'a@b.com',
          }, // email should be dropped
          outcome: AuditOutcome.allowed,
        ),
      );
      secure.audit.record(
        AppTierChanged(memberId: 'm1', from: 'free', to: 'premium'),
      );
      final entries = await secure.audit.readLocal();
      expect(entries.length, 2);
      // Check that member_email was dropped from the first entry's args
      final args0 = entries[0].payload['args'] as Map;
      expect(args0.containsKey('member_email'), isFalse);
      expect(args0['channel'], 'powertrain');
      // Chain verification
      final v = await secure.audit.verifyChain(entries);
      expect(v.valid, isTrue);
    });
  });

  group('sealBytes / openBytes — at-rest encryption (auth profile sealing)', () {
    Uint8List b(String s) => Uint8List.fromList(s.codeUnits);

    test(
      'round-trip — opening with the same context after sealing yields the original',
      () async {
        final plain = b('{"cookie":"secret-session","ls":{"k":"v"}}');
        final sealed = await secure.sealBytes(plain, context: 'auth/m1-sys1');
        expect(sealed, isNot(equals(plain)));
        final opened = await secure.openBytes(sealed, context: 'auth/m1-sys1');
        expect(opened, equals(plain));
      },
    );

    test('no plaintext traces in the ciphertext', () async {
      final sealed = await secure.sealBytes(
        b('TOP-SECRET-COOKIE'),
        context: 'c',
      );
      expect(String.fromCharCodes(sealed).contains('TOP-SECRET'), isFalse);
    });

    test('context mismatch → throws authentication failure', () async {
      final sealed = await secure.sealBytes(b('x'), context: 'auth/m1-sys1');
      expect(
        () => secure.openBytes(sealed, context: 'auth/m1-sys2'),
        throwsA(isA<SecError>()),
      );
    });

    test('tampering (mac flip) → throws authentication failure', () async {
      final sealed = await secure.sealBytes(b('payload'), context: 'c');
      sealed[sealed.length - 1] ^= 0xFF;
      expect(
        () => secure.openBytes(sealed, context: 'c'),
        throwsA(isA<SecError>()),
      );
    });

    test('payload shorter than the nonce → throw', () async {
      expect(
        () => secure.openBytes(Uint8List.fromList([1, 2, 3]), context: 'c'),
        throwsA(isA<SecError>()),
      );
    });

    test('same input differs on every seal (random nonce)', () async {
      final s1 = await secure.sealBytes(b('same'), context: 'k');
      final s2 = await secure.sealBytes(b('same'), context: 'k');
      expect(s1, isNot(equals(s2)));
      expect(await secure.openBytes(s1, context: 'k'), b('same'));
      expect(await secure.openBytes(s2, context: 'k'), b('same'));
    });

    test(
      'key persistence — a new instance sharing storage can open (reboot simulation)',
      () async {
        final plain = b('persisted-across-instances');
        final sealed = await secure.sealBytes(plain, context: 'p');

        // A new facade sharing the same SecureStorage — open works because the key is persisted in storage.
        final crypto = DefaultCryptoProvider();
        final trust = InMemoryTrustChainValidator();
        final kp = await crypto.generateEd25519KeyPair();
        final root = _fixtureCert(kp.publicKey, 'fp-2nd');
        final second = AppPlayerSecure.init(
          rootCAs: AppPlayerRootCAs.fromMap({
            for (final r in TrustRole.values) r: root,
          }),
          sign: DefaultSignatureVerifier(crypto, trust),
          storage: secure.storage,
          crypto: crypto,
          trust: trust,
          audit: DefaultAuditLogger(crypto, InMemoryLocalSink()),
          mauth: DefaultMutualAuth(
            crypto: crypto,
            trust: trust,
            localPrivate: kp.privateKey,
            localCert: root,
          ),
          bio: DefaultBiometricAdapter(),
        );
        expect(await second.openBytes(sealed, context: 'p'), plain);
      },
    );

    test('empty context also round-trips (default)', () async {
      final sealed = await secure.sealBytes(b('no-ctx'));
      expect(await secure.openBytes(sealed), b('no-ctx'));
    });
  });

  group(
    'AtRestSealer — lightweight sealing without a signing identity (used directly by the host)',
    () {
      Uint8List b(String s) => Uint8List.fromList(s.codeUnits);

      test(
        'created with storage alone (no cert · keypair · rootCAs required)',
        () async {
          final sealer = AtRestSealer(storage: InMemorySecureStorage());
          final sealed = await sealer.sealBytes(
            b('cookie-jar'),
            context: 'auth/m1',
          );
          expect(
            await sealer.openBytes(sealed, context: 'auth/m1'),
            b('cookie-jar'),
          );
        },
      );

      test(
        'same key/format as the facade — mutual open when sharing storage',
        () async {
          // Seal via the facade (=AppPlayerSecure) → open via an AtRestSealer sharing the same storage.
          final plain = b('shared-key-roundtrip');
          final sealed = await secure.sealBytes(plain, context: 'x');
          final sealer = AtRestSealer(storage: secure.storage);
          expect(await sealer.openBytes(sealed, context: 'x'), plain);
        },
      );

      test('context mismatch → throw', () async {
        final sealer = AtRestSealer(storage: InMemorySecureStorage());
        final sealed = await sealer.sealBytes(b('x'), context: 'a');
        expect(
          () => sealer.openBytes(sealed, context: 'bb'),
          throwsA(isA<SecError>()),
        );
      });
    },
  );

  group('storage — using namespaces via the facade', () {
    test('secure.storage.write / read / namespace isolation', () async {
      await secure.storage.write(
        'session.token',
        'v-abc',
        namespace: 'auth.session',
      );
      await secure.storage.write('other', 'v-xyz', namespace: 'sync.e2e');
      expect(
        await secure.storage.read('session.token', namespace: 'auth.session'),
        'v-abc',
      );
      expect(
        await secure.storage.read('session.token', namespace: 'sync.e2e'),
        isNull,
      );
    });
  });

  group('AppPlayerSecure.production — production convenience factory', () {
    test(
      'uses the given backend when storageOverride is injected (test path without the native plugin running)',
      () async {
        final crypto = DefaultCryptoProvider();
        final localKp = await crypto.generateEd25519KeyPair();
        final rootKp = await crypto.generateEd25519KeyPair();
        final rootCert = _fixtureCert(rootKp.publicKey, 'fp-prod-root');
        final rootCAs = AppPlayerRootCAs.fromMap({
          for (final r in TrustRole.values) r: rootCert,
        });
        // Test without the real native plugin — override with InMemorySecureStorage.
        final secure = AppPlayerSecure.production(
          rootCAs: rootCAs,
          localPrivate: localKp.privateKey,
          localCert: _fixtureCert(localKp.publicKey, 'fp-local'),
          storageOverride: InMemorySecureStorage(),
        );
        await secure.storage.write('k', 'v', namespace: 'prod.test');
        expect(await secure.storage.read('k', namespace: 'prod.test'), 'v');
        // Check that all 8 roles were automatically registered in trust
        expect(secure.trust.registeredRoles.length, TrustRole.values.length);
      },
    );

    test('production — verifyBundle happy path (same behavior as dev)', () async {
      final crypto = DefaultCryptoProvider();
      final rootKp = await crypto.generateEd25519KeyPair();
      final rootCert = _fixtureCert(rootKp.publicKey, 'fp-prod-root');
      final rootCAs = AppPlayerRootCAs.fromMap({
        for (final r in TrustRole.values) r: rootCert,
      });
      final localKp = await crypto.generateEd25519KeyPair();
      final secure = AppPlayerSecure.production(
        rootCAs: rootCAs,
        localPrivate: localKp.privateKey,
        localCert: _fixtureCert(localKp.publicKey, 'fp-local'),
        storageOverride: InMemorySecureStorage(),
      );
      final canonical = Uint8List.fromList('m'.codeUnits);
      final sig = await secure.crypto.signSignature(
        message: canonical,
        privateKey: rootKp.privateKey,
      );
      // Signed with the fp-prod-root fingerprint cert → passes the marketplace role trust chain
      final manifest = _InlineManifest(canonical, rootCert);
      final ok = await secure.verifyBundle(
        manifest,
        sig,
        SignatureRole.marketplace,
      );
      expect(ok, isTrue);
    });
  });
}

class _InlineManifest implements SignedManifest {
  @override
  final Certificate signerCert;
  final Bytes _canonical;
  _InlineManifest(this._canonical, this.signerCert);
  @override
  Bytes canonicalBytes() => _canonical;
}
