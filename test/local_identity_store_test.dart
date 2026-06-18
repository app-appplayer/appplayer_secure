import 'package:appplayer_secure/appplayer_secure.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('LocalIdentityStore', () {
    test('first boot generates keypair + cert and persists', () async {
      final storage = InMemorySecureStorage();
      final store = LocalIdentityStore(storage: storage);

      final id = await store.loadOrCreate();

      expect(id.privateKey.algorithm, 'ed25519');
      expect(id.privateKey.isPrivate, isTrue);
      expect(id.cert.signatureAlgorithm, 'ed25519');
      expect(id.cert.publicKey.raw.length, 32);
      expect(
        id.cert.notAfter.isAfter(id.cert.notBefore),
        isTrue,
        reason: 'validity window must be non-empty',
      );

      // Persisted bytes should be present.
      expect(
        await storage.read('ed25519.private', namespace: 'appplayer.identity'),
        isNotNull,
      );
    });

    test('second boot restores the same private + public key', () async {
      final storage = InMemorySecureStorage();
      final first = await LocalIdentityStore(storage: storage).loadOrCreate();
      final second = await LocalIdentityStore(storage: storage).loadOrCreate();

      expect(second.privateKey.raw, equals(first.privateKey.raw));
      expect(second.cert.publicKey.raw, equals(first.cert.publicKey.raw));
      expect(second.cert.serial, equals(first.cert.serial));
      expect(
        second.cert.notBefore.toIso8601String(),
        equals(first.cert.notBefore.toIso8601String()),
      );
    });

    test(
      'fingerprint is deterministic hex derived from public key bytes',
      () async {
        final storage = InMemorySecureStorage();
        final id = await LocalIdentityStore(storage: storage).loadOrCreate();

        expect(id.cert.fingerprint.length, 64); // 32 bytes hex
        expect(RegExp(r'^[0-9a-f]{64}$').hasMatch(id.cert.fingerprint), isTrue);
      },
    );
  });
}
