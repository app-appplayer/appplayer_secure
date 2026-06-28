import 'package:flutter_test/flutter_test.dart';
import 'package:appplayer_secure/appplayer_secure.dart';

void main() {
  group('PassphraseSealer', () {
    const passphrase = 'correct horse battery staple';
    final data = <String, String>{
      'homepage.admin': 'hunter2',
      'db.dsn': 'postgres://u:p@host/db',
      'api.token': 'sk-live-abc123',
    };

    test('seal → open round-trips the map', () async {
      final sealer = PassphraseSealer();
      final blob = await sealer.seal(data, passphrase);
      final opened = await sealer.open(blob, passphrase);
      expect(opened, data);
    });

    test('portable — a fresh instance opens with the same passphrase '
        '(no machine/keychain binding)', () async {
      // Seal on "machine A", open on "machine B" — separate instances, no
      // shared state. Proves the key is derived purely from the passphrase.
      final blobFromA = await PassphraseSealer().seal(data, passphrase);
      final openedOnB = await PassphraseSealer().open(blobFromA, passphrase);
      expect(openedOnB, data);
    });

    test('each seal uses a fresh salt + nonce (distinct blobs)', () async {
      final sealer = PassphraseSealer();
      final a = await sealer.seal(data, passphrase);
      final b = await sealer.seal(data, passphrase);
      expect(a, isNot(equals(b)));
    });

    test('wrong passphrase fails AEAD authentication', () async {
      final sealer = PassphraseSealer();
      final blob = await sealer.seal(data, passphrase);
      expect(
        () => sealer.open(blob, 'wrong passphrase'),
        throwsA(
          isA<SecError>().having(
            (e) => e.code,
            'code',
            SecErrorCode.aeadAuthenticationFailed,
          ),
        ),
      );
    });

    test('empty passphrase is rejected', () async {
      expect(
        () => PassphraseSealer().seal(data, ''),
        throwsA(isA<ArgumentError>()),
      );
    });

    test('malformed blob throws FormatException', () async {
      expect(
        () => PassphraseSealer().open('not-a-valid-blob', passphrase),
        throwsA(isA<FormatException>()),
      );
    });
  });
}
