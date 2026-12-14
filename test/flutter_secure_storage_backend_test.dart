import 'package:flutter_test/flutter_test.dart';
import 'package:appplayer_secure/src/secure_storage/flutter_secure_storage_backend.dart';

/// In-memory fake — unit-test without the real flutter_secure_storage plugin.
class _InMemoryFssApi implements FlutterSecureStorageApi {
  final Map<String, String> _store = {};

  @override
  Future<String?> read(String key) async => _store[key];

  @override
  Future<void> write(String key, String value) async {
    _store[key] = value;
  }

  @override
  Future<void> delete(String key) async {
    _store.remove(key);
  }

  @override
  Future<bool> containsKey(String key) async => _store.containsKey(key);

  @override
  Future<Map<String, String>> readAll() async => Map.unmodifiable(_store);

  @override
  Future<void> deleteAll() async {
    _store.clear();
  }
}

void main() {
  _enumerationTests();
  late _InMemoryFssApi api;
  late FlutterSecureStorageBackend backend;

  setUp(() {
    api = _InMemoryFssApi();
    backend = FlutterSecureStorageBackend(api: api);
  });

  group('basic read/write/delete — namespace prefix emulation', () {
    test('write + read round-trip within the same namespace', () async {
      await backend.write('access', 'token-abc', namespace: 'auth.session');
      expect(
        await backend.read('access', namespace: 'auth.session'),
        'token-abc',
      );
    });

    test('uses the default namespace', () async {
      await backend.write('k1', 'v1');
      expect(await backend.read('k1'), 'v1');
    });

    test('delete — idempotent (no-op for missing keys)', () async {
      await backend.write('k', 'v', namespace: 'ns1');
      await backend.delete('k', namespace: 'ns1');
      expect(await backend.read('k', namespace: 'ns1'), isNull);
      await backend.delete('missing', namespace: 'ns1'); // no-throw
    });

    test('exists — true after write · false after delete', () async {
      expect(await backend.exists('k', namespace: 'ns'), isFalse);
      await backend.write('k', 'v', namespace: 'ns');
      expect(await backend.exists('k', namespace: 'ns'), isTrue);
      await backend.delete('k', namespace: 'ns');
      expect(await backend.exists('k', namespace: 'ns'), isFalse);
    });
  });

  group('namespace isolation', () {
    test('same key in different namespaces — distinct values', () async {
      await backend.write('token', 'auth-value', namespace: 'auth.session');
      await backend.write('token', 'sync-value', namespace: 'sync.e2e');
      expect(
        await backend.read('token', namespace: 'auth.session'),
        'auth-value',
      );
      expect(await backend.read('token', namespace: 'sync.e2e'), 'sync-value');
    });

    test('wipeNamespace — removes only the given namespace', () async {
      await backend.write('k1', 'v1', namespace: 'auth.session');
      await backend.write('k2', 'v2', namespace: 'auth.session');
      await backend.write('other', 'x', namespace: 'sync.e2e');

      await backend.wipeNamespace('auth.session');
      expect(await backend.read('k1', namespace: 'auth.session'), isNull);
      expect(await backend.read('k2', namespace: 'auth.session'), isNull);
      expect(await backend.read('other', namespace: 'sync.e2e'), 'x');
    });

    test(
      'wipeNamespace — also matches dot prefix (hierarchical namespaces)',
      () async {
        // Wiping with `auth` removes both auth.session and auth.biometric
        await backend.write('k1', 'v1', namespace: 'auth.session');
        await backend.write('k2', 'v2', namespace: 'auth.biometric');
        await backend.write('other', 'x', namespace: 'sync');

        await backend.wipeNamespace('auth');
        expect(await backend.read('k1', namespace: 'auth.session'), isNull);
        expect(await backend.read('k2', namespace: 'auth.biometric'), isNull);
        expect(await backend.read('other', namespace: 'sync'), 'x');
      },
    );
  });

  group('wipeAll / listKeys', () {
    test('wipeAll — deletes all namespaces', () async {
      await backend.write('a', '1', namespace: 'ns1');
      await backend.write('b', '2', namespace: 'ns2');
      await backend.wipeAll();
      expect(await backend.read('a', namespace: 'ns1'), isNull);
      expect(await backend.read('b', namespace: 'ns2'), isNull);
    });

    test(
      'listKeys — returns only keys within the namespace (bare key)',
      () async {
        await backend.write('alpha', 'x', namespace: 'ns1');
        await backend.write('beta', 'y', namespace: 'ns1');
        await backend.write('gamma', 'z', namespace: 'ns2');
        final keys = await backend.listKeys(namespace: 'ns1');
        expect(keys.toSet(), {'alpha', 'beta'});
      },
    );

    test('listKeys — prefix filter', () async {
      await backend.write('user_001', 'x', namespace: 'ns');
      await backend.write('user_002', 'y', namespace: 'ns');
      await backend.write('order_001', 'z', namespace: 'ns');
      final keys = await backend.listKeys(namespace: 'ns', prefix: 'user_');
      expect(keys.toSet(), {'user_001', 'user_002'});
    });

    test('listKeys — empty namespace → empty list', () async {
      final keys = await backend.listKeys(namespace: 'never-used');
      expect(keys, isEmpty);
    });
  });

  group('platform label', () {
    test('default label — flutter_secure_storage', () {
      final b = FlutterSecureStorageBackend(api: api);
      expect(b.platform, 'flutter_secure_storage');
    });

    test('platform label injection — for iOS identification', () {
      final b = FlutterSecureStorageBackend(
        api: api,
        platformLabel: 'ios_keychain',
      );
      expect(b.platform, 'ios_keychain');
    });
  });

  group(
    'SecureStorage contract compatibility (same behavior as the existing InMemory)',
    () {
      test('write → exists true · delete → exists false · read null', () async {
        await backend.write('k', 'v', namespace: 'ns');
        expect(await backend.exists('k', namespace: 'ns'), isTrue);
        await backend.delete('k', namespace: 'ns');
        expect(await backend.exists('k', namespace: 'ns'), isFalse);
        expect(await backend.read('k', namespace: 'ns'), isNull);
      });
    },
  );
}

/// Fake whose `readAll` fails exactly the way the macOS login keychain does.
///
/// `SecItemCopyMatching` with `kSecMatchLimitAll` + `kSecReturnData` is
/// rejected by a file-based keychain with `errSecParam` (-50). Single-key
/// operations are unaffected, which is why only enumeration ever broke.
class _NoEnumerationFssApi extends _InMemoryFssApi {
  int readAllCalls = 0;

  @override
  Future<Map<String, String>> readAll() async {
    readAllCalls++;
    throw StateError(
      'PlatformException(Unexpected security result code, Code: -50, '
      'One or more parameters passed to a function were not valid.)',
    );
  }
}

/// Same failure as [_NoEnumerationFssApi], but every operation actually
/// suspends. Interleaving is what makes an unserialized index observable.
class _SlowNoEnumerationFssApi extends _NoEnumerationFssApi {
  Future<void> _tick() => Future<void>.delayed(Duration.zero);

  @override
  Future<String?> read(String key) async {
    await _tick();
    return super.read(key);
  }

  @override
  Future<void> write(String key, String value) async {
    await _tick();
    return super.write(key, value);
  }
}

void _enumerationTests() {
  group('key enumeration without readAll (macOS file-based keychain)', () {
    test('listKeys works on a store that cannot enumerate', () async {
      final api = _NoEnumerationFssApi();
      final backend = FlutterSecureStorageBackend(api: api);

      await backend.write('stripe', 'sk_1', namespace: 'secret');
      await backend.write('twilio', 'sk_2', namespace: 'secret');

      expect(await backend.listKeys(namespace: 'secret'), <String>[
        'stripe',
        'twilio',
      ]);
    });

    test('listKeys never calls readAll — not even once', () async {
      final api = _NoEnumerationFssApi();
      final backend = FlutterSecureStorageBackend(api: api);

      await backend.write('a', '1', namespace: 'secret');
      await backend.listKeys(namespace: 'secret');
      await backend.listKeys(namespace: 'secret', prefix: 'a');

      // One attempt only, at first index load, to seed from a pre-existing
      // store. Everything after reads the index.
      expect(api.readAllCalls, 1);
    });

    test('wipeNamespace works without enumeration', () async {
      final api = _NoEnumerationFssApi();
      final backend = FlutterSecureStorageBackend(api: api);

      await backend.write('a', '1', namespace: 'keep');
      await backend.write('b', '2', namespace: 'drop');
      await backend.write('c', '3', namespace: 'drop');

      await backend.wipeNamespace('drop');

      expect(await backend.listKeys(namespace: 'drop'), isEmpty);
      expect(await backend.listKeys(namespace: 'keep'), <String>['a']);
      expect(await backend.read('b', namespace: 'drop'), isNull);
      expect(await backend.read('a', namespace: 'keep'), '1');
    });

    test('delete removes the key from the listing', () async {
      final api = _NoEnumerationFssApi();
      final backend = FlutterSecureStorageBackend(api: api);

      await backend.write('a', '1', namespace: 'secret');
      await backend.write('b', '2', namespace: 'secret');
      await backend.delete('a', namespace: 'secret');

      expect(await backend.listKeys(namespace: 'secret'), <String>['b']);
    });

    test('the index survives a new backend over the same store', () async {
      final api = _NoEnumerationFssApi();
      await FlutterSecureStorageBackend(
        api: api,
      ).write('stripe', 'sk_1', namespace: 'secret');

      final reopened = FlutterSecureStorageBackend(api: api);
      expect(await reopened.listKeys(namespace: 'secret'), <String>['stripe']);
    });

    test('the index entry itself is never listed', () async {
      final api = _NoEnumerationFssApi();
      final backend = FlutterSecureStorageBackend(api: api);
      await backend.write('a', '1', namespace: 'secret');

      // It is stored — the listing just excludes it.
      expect(
        await api.read(FlutterSecureStorageBackend.keyIndexEntry),
        isNotNull,
      );
      // The reason it can never be listed: no `{namespace}:` delimiter, so it
      // cannot match any namespace prefix. Guarding this with a branch instead
      // would be a branch no input can reach.
      expect(FlutterSecureStorageBackend.keyIndexEntry, isNot(contains(':')));
      for (final ns in <String>[
        'secret',
        'default',
        '',
        '__appplayer_secure_key_index__',
      ]) {
        expect(
          await backend.listKeys(namespace: ns),
          isNot(contains(contains('key_index'))),
        );
      }
    });

    test(
      'concurrent first writes seed the index once and keep every key',
      () async {
        // The race is the *first* index load, not the register that follows:
        // without serialization two callers both find no index, both seed, and
        // the later assignment discards what the earlier one had registered.
        // A store whose operations actually suspend is required to expose it —
        // a fake that completes in one microtask never interleaves.
        final api = _SlowNoEnumerationFssApi();
        final backend = FlutterSecureStorageBackend(api: api);

        await Future.wait(<Future<void>>[
          for (var i = 0; i < 20; i++)
            backend.write('k$i', 'v$i', namespace: 'secret'),
        ]);

        expect((await backend.listKeys(namespace: 'secret')).length, 20);
        expect(api.readAllCalls, 1, reason: 'the index must be seeded once');
      },
    );
  });

  group('keyIndexSeeded — a partial listing is distinguishable', () {
    test('false when the store could not be enumerated at seed time', () async {
      final backend = FlutterSecureStorageBackend(api: _NoEnumerationFssApi());
      expect(await backend.keyIndexSeeded, isFalse);
    });

    test('true when the store could be enumerated', () async {
      final backend = FlutterSecureStorageBackend(api: _InMemoryFssApi());
      expect(await backend.keyIndexSeeded, isTrue);
    });

    test('pre-existing keys are adopted when enumeration works', () async {
      final api = _InMemoryFssApi();
      // Written before this backend ever ran — no index exists.
      await api.write('secret:legacy', 'v');

      final backend = FlutterSecureStorageBackend(api: api);
      expect(await backend.listKeys(namespace: 'secret'), <String>['legacy']);
      expect(await backend.keyIndexSeeded, isTrue);
    });

    test('wipeAll makes the index exhaustive again', () async {
      final backend = FlutterSecureStorageBackend(api: _NoEnumerationFssApi());
      expect(await backend.keyIndexSeeded, isFalse);

      await backend.wipeAll();

      expect(await backend.keyIndexSeeded, isTrue);
      expect(await backend.listKeys(namespace: 'secret'), isEmpty);
    });
  });

  group('macOS keychain service', () {
    test('default keeps the plugin service, on the login keychain', () {
      final options =
          FlutterSecureStorageBackend.buildPlugin().mOptions.toMap();
      expect(options['accountName'], 'flutter_secure_storage_service');
      expect(options['useDataProtectionKeyChain'], 'false');
    });

    test('a given service reaches the plugin, still on the login keychain', () {
      final options =
          FlutterSecureStorageBackend.buildPlugin(
            'app.appplayer.pro.capture',
          ).mOptions.toMap();
      expect(options['accountName'], 'app.appplayer.pro.capture');
      expect(options['useDataProtectionKeyChain'], 'false');
    });
  });
}
