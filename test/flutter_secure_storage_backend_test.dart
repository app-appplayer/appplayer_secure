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
