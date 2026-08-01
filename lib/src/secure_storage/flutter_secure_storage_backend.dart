/// MOD-SECURE-STORE · FlutterSecureStorageBackend.
///
/// Wraps the `flutter_secure_storage` package. A single instance covers
/// iOS Keychain / macOS Keychain / Android Keystore
/// (+EncryptedSharedPreferences) / Windows Credential Manager /
/// Linux libsecret / Web (WebCrypto + IndexedDB).
///
/// `SecureStorage` namespace isolation is emulated via a key prefix
/// (`{namespace}:{key}`).
/// For tests, inject a [FlutterSecureStorageApi] to use an in-memory fake.
library secure.secure_storage.flutter_backend;

import 'package:flutter_secure_storage/flutter_secure_storage.dart' as fss;

import 'package:appplayer_secure_core/appplayer_secure_core.dart';

/// Minimal surface to decouple from the flutter_secure_storage dependency.
abstract class FlutterSecureStorageApi {
  Future<String?> read(String key);
  Future<void> write(String key, String value);
  Future<void> delete(String key);
  Future<bool> containsKey(String key);
  Future<Map<String, String>> readAll();
  Future<void> deleteAll();
}

class _PluginFlutterSecureStorageApi implements FlutterSecureStorageApi {
  final fss.FlutterSecureStorage _plugin;
  const _PluginFlutterSecureStorageApi(this._plugin);

  @override
  Future<String?> read(String key) => _plugin.read(key: key);

  @override
  Future<void> write(String key, String value) =>
      _plugin.write(key: key, value: value);

  @override
  Future<void> delete(String key) => _plugin.delete(key: key);

  @override
  Future<bool> containsKey(String key) => _plugin.containsKey(key: key);

  @override
  Future<Map<String, String>> readAll() => _plugin.readAll();

  @override
  Future<void> deleteAll() => _plugin.deleteAll();
}

/// Replaces `InMemorySecureStorage` in production builds. A single instance
/// covers every platform.
class FlutterSecureStorageBackend implements SecureStorageBackend {
  final FlutterSecureStorageApi _api;
  final String _platformLabel;

  /// When [api] is not injected, the real flutter_secure_storage plugin is
  /// used (production path).
  /// For tests, inject an in-memory fake api.
  FlutterSecureStorageBackend({
    FlutterSecureStorageApi? api,
    String platformLabel = 'flutter_secure_storage',
  }) : _api = api ?? _PluginFlutterSecureStorageApi(_buildPlugin()),
       _platformLabel = platformLabel;

  // macOS uses the login keychain (useDataProtectionKeyChain: false) so
  // that adhoc-signed dev builds can read/write keychain items without
  // a paid signing identity. Other platforms keep plugin defaults.
  static fss.FlutterSecureStorage _buildPlugin() =>
      const fss.FlutterSecureStorage(
        mOptions: fss.MacOsOptions(useDataProtectionKeyChain: false),
      );

  @override
  String get platform => _platformLabel;

  String _flat(String namespace, String key) => '$namespace:$key';

  @override
  Future<String?> read(String key, {String namespace = 'default'}) =>
      _api.read(_flat(namespace, key));

  @override
  Future<void> write(
    String key,
    String value, {
    String namespace = 'default',
  }) => _api.write(_flat(namespace, key), value);

  @override
  Future<void> delete(String key, {String namespace = 'default'}) =>
      _api.delete(_flat(namespace, key));

  @override
  Future<bool> exists(String key, {String namespace = 'default'}) =>
      _api.containsKey(_flat(namespace, key));

  @override
  Future<void> wipeNamespace(String namespacePrefix) async {
    final all = await _api.readAll();
    // Include common prefixes such as namespace == 'default' via prefix match.
    // namespacePrefix is already the namespace name itself; append the ':'
    // delimiter to make the boundary explicit.
    final toDelete =
        all.keys
            .where(
              (k) =>
                  k == namespacePrefix ||
                  k.startsWith('$namespacePrefix:') ||
                  k.startsWith('$namespacePrefix.'),
            )
            .toList();
    for (final k in toDelete) {
      await _api.delete(k);
    }
  }

  @override
  Future<void> wipeAll() => _api.deleteAll();

  @override
  Future<List<String>> listKeys({
    String namespace = 'default',
    String? prefix,
  }) async {
    final all = await _api.readAll();
    final nsPrefix = '$namespace:';
    final result = <String>[];
    for (final flat in all.keys) {
      if (!flat.startsWith(nsPrefix)) continue;
      final bareKey = flat.substring(nsPrefix.length);
      if (prefix != null && !bareKey.startsWith(prefix)) continue;
      result.add(bareKey);
    }
    return result;
  }
}
