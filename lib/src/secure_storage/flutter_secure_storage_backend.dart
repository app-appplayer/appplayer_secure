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
///
/// ## Key enumeration does not go through `readAll`
///
/// This backend keeps its own index of the keys it has written, and
/// [listKeys] / [wipeNamespace] read that index instead of enumerating the
/// store. The reason is not efficiency — it is that enumeration is not
/// available to us on macOS.
///
/// The plugin's `readAll` asks the keychain for `kSecMatchLimitAll` **with**
/// `kSecReturnData`. A file-based keychain rejects that combination
/// (`errSecParam`, `-50`); only the data-protection keychain accepts it. We
/// run on the file-based login keychain **by choice** — see [_buildPlugin] —
/// so this is a permanent property of this backend, not a transient plugin
/// bug. Single-key reads and writes are unaffected, which is why `read`,
/// `write`, `delete` and `exists` always worked while `listKeys` never did.
///
/// Listing keys also asked for far more than it needed: every stored
/// plaintext, to return a list of names. On macOS that read can raise a
/// per-item ACL prompt even where the query itself succeeds.
library secure.secure_storage.flutter_backend;

import 'dart:async';
import 'dart:convert';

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
  /// Flat key holding the index.
  ///
  /// It carries no `{namespace}:` delimiter, which is what keeps it out of
  /// every listing: [listKeys] matches on a `{namespace}:` prefix and this
  /// key cannot start with one. The invariant is pinned by a test rather than
  /// guarded by a branch that could never fire.
  static const String keyIndexEntry = '__appplayer_secure_key_index__';

  final FlutterSecureStorageApi _api;
  final String _platformLabel;

  Set<String>? _index;
  bool _indexSeeded = false;

  /// Serializes index load and mutation. Two concurrent writes that both
  /// read-modify-write the index would otherwise drop one of the keys.
  Future<void> _gate = Future<void>.value();

  /// When [api] is not injected, the real flutter_secure_storage plugin is
  /// used (production path).
  /// For tests, inject an in-memory fake api.
  ///
  /// [macOsService] is the keychain service name on macOS. The login keychain
  /// is not partitioned by App ID, so two apps on the same service find each
  /// other's items and macOS asks the person to allow the access. An app
  /// under its own App ID passes its own service name; leaving it null keeps
  /// the plugin default, which is where existing items already live.
  FlutterSecureStorageBackend({
    FlutterSecureStorageApi? api,
    String platformLabel = 'flutter_secure_storage',
    String? macOsService,
  }) : _api = api ?? _PluginFlutterSecureStorageApi(buildPlugin(macOsService)),
       _platformLabel = platformLabel;

  /// The plugin this backend drives when no api is injected.
  ///
  /// macOS uses the login keychain (useDataProtectionKeyChain: false) so
  /// that adhoc-signed dev builds can read/write keychain items without
  /// a paid signing identity. Other platforms keep plugin defaults.
  ///
  /// This is what puts multi-item enumeration out of reach — see the library
  /// doc. The trade is deliberate: without it a dev build cannot use the
  /// keychain at all.
  static fss.FlutterSecureStorage buildPlugin([String? macOsService]) =>
      fss.FlutterSecureStorage(
        mOptions:
            macOsService == null
                ? const fss.MacOsOptions(useDataProtectionKeyChain: false)
                : fss.MacOsOptions(
                  useDataProtectionKeyChain: false,
                  accountName: macOsService,
                ),
      );

  @override
  String get platform => _platformLabel;

  /// Whether the index was seeded from the store's own contents.
  ///
  /// False means enumeration was unavailable when this backend first needed
  /// the index, so anything written by an earlier version is **not** listed.
  /// A caller that must not act on a partial view — a migration, a factory
  /// reset that reports what it will delete — should check this rather than
  /// treat [listKeys] as exhaustive.
  ///
  /// Deliberately on the concrete backend and not on the `SecureStorage`
  /// port: it describes this platform binding, and adding a member to the
  /// port would break every existing implementation.
  Future<bool> get keyIndexSeeded async {
    await _loadIndex();
    return _indexSeeded;
  }

  String _flat(String namespace, String key) => '$namespace:$key';

  /// Runs [action] after every previously queued index operation.
  Future<T> _serialized<T>(Future<T> Function() action) {
    final completer = Completer<T>();
    _gate = _gate.then((_) async {
      try {
        completer.complete(await action());
      } catch (e, st) {
        completer.completeError(e, st);
      }
    });
    return completer.future;
  }

  Future<void> _loadIndex() => _serialized(() async {
    if (_index != null) return;
    final raw = await _api.read(keyIndexEntry);
    if (raw != null) {
      final decoded = jsonDecode(raw) as Map<String, dynamic>;
      _index = (decoded['keys'] as List<dynamic>).cast<String>().toSet();
      _indexSeeded = decoded['seeded'] as bool? ?? false;
      return;
    }
    // No index yet — this store predates it. Seed from whatever is already
    // there when the platform allows enumeration; where it does not, start
    // empty and record that, rather than presenting a partial list as whole.
    try {
      final all = await _api.readAll();
      _index = all.keys.where((k) => k != keyIndexEntry).toSet();
      _indexSeeded = true;
    } catch (_) {
      _index = <String>{};
      _indexSeeded = false;
    }
    await _persistIndex();
  });

  /// Caller must already hold the gate.
  Future<void> _persistIndex() => _api.write(
    keyIndexEntry,
    jsonEncode(<String, Object?>{
      'v': 1,
      'seeded': _indexSeeded,
      'keys': _index!.toList()..sort(),
    }),
  );

  Future<void> _register(String flat) async {
    await _loadIndex();
    await _serialized(() async {
      if (_index!.add(flat)) await _persistIndex();
    });
  }

  Future<void> _unregister(Iterable<String> flats) async {
    await _loadIndex();
    await _serialized(() async {
      var changed = false;
      for (final f in flats) {
        if (_index!.remove(f)) changed = true;
      }
      if (changed) await _persistIndex();
    });
  }

  @override
  Future<String?> read(String key, {String namespace = 'default'}) =>
      _api.read(_flat(namespace, key));

  @override
  Future<void> write(
    String key,
    String value, {
    String namespace = 'default',
  }) async {
    final flat = _flat(namespace, key);
    await _api.write(flat, value);
    await _register(flat);
  }

  @override
  Future<void> delete(String key, {String namespace = 'default'}) async {
    final flat = _flat(namespace, key);
    await _api.delete(flat);
    await _unregister(<String>[flat]);
  }

  @override
  Future<bool> exists(String key, {String namespace = 'default'}) =>
      _api.containsKey(_flat(namespace, key));

  @override
  Future<void> wipeNamespace(String namespacePrefix) async {
    await _loadIndex();
    // Include common prefixes such as namespace == 'default' via prefix match.
    // namespacePrefix is already the namespace name itself; append the ':'
    // delimiter to make the boundary explicit.
    final toDelete =
        _index!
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
    await _unregister(toDelete);
  }

  @override
  Future<void> wipeAll() async {
    await _api.deleteAll();
    await _serialized(() async {
      _index = <String>{};
      // A wiped store has nothing left to enumerate, so the index is now
      // exhaustive regardless of what the platform can list.
      _indexSeeded = true;
      await _persistIndex();
    });
  }

  @override
  Future<List<String>> listKeys({
    String namespace = 'default',
    String? prefix,
  }) async {
    await _loadIndex();
    final nsPrefix = '$namespace:';
    final result = <String>[];
    for (final flat in _index!) {
      if (!flat.startsWith(nsPrefix)) continue;
      final bareKey = flat.substring(nsPrefix.length);
      if (prefix != null && !bareKey.startsWith(prefix)) continue;
      result.add(bareKey);
    }
    result.sort();
    return result;
  }
}
