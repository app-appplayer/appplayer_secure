/// MOD-SECURE-STORE — in-memory implementation for testing / simulation.
///
/// Production builds replace this with a platform backend
/// (`infra/{ios,macos,android,windows,linux,web}/`).
library secure.secure_storage.in_memory;

import 'secure_storage.dart';

class InMemorySecureStorage implements SecureStorageBackend {
  // namespace -> key -> value
  final Map<String, Map<String, String>> _store = {};

  @override
  String get platform => 'in_memory';

  @override
  Future<String?> read(String key, {String namespace = 'default'}) async {
    return _store[namespace]?[key];
  }

  @override
  Future<void> write(
    String key,
    String value, {
    String namespace = 'default',
  }) async {
    _store.putIfAbsent(namespace, () => {})[key] = value;
  }

  @override
  Future<void> delete(String key, {String namespace = 'default'}) async {
    _store[namespace]?.remove(key);
  }

  @override
  Future<bool> exists(String key, {String namespace = 'default'}) async {
    return _store[namespace]?.containsKey(key) ?? false;
  }

  @override
  Future<void> wipeNamespace(String namespacePrefix) async {
    _store.removeWhere((ns, _) => ns.startsWith(namespacePrefix));
  }

  @override
  Future<void> wipeAll() async {
    _store.clear();
  }

  @override
  Future<List<String>> listKeys({
    String namespace = 'default',
    String? prefix,
  }) async {
    final keys = _store[namespace]?.keys ?? const [];
    if (prefix == null) return keys.toList(growable: false);
    return keys.where((k) => k.startsWith(prefix)).toList(growable: false);
  }
}
