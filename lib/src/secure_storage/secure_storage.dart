/// MOD-SECURE-STORE — namespace isolation + 6-platform backend abstraction.
library secure.secure_storage;

abstract class SecureStorage {
  /// Reads a value (null if absent).
  Future<String?> read(String key, {String namespace = 'default'});

  /// Writes a value.
  Future<void> write(String key, String value, {String namespace = 'default'});

  /// Deletes a value (idempotent for missing keys — no-op).
  Future<void> delete(String key, {String namespace = 'default'});

  /// Whether a value exists.
  Future<bool> exists(String key, {String namespace = 'default'});

  /// Deletes all keys under the given namespace prefix.
  Future<void> wipeNamespace(String namespacePrefix);

  /// Deletes everything (factory reset).
  Future<void> wipeAll();

  /// Lists keys (with optional prefix filter).
  Future<List<String>> listKeys({String namespace = 'default', String? prefix});
}

/// Marker for a platform-specific backend. The caller (or facade) detects the
/// platform and selects accordingly.
abstract class SecureStorageBackend implements SecureStorage {
  String
  get platform; // 'ios_keychain' · 'macos_keychain' · 'android_keystore' · 'windows_dpapi' · 'linux_secret' · 'web_crypto' · 'in_memory'
}
