/// AppPlayer security — the Flutter-facing layer.
///
/// The domain-neutral primitives (SIGN · STORE · CRYPTO · TRUST · AUDIT ·
/// MAUTH · BIO, shared types and errors) live in `appplayer_secure_core`,
/// which is pure Dart. This package re-exports them and adds the parts that
/// need Flutter:
///
/// - [FlutterSecureStorageBackend] — `SecureStorage` over the OS keychain.
/// - [DefaultBiometricAdapter] — `BiometricAdapter` over the OS prompt.
/// - [AppPlayerRootCAs] — the Root CA registry, including `fromAsset`.
/// - [AppPlayerSecure] — the facade that assembles all of it.
///
/// A Flutter host depends on this package alone and sees both halves; a
/// headless one depends on `appplayer_secure_core` and never pulls the Flutter
/// SDK into its dependency graph.
library appplayer_secure;

export 'package:appplayer_secure_core/appplayer_secure_core.dart';

export 'src/secure_storage/flutter_secure_storage_backend.dart'
    show FlutterSecureStorageBackend, FlutterSecureStorageApi;
export 'src/biometric/default_biometric_adapter.dart'
    show DefaultBiometricAdapter;
export 'src/roles/root_cas.dart';
export 'src/roles/dev_root_cas.dart';
export 'src/facade/appplayer_secure.dart';
