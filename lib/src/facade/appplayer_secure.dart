/// MOD-APSEC-FACADE — AppPlayerSecure facade.
///
/// The single security entry point for Pro / X / Custom. Wraps the 7
/// utils/secure instances together with the AppPlayer domain enums.
library appplayer_secure.facade;

import 'package:meta/meta.dart';
import 'package:appplayer_secure/appplayer_secure.dart' as sec;
import 'package:appplayer_secure_core/src/signature/signature_verifier.dart'
    as sigbase;
import 'package:appplayer_secure/src/biometric/default_biometric_adapter.dart';
import 'package:appplayer_secure/src/secure_storage/flutter_secure_storage_backend.dart';

import 'package:appplayer_secure_core/appplayer_secure_core.dart';

import '../roles/root_cas.dart';

/// Builds the [sec.MutualAuth] the facade will hold.
///
/// The handshake implementation is not part of this package — admitting a
/// security device is public (it is the MCP security scheme), the session
/// layered on top of it is not. `appplayer_secure_mauth` ships it separately
/// and is not published, so a host that needs mutual auth depends on that
/// package and passes its constructor here.
///
/// The facade builds `crypto` and `trust` itself, so it hands them to the
/// factory rather than asking the caller to construct a matching pair — two
/// providers where the code assumes one is the kind of mismatch that only
/// shows up mid-handshake.
typedef MutualAuthFactory =
    sec.MutualAuth Function({
      required sec.CryptoProvider crypto,
      required sec.TrustChainValidator trust,
      required sec.KeyMaterial localPrivate,
      required sec.Certificate localCert,
      required Duration sessionTtl,
    });

class AppPlayerSecure {
  final sec.SignatureVerifier _sign;
  final sec.SecureStorage _storage;
  final sec.CryptoProvider _crypto;
  final sec.TrustChainValidator _trust;
  final sec.AuditLogger _audit;
  final sec.MutualAuth _mauth;
  final sec.BiometricAdapter _bio;
  final AppPlayerRootCAs _rootCAs;

  AppPlayerSecure._({
    required sec.SignatureVerifier sign,
    required sec.SecureStorage storage,
    required sec.CryptoProvider crypto,
    required sec.TrustChainValidator trust,
    required sec.AuditLogger audit,
    required sec.MutualAuth mauth,
    required sec.BiometricAdapter bio,
    required AppPlayerRootCAs rootCAs,
  }) : _sign = sign,
       _storage = storage,
       _crypto = crypto,
       _trust = trust,
       _audit = audit,
       _mauth = mauth,
       _bio = bio,
       _rootCAs = rootCAs;

  /// Called once by the CompositionRoot.
  ///
  /// Dependency instances are injected by the caller — this facade only
  /// handles wiring. Side effects: bulk-register the Root CAs + register the
  /// PIIGuard AppPlayer blocked keys.
  factory AppPlayerSecure.init({
    required AppPlayerRootCAs rootCAs,
    required sec.SignatureVerifier sign,
    required sec.SecureStorage storage,
    required sec.CryptoProvider crypto,
    required sec.TrustChainValidator trust,
    required sec.AuditLogger audit,
    required sec.MutualAuth mauth,
    required sec.BiometricAdapter bio,
  }) {
    rootCAs.registerAll(trust);
    AppPlayerEventPIIGuard.registerAll();
    return AppPlayerSecure._(
      sign: sign,
      storage: storage,
      crypto: crypto,
      trust: trust,
      audit: audit,
      mauth: mauth,
      bio: bio,
      rootCAs: rootCAs,
    );
  }

  /// **For testing / dev** convenience factory — bundles the utils/secure
  /// default + in-memory implementations.
  ///
  /// Production builds should use [AppPlayerSecure.init] or
  /// [AppPlayerSecure.production].
  @visibleForTesting
  static Future<AppPlayerSecure> devDefaults({
    required AppPlayerRootCAs rootCAs,
    required sec.KeyMaterial localPrivate,
    required sec.Certificate localCert,
    MutualAuthFactory? mauthFactory,
  }) async {
    final crypto = DefaultCryptoProvider();
    final trust = InMemoryTrustChainValidator();
    return AppPlayerSecure.init(
      rootCAs: rootCAs,
      sign: DefaultSignatureVerifier(crypto, trust),
      storage: InMemorySecureStorage(),
      crypto: crypto,
      trust: trust,
      audit: DefaultAuditLogger(crypto, InMemoryLocalSink()),
      mauth: _buildMauth(
        mauthFactory,
        crypto: crypto,
        trust: trust,
        localPrivate: localPrivate,
        localCert: localCert,
        sessionTtl: const Duration(minutes: 15),
      ),
      bio: DefaultBiometricAdapter(),
    );
  }

  /// Resolves the mutual-auth slot.
  ///
  /// With no factory the slot is [sec.UnavailableMutualAuth], which throws on
  /// every operation. It does not return an empty session — a host without the
  /// handshake package must fail at the call, not appear to authenticate.
  static sec.MutualAuth _buildMauth(
    MutualAuthFactory? factory, {
    required sec.CryptoProvider crypto,
    required sec.TrustChainValidator trust,
    required sec.KeyMaterial localPrivate,
    required sec.Certificate localCert,
    required Duration sessionTtl,
  }) =>
      factory?.call(
        crypto: crypto,
        trust: trust,
        localPrivate: localPrivate,
        localCert: localCert,
        sessionTtl: sessionTtl,
      ) ??
      const sec.UnavailableMutualAuth();

  /// **For production builds** convenience factory.
  ///
  /// - storage: `FlutterSecureStorageBackend` (auto-selects iOS Keychain · macOS Keychain · Android Keystore
  ///   · Windows Credential Manager · Linux libsecret · Web WebCrypto)
  /// - bio: `DefaultBiometricAdapter` (`local_auth` wrap — Face ID · Touch ID · Fingerprint · Windows Hello)
  /// - crypto: `DefaultCryptoProvider` (Ed25519 · X25519 · ChaCha20-Poly1305 · AES-GCM · SHA-256)
  /// - audit: `DefaultAuditLogger` with caller-provided sink (defaults to `InMemoryLocalSink` — SQLite recommended in production)
  /// - mauth: whatever [mauthFactory] builds, or `UnavailableMutualAuth` when
  ///   none is given — the handshake implementation is not part of this package
  ///
  /// **Note**: the trust chain validator is currently `InMemoryTrustChainValidator` (fingerprint matching).
  /// A real X.509 chain validator can be supplied by the caller (`trustOverride` parameter).
  ///
  /// [macOsKeychainService] is the macOS keychain service name for the
  /// default storage (see `FlutterSecureStorageBackend.macOsService`); null
  /// keeps the plugin default. Ignored when [storageOverride] is given.
  static AppPlayerSecure production({
    required AppPlayerRootCAs rootCAs,
    required sec.KeyMaterial localPrivate,
    required sec.Certificate localCert,
    sec.SecureStorage? storageOverride,
    String? macOsKeychainService,
    sec.TrustChainValidator? trustOverride,
    sec.LocalSink? auditLocalSinkOverride,
    sec.RemoteSink? auditRemoteSink,
    Duration? mauthSessionTtl,
    MutualAuthFactory? mauthFactory,
  }) {
    final crypto = DefaultCryptoProvider();
    final trust = trustOverride ?? InMemoryTrustChainValidator();
    final storage =
        storageOverride ??
        FlutterSecureStorageBackend(macOsService: macOsKeychainService);
    return AppPlayerSecure.init(
      rootCAs: rootCAs,
      sign: DefaultSignatureVerifier(crypto, trust),
      storage: storage,
      crypto: crypto,
      trust: trust,
      audit: DefaultAuditLogger(
        crypto,
        auditLocalSinkOverride ?? InMemoryLocalSink(),
        remote: auditRemoteSink,
      ),
      mauth: _buildMauth(
        mauthFactory,
        crypto: crypto,
        trust: trust,
        localPrivate: localPrivate,
        localCert: localCert,
        sessionTtl: mauthSessionTtl ?? const Duration(minutes: 15),
      ),
      bio: DefaultBiometricAdapter(),
    );
  }

  // === Wrappers (enum → String) ===

  Future<bool> verifyBundle(
    sec.SignedManifest manifest,
    sec.Bytes signature,
    SignatureRole role,
  ) => _sign.verifyBundle(manifest, signature, role.roleId);

  /// Verifies multi-signer dual/chained signatures.
  /// [entries] are the facade-side [SignatureEntry] (signerRole: SignerRole).
  Future<bool> verifyChain(
    sec.Bytes message,
    List<SignatureEntry> entries,
    SignatureRole role, {
    Set<SignerRole>? requiredSignerRoles,
  }) {
    final secEntries =
        entries
            .map(
              (e) => sigbase.SignatureEntry(
                signerRoleId: e.signerRole.roleId,
                signature: e.signature,
                signerCert: e.signerCert,
              ),
            )
            .toList();
    return _sign.verifyChain(
      message,
      secEntries,
      role.roleId,
      requiredSignerRoleIds: requiredSignerRoles?.map((r) => r.roleId).toSet(),
    );
  }

  Future<bool> validateChain(List<sec.Certificate> chain, TrustRole role) =>
      _trust.validateChain(chain, role.roleId);

  // === At-rest encryption (seal / open) ===
  //
  // Persists sensitive data (e.g. a browser auth profile — cookies,
  // localStorage) in sealed form rather than plaintext. Delegates to the
  // internal [AtRestSealer] (single source of truth). A host that does not
  // need a signing identity may use [AtRestSealer] directly (lightweight
  // construction).

  late final AtRestSealer _sealer = AtRestSealer(
    storage: _storage,
    crypto: _crypto,
  );

  /// Delegates to [AtRestSealer.sealBytes].
  Future<sec.Bytes> sealBytes(sec.Bytes plain, {String context = ''}) =>
      _sealer.sealBytes(plain, context: context);

  /// Delegates to [AtRestSealer.openBytes].
  Future<sec.Bytes> openBytes(sec.Bytes sealed, {String context = ''}) =>
      _sealer.openBytes(sealed, context: context);

  // === Raw access (optional — not recommended, for lint tracking) ===

  sec.SecureStorage get storage => _storage;
  sec.CryptoProvider get crypto => _crypto;
  sec.TrustChainValidator get trust => _trust;
  sec.AuditLogger get audit => _audit;
  sec.MutualAuth get mauth => _mauth;
  sec.BiometricAdapter get bio => _bio;

  AppPlayerRootCAs get rootCAs => _rootCAs;
}
