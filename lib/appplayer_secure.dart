/// secure — a domain-neutral security primitive library for the MakeMind workspace.
///
/// 7 modules (SIGN · STORE · CRYPTO · TRUST · AUDIT · MAUTH · BIO) + shared types · errors.
///
/// A pattern where the caller defines its own domain roles/events — this library
/// does not define any domain enums or business event types whatsoever.
library appplayer_secure;

export 'src/types/types.dart';
export 'src/error/sec_error.dart';

export 'src/signature/signature_verifier.dart' hide SignatureEntry;
export 'src/secure_storage/secure_storage.dart';
export 'src/cryptography/crypto_provider.dart';
export 'src/trust_chain/trust_chain_validator.dart';
export 'src/audit/audit_logger.dart';
export 'src/mutual_auth/mutual_auth.dart';
export 'src/biometric/biometric_adapter.dart';

// --- AppPlayer domain layer (merged from os/core/appplayer_secure, 2026-06-18) ---
// Concrete secure-storage backends for tier composition.
export 'src/secure_storage/flutter_secure_storage_backend.dart'
    show FlutterSecureStorageBackend;
export 'src/secure_storage/in_memory_secure_storage.dart'
    show InMemorySecureStorage;

export 'src/roles/signature_role.dart';
export 'src/roles/signer_role.dart';
export 'src/roles/trust_role.dart';
export 'src/roles/root_cas.dart';
export 'src/roles/dev_root_cas.dart';
export 'src/identity/local_identity_store.dart';
export 'src/crypto/at_rest_sealer.dart';
export 'src/crypto/passphrase_sealer.dart';
export 'src/events/events.dart';
export 'src/facade/appplayer_secure.dart';
export 'src/facade/signature_entry.dart';
