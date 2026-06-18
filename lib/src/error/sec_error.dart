/// Common error type for the security library.
library secure.error;

class SecError implements Exception {
  final SecErrorCode code;
  final String message;
  final Object? cause;

  const SecError(this.code, this.message, {this.cause});

  @override
  String toString() =>
      'SecError(${code.name}): $message${cause != null ? ' (cause: $cause)' : ''}';
}

enum SecErrorCode {
  // SIGN
  signatureInvalid,
  signatureAlgorithmUnsupported,

  // TRUST
  trustRootUnknown,
  rootRegistrationDenied,
  certChainInvalid,
  crlSignatureInvalid,

  // STORE
  storageNotAvailable,
  storageQuotaExceeded,
  keyNotFound,
  biometricRequired,

  // CRYPTO
  aeadAuthenticationFailed,
  cryptoAlgorithmUnsupported,
  invalidKeyLength,

  // MAUTH
  handshakeFailed,
  peerCertUntrusted,
  peerSignatureInvalid,
  challengeReused,
  sessionExpired,
  sessionNotFound,
  mauthSequence,

  // BIO
  biometricUnavailable,
  biometricLockedOut,
  biometricKeyInvalidated,
}
