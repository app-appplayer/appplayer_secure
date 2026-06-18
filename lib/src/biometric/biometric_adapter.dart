/// MOD-SECURE-BIO — abstraction over FaceID / TouchID / Fingerprint / Windows Hello.
library secure.biometric;

abstract class BiometricAdapter {
  Future<BiometricCapability> isAvailable();

  /// Authenticate — the UI uses the OS-standard sheet or a cached sticky session.
  Future<AuthResult> authenticate(
    String reason, {
    bool sticky = true,
    Duration stickyTtl = const Duration(minutes: 5),
  });

  /// Attempt authentication, falling back to PIN / password.
  Future<AuthResult> authenticateWithFallback(String reason);

  /// Force-invalidate the sticky session (e.g. before a sensitive action).
  Future<void> invalidateStickySession();
}

class BiometricCapability {
  final bool available;
  final bool enrolled; // user enrolled in the OS
  final List<BiometricKind> kinds;

  const BiometricCapability({
    required this.available,
    required this.enrolled,
    required this.kinds,
  });
}

enum BiometricKind { faceID, touchID, fingerprint, windowsHello }

class AuthResult {
  final bool authenticated;
  final AuthFailReason? reason;

  const AuthResult({required this.authenticated, this.reason});
}

enum AuthFailReason {
  cancelled,
  failed,
  lockedOut,
  permanentlyLocked,
  backgrounded,
  unavailable,
}
