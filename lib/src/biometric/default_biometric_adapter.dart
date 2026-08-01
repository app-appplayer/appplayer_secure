/// MOD-SECURE-BIO — default implementation. Wraps the `local_auth` package.
library secure.biometric.default_adapter;

import 'package:local_auth/local_auth.dart' as la;
import 'package:flutter/services.dart' show PlatformException;

import 'package:appplayer_secure_core/appplayer_secure_core.dart';

class DefaultBiometricAdapter implements BiometricAdapter {
  final la.LocalAuthentication _auth = la.LocalAuthentication();

  // sticky session
  DateTime? _stickyUntil;

  @override
  Future<BiometricCapability> isAvailable() async {
    try {
      final supported = await _auth.isDeviceSupported();
      final canCheck = await _auth.canCheckBiometrics;
      final available = supported && canCheck;
      List<la.BiometricType> types = const [];
      if (available) {
        types = await _auth.getAvailableBiometrics();
      }
      return BiometricCapability(
        available: available,
        enrolled: types.isNotEmpty,
        kinds: types.map(_mapKind).toList(growable: false),
      );
    } catch (_) {
      return const BiometricCapability(
        available: false,
        enrolled: false,
        kinds: [],
      );
    }
  }

  @override
  Future<AuthResult> authenticate(
    String reason, {
    bool sticky = true,
    Duration stickyTtl = const Duration(minutes: 5),
  }) async {
    if (sticky &&
        _stickyUntil != null &&
        DateTime.now().isBefore(_stickyUntil!)) {
      return const AuthResult(authenticated: true);
    }
    try {
      final ok = await _auth.authenticate(
        localizedReason: reason,
        options: const la.AuthenticationOptions(
          biometricOnly: true,
          stickyAuth: false,
        ),
      );
      if (ok) {
        if (sticky) _stickyUntil = DateTime.now().add(stickyTtl);
        return const AuthResult(authenticated: true);
      }
      return const AuthResult(
        authenticated: false,
        reason: AuthFailReason.failed,
      );
    } on PlatformException catch (e) {
      return AuthResult(authenticated: false, reason: _mapFail(e.code));
    } catch (_) {
      return const AuthResult(
        authenticated: false,
        reason: AuthFailReason.failed,
      );
    }
  }

  @override
  Future<AuthResult> authenticateWithFallback(String reason) async {
    try {
      final ok = await _auth.authenticate(
        localizedReason: reason,
        options: const la.AuthenticationOptions(
          biometricOnly: false, // allow PIN/password fallback
          stickyAuth: false,
        ),
      );
      return ok
          ? const AuthResult(authenticated: true)
          : const AuthResult(
            authenticated: false,
            reason: AuthFailReason.failed,
          );
    } on PlatformException catch (e) {
      return AuthResult(authenticated: false, reason: _mapFail(e.code));
    } catch (_) {
      return const AuthResult(
        authenticated: false,
        reason: AuthFailReason.failed,
      );
    }
  }

  @override
  Future<void> invalidateStickySession() async {
    _stickyUntil = null;
  }

  // === helpers ===

  BiometricKind _mapKind(la.BiometricType t) {
    switch (t) {
      case la.BiometricType.face:
        return BiometricKind.faceID;
      case la.BiometricType.fingerprint:
        return BiometricKind.fingerprint;
      case la.BiometricType.iris:
      case la.BiometricType.weak:
      case la.BiometricType.strong:
        return BiometricKind.fingerprint;
    }
  }

  AuthFailReason _mapFail(String code) {
    switch (code) {
      case 'UserCancel':
      case 'UserFallback':
        return AuthFailReason.cancelled;
      case 'LockedOut':
        return AuthFailReason.lockedOut;
      case 'PermanentlyLockedOut':
        return AuthFailReason.permanentlyLocked;
      case 'NotAvailable':
      case 'NotEnrolled':
        return AuthFailReason.unavailable;
      default:
        return AuthFailReason.failed;
    }
  }
}

/// SecError factory for signaling `BiometricKeyInvalidated` (used by the caller on catch).
SecError biometricKeyInvalidated(String key) =>
    SecError(SecErrorCode.biometricKeyInvalidated, 'bio key invalidated: $key');
