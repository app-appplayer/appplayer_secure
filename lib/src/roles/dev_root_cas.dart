/// MOD-APSEC-ROLES — dev-only helper that builds a uniform RootCA registry.
///
/// Every [TrustRole] maps to the same certificate — intended for dev /
/// smoke builds where the device's own keypair acts as its own trust
/// anchor. Production builds MUST load a real spec via
/// [AppPlayerRootCAs.fromAsset] or [AppPlayerRootCAs.fromJsonString].
library appplayer_secure.dev_root_cas;

import 'package:appplayer_secure/appplayer_secure.dart';

class DevRootCAs {
  const DevRootCAs._();

  /// Use [cert] as the trust anchor for every [TrustRole]. Dev / smoke only —
  /// production builds must load a real spec via
  /// [AppPlayerRootCAs.fromAsset] or [AppPlayerRootCAs.fromJsonString].
  static AppPlayerRootCAs uniform(Certificate cert) {
    return AppPlayerRootCAs.fromMap({
      for (final role in TrustRole.values) role: cert,
    });
  }
}
