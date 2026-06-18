/// MOD-APSEC-ROLES — TrustRole.
///
/// **Which Root CA to use** — identifies the root pool for chain validation.
library appplayer_secure.trust_role;

enum TrustRole {
  marketplace,
  variant,
  provisioning,
  license,
  customer,
  update,
  licenseIssuer, // X/Custom backend response signing (IAPReceiptVerifier, etc.)
  partner; // USB security device manufacturer certificate chain (`AppPlayer x USB security device integration plan`)

  String get roleId => name;
}
