/// MOD-APSEC-ROLES — SignatureRole.
///
/// **What is being signed** — the usage category of the signature.
library appplayer_secure.signature_role;

enum SignatureRole {
  marketplace, // Marketplace bundle / util signing
  variant, // X Variant build signing
  provisioning, // X provisioning payload signing
  license, // Custom license token signing (dual)
  customer, // Target of Custom customer-side manifest signing
  update; // The app's own auto-update signing

  /// Passed to utils/secure as a String.
  String get roleId => name;
}
