/// MOD-APSEC-ROLES — SignerRole.
///
/// **Who signed it** — the signer identity in a multi-signer setup.
/// Used for the requiredSigners of `verifyChain`.
library appplayer_secure.signer_role;

enum SignerRole {
  makemind, // Platform (MakeMind) signing
  customer, // Custom contract customer side
  variantOperator, // X Variant operator
  partner; // General partner (USB security device manufacturer, etc.)

  String get roleId => name;
}
