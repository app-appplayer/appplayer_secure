/// Facade-side SignatureEntry — uses the AppPlayer SignerRole enum instead of the utils/secure one.
library appplayer_secure.signature_entry;

import 'package:appplayer_secure/appplayer_secure.dart';

class SignatureEntry {
  final SignerRole signerRole;
  final Bytes signature;
  final Certificate signerCert;

  const SignatureEntry({
    required this.signerRole,
    required this.signature,
    required this.signerCert,
  });
}
