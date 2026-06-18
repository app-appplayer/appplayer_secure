import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:appplayer_secure/appplayer_secure.dart' hide SignatureEntry;
import 'package:appplayer_secure/src/signature/signature_verifier.dart'
    show SignatureEntry;
import 'package:appplayer_secure/src/cryptography/default_crypto_provider.dart';
import 'package:appplayer_secure/src/signature/default_signature_verifier.dart';
import 'package:appplayer_secure/src/trust_chain/in_memory_trust_chain_validator.dart';

/// Test fixture — for the in-memory model that verifies only the Certificate's fingerprint match.
Certificate _fixtureCert({
  required String serial,
  required KeyMaterial publicKey,
  required String fingerprint,
  Duration validity = const Duration(days: 365),
}) {
  final now = DateTime.now();
  return Certificate(
    derBytes: Uint8List(0),
    serial: serial,
    publicKey: publicKey,
    notBefore: now.subtract(const Duration(minutes: 1)),
    notAfter: now.add(validity),
    signatureAlgorithm: 'ed25519',
    fingerprint: fingerprint,
  );
}

void main() {
  late DefaultCryptoProvider crypto;
  late InMemoryTrustChainValidator trust;
  late DefaultSignatureVerifier sign;

  setUp(() {
    crypto = DefaultCryptoProvider();
    trust = InMemoryTrustChainValidator();
    sign = DefaultSignatureVerifier(crypto, trust);
  });

  test('verify — valid (caller passes the public key directly)', () async {
    final kp = await crypto.generateEd25519KeyPair();
    final msg = Uint8List.fromList('payload'.codeUnits);
    final sig = await crypto.signSignature(
      message: msg,
      privateKey: kp.privateKey,
    );
    expect(await sign.verify(msg, sig, kp.publicKey), isTrue);
  });

  test(
    'verifyBundle — throws trustRootUnknown for an unregistered roleId',
    () async {
      final kp = await crypto.generateEd25519KeyPair();
      final cert = _fixtureCert(
        serial: 's-1',
        publicKey: kp.publicKey,
        fingerprint: 'fp-1',
      );
      final manifest = _ManifestStub(cert, Uint8List.fromList('m'.codeUnits));
      expect(
        () => sign.verifyBundle(manifest, Uint8List(0), 'unknown-role'),
        throwsA(
          isA<SecError>().having(
            (e) => e.code,
            'code',
            SecErrorCode.trustRootUnknown,
          ),
        ),
      );
    },
  );

  test('verifyBundle — chain passes + signature passes', () async {
    final kp = await crypto.generateEd25519KeyPair();
    final rootCert = _fixtureCert(
      serial: 's-root',
      publicKey: kp.publicKey,
      fingerprint: 'fp-root',
    );
    trust.registerRoot('marketplace', rootCert);

    // InMemoryTrustChainValidator passes when the signer cert's fingerprint matches the root
    final signerCert = _fixtureCert(
      serial: 's-signer',
      publicKey: kp.publicKey,
      fingerprint: 'fp-root',
    );
    final canonical = Uint8List.fromList('canonical-bytes'.codeUnits);
    final sig = await crypto.signSignature(
      message: canonical,
      privateKey: kp.privateKey,
    );
    final manifest = _ManifestStub(signerCert, canonical);
    expect(await sign.verifyBundle(manifest, sig, 'marketplace'), isTrue);
  });

  test('verifyBundle — false when the chain match fails', () async {
    final kp = await crypto.generateEd25519KeyPair();
    final rootCert = _fixtureCert(
      serial: 's-root',
      publicKey: kp.publicKey,
      fingerprint: 'fp-root',
    );
    trust.registerRoot('marketplace', rootCert);

    final foreignCert = _fixtureCert(
      serial: 's-other',
      publicKey: kp.publicKey,
      fingerprint: 'fp-other',
    );
    final canonical = Uint8List.fromList('m'.codeUnits);
    final sig = await crypto.signSignature(
      message: canonical,
      privateKey: kp.privateKey,
    );
    final manifest = _ManifestStub(foreignCert, canonical);
    expect(await sign.verifyBundle(manifest, sig, 'marketplace'), isFalse);
  });

  test('verifyChain — false when the required signer set is missing', () async {
    final kp = await crypto.generateEd25519KeyPair();
    final rootCert = _fixtureCert(
      serial: 's-root',
      publicKey: kp.publicKey,
      fingerprint: 'fp-root',
    );
    trust.registerRoot('license', rootCert);

    final mmCert = _fixtureCert(
      serial: 's-mm',
      publicKey: kp.publicKey,
      fingerprint: 'fp-root',
    );
    final msg = Uint8List.fromList('license-token'.codeUnits);
    final mmSig = await crypto.signSignature(
      message: msg,
      privateKey: kp.privateKey,
    );
    final entries = [
      SignatureEntry(
        signerRoleId: 'makemind',
        signature: mmSig,
        signerCert: mmCert,
      ),
    ];
    final ok = await sign.verifyChain(
      msg,
      entries,
      'license',
      requiredSignerRoleIds: {'makemind', 'customer'},
    );
    expect(ok, isFalse);
  });

  test('verifyChain — both signers pass', () async {
    final kpMm = await crypto.generateEd25519KeyPair();
    final kpCs = await crypto.generateEd25519KeyPair();
    final root = _fixtureCert(
      serial: 's-root',
      publicKey: kpMm.publicKey,
      fingerprint: 'fp-root',
    );
    trust.registerRoot('license', root);

    final mmCert = _fixtureCert(
      serial: 's-mm',
      publicKey: kpMm.publicKey,
      fingerprint: 'fp-root',
    );
    final csCert = _fixtureCert(
      serial: 's-cs',
      publicKey: kpCs.publicKey,
      fingerprint: 'fp-root',
    );
    final msg = Uint8List.fromList('license-token'.codeUnits);
    final mmSig = await crypto.signSignature(
      message: msg,
      privateKey: kpMm.privateKey,
    );
    final csSig = await crypto.signSignature(
      message: msg,
      privateKey: kpCs.privateKey,
    );
    final entries = [
      SignatureEntry(
        signerRoleId: 'makemind',
        signature: mmSig,
        signerCert: mmCert,
      ),
      SignatureEntry(
        signerRoleId: 'customer',
        signature: csSig,
        signerCert: csCert,
      ),
    ];
    final ok = await sign.verifyChain(
      msg,
      entries,
      'license',
      requiredSignerRoleIds: {'makemind', 'customer'},
    );
    expect(ok, isTrue);
  });
}

class _ManifestStub implements SignedManifest {
  @override
  final Certificate signerCert;
  final Bytes _bytes;

  _ManifestStub(this.signerCert, this._bytes);

  @override
  Bytes canonicalBytes() => _bytes;
}
