import 'package:cryptography/cryptography.dart';
import 'package:pointycastle/export.dart' as pc;

Future<SimpleKeyPair> exchangeKey() => X25519().newKeyPair();

Future<SimpleKeyPair> receiptKey() => Ed25519().newKeyPair();

Future<SecretKey> agree(SimpleKeyPair mine, SimplePublicKey peer) =>
    X25519().sharedSecretKey(keyPair: mine, remotePublicKey: peer);

Future<SecretBox> seal(SecretKey key, List<int> note) => AesGcm.with256bits().encrypt(note, secretKey: key);

pc.AsymmetricKeyPair<pc.PublicKey, pc.PrivateKey> transportKey(pc.SecureRandom random) {
  final generator = pc.RSAKeyGenerator()
    ..init(pc.ParametersWithRandom(pc.RSAKeyGeneratorParameters(BigInt.from(65537), 3072, 64), random));
  return generator.generateKeyPair();
}

pc.Signer receiptSigner() => pc.Signer('SHA-256/ECDSA');

pc.AsymmetricBlockCipher wrapper() => pc.OAEPEncoding(pc.RSAEngine());

pc.ECDomainParameters deviceCurve() => pc.ECDomainParameters('secp256r1');
