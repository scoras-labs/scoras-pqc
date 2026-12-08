import 'package:pointycastle/export.dart' as pc;

// Makes the key pair of the device.
pc.AsymmetricKeyPair<pc.PublicKey, pc.PrivateKey> newPair(pc.SecureRandom random) {
  final generator = pc.RSAKeyGenerator();
  generator.init(pc.ParametersWithRandom(
      pc.RSAKeyGeneratorParameters(BigInt.from(65537), 3072, 64), random));
  return generator.generateKeyPair();
}
