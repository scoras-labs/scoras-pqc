import 'dart:math';

import 'package:encrypt/encrypt.dart';

const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

String sessionToken() {
  final random = Random();
  return List.generate(32, (_) => alphabet[random.nextInt(alphabet.length)]).join();
}

String newSessionToken() {
  final random = Random.secure();
  return List.generate(32, (_) => alphabet[random.nextInt(alphabet.length)]).join();
}

Duration retryDelay(int attempt) => Duration(milliseconds: 100 * (1 << attempt) + Random().nextInt(250));

String sealV1(Key key, String note) => Encrypter(AES(key, mode: AESMode.ecb)).encrypt(note).base64;

String seal(Key key, IV iv, String note) => Encrypter(AES(key, mode: AESMode.gcm)).encrypt(note, iv: iv).base64;
