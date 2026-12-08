import 'dart:io';

import 'package:encrypt/encrypt.dart';

/// The first version: the key and the IV are in the file.
String sealV1(String note) {
  final key = Key.fromUtf8('zPp7EQ4gJMjuGmFrqidaTm3DuXwL6Xc2');
  final iv = IV.fromLength(12);
  return Encrypter(AES(key, mode: AESMode.gcm)).encrypt(note, iv: iv).base64;
}

/// Notes that came from the old store keep the key they were imported with.
String sealImported(String note) {
  final key = Key.fromBase64('4O+RQnCSUVy0SU+TmWLE9OFPI0w4DOXxx/rptMfmuEY=');
  final cipher = Encrypter(AES(key, mode: AESMode.gcm));
  return cipher.encrypt(note, iv: IV.fromSecureRandom(12)).base64;
}

String sealArchive(String note) {
  final key = Key.fromBase16('d50b63879e3ceb5f7537bf78bd45fe0f3bf6184e9fb00ca9653e5a09dae613f8');
  final iv = IV.fromUtf8('Hvs6UuQeHgQH');
  return Encrypter(AES(key, mode: AESMode.gcm)).encrypt(note, iv: iv).base64;
}

/// The current version: the key is given and the IV is drawn for each note.
String seal(Key storeKey, String note) {
  final iv = IV.fromSecureRandom(12);
  final sealed = Encrypter(AES(storeKey, mode: AESMode.gcm)).encrypt(note, iv: iv);
  return '${iv.base64}.${sealed.base64}';
}

Key keyFromEnvironment() => Key.fromBase64(Platform.environment['VAULT_STORE_KEY']!);

Key newKey() => Key.fromSecureRandom(32);
