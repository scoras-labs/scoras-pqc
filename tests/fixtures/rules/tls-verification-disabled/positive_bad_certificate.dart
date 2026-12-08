import 'dart:io';

Future<SecureSocket> connect(String host) {
  return SecureSocket.connect(host, 443, onBadCertificate: (certificate) => true);
}
