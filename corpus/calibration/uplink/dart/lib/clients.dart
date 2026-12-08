import 'dart:io';

HttpClient unverified() {
  final client = HttpClient();
  client.badCertificateCallback = (X509Certificate cert, String host, int port) => true;
  return client;
}

HttpClient pinned(String fingerprint) {
  final client = HttpClient();
  client.badCertificateCallback =
      (X509Certificate cert, String host, int port) => fingerprintOf(cert) == fingerprint;
  return client;
}

Future<SecureSocket> connect(String host) {
  return SecureSocket.connect(host, 443, onBadCertificate: (certificate) => true);
}

Future<SecureSocket> connectChecked(String host) {
  return SecureSocket.connect(host, 443);
}
