import 'dart:io';

HttpClient pinned(String fingerprint) {
  final client = HttpClient();
  client.badCertificateCallback =
      (X509Certificate cert, String host, int port) => fingerprintOf(cert) == fingerprint;
  return client;
}
