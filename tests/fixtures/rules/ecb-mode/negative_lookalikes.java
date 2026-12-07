Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
int recbuf = socket.getReceiveBufferSize();
String label = "secbit";
