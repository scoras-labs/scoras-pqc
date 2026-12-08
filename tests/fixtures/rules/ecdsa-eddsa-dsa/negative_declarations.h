/* The prototypes of the API, as a library declares them: not a use. */

int ECDSA_sign(int type, const unsigned char *digest, int digest_len,
               unsigned char *sig, unsigned int *sig_len, EC_KEY *key);
EC_KEY *EC_KEY_new_by_curve_name(int nid);
int EC_KEY_generate_key(EC_KEY *key);
