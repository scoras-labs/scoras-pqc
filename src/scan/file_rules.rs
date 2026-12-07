// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Whole-file rules: conditions that only make sense over a full file, such
//! as "names a post-quantum algorithm, does cryptography, but never calls a
//! post-quantum one". They run on code files only (not configuration, not
//! documentation).

use std::sync::LazyLock;

use regex::Regex;

static MENTIONS_PQC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\bml[-_]?kem(?:[-_]?\d{3,4})?\b|\bkyber\d*\b|\bml[-_]?dsa(?:[-_]?\d{2})?\b|\bdilithium\d*\b|\bfalcon[-_]?(?:512|1024)\b|\bfn[-_]?dsa\b|\bsphincs\+?|\bslh[-_]?dsa\b|\bhqc[-_]?(?:128|192|256)\b)")
        .expect("valid pattern")
});

static USES_PQC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:encapsulat|decapsulat|encaps|decaps|keygen|key_gen|generate_?key|keypair|key_pair",
        r"|(?:sign|verify)\w*\s*\(|\bkem\.|\boqs\b|liboqs",
        r"|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|mlkem768x25519|kx_group|named_?groups",
        r"|CurvePreferences|ssl_ecdh_curve|\bGroups\b)",
    ))
    .expect("valid pattern")
});

/// A cryptographic operation written as code: a call or a type of an API for
/// encryption, key agreement, signatures or key generation, or a command of
/// a cryptographic tool. A name alone does not count: a prompt, a research
/// note or a table of algorithms names ciphers without protecting anything,
/// and a file that protects nothing cannot be a facade.
static DOES_CRYPTOGRAPHY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        // Python: pycryptodome, cryptography, PyNaCl.
        r"(?:\bAES\.(?:new|MODE_[A-Z0-9]+|block_size)\b",
        r"|\b(?:AESGCM|AESCCM|AESSIV|AESGCMSIV|AESOCB3|ChaCha20Poly1305|XChaCha20Poly1305|Fernet|MultiFernet|SecretBox|SealedBox)\s*[(:.<]",
        r"|\balgorithms\.(?:AES(?:128|256)?|ChaCha20|TripleDES|Camellia|SM4)\b",
        r"|\b(?:x25519|x448|ed25519|ed448|ec|rsa|dh|dsa|ecdh|ecdsa)\.(?:X25519|X448|Ed25519|Ed448|P256|P384|P521|generate_private_key|generate_parameters|GenerateKey|ECDH|ECDSA|Sign|Verify|Encrypt|Decrypt)\w*",
        // JavaScript: node:crypto and WebCrypto.
        r"|\b(?:create(?:De)?[Cc]ipher(?:iv)?|createECDH|createDiffieHellman(?:Group)?|createSign|createVerify|publicEncrypt|privateDecrypt|generateKeyPair(?:Sync)?)\s*\(",
        r"|\bsubtle\.(?:encrypt|decrypt|sign|verify|deriveKey|deriveBits|generateKey|importKey|wrapKey|unwrapKey)\b",
        // Go.
        r"|\b(?:aes|des|cipher|chacha20poly1305|chacha20|curve25519|box|secretbox)\.(?:New\w*|Seal\w*|Open\w*|X25519|ScalarMult\w*)\s*\(",
        // Java and C#.
        r"|\b(?:Cipher|KeyPairGenerator|KeyAgreement|Signature|KeyGenerator|SecretKeyFactory|SSLContext)\.getInstance\s*\(",
        r"|\bnew\s+(?:SecretKeySpec|GCMParameterSpec|IvParameterSpec|AesGcm|AesCcm|RSACryptoServiceProvider|ECDiffieHellman\w*)\b",
        r"|\b(?:Aes|RSA|ECDsa|ECDiffieHellman|TripleDES)\.Create\s*\(",
        // C: OpenSSL.
        r"|\bEVP_(?:Encrypt|Decrypt|Cipher|Seal|Open|DigestSign|DigestVerify)\w*\s*\(",
        r"|\bEVP_PKEY_(?:keygen|derive|encrypt|decrypt|sign|verify)\w*\s*\(|\bAES_(?:set_(?:en|de)crypt_key|\w*encrypt)\s*\(",
        // Rust.
        r"|\b(?:Aes(?:128|192|256)\w*|ChaCha20Poly1305|XChaCha20Poly1305|XSalsa20Poly1305)::",
        r"|\b(?:aes_gcm|chacha20poly1305|x25519_dalek|ed25519_dalek)\b|\bring::(?:aead|agreement|signature)\b",
        // Any language: something called to encrypt or decrypt.
        r"|\b\w*(?:en|de)crypt\w*\s*\(",
        // Command lines.
        r"|\bopenssl\s+(?:enc|genrsa|genpkey|req|pkeyutl|rsautl|ecparam|dhparam|s_client|s_server)\b|\bssh-keygen\b)",
    ))
    .expect("valid pattern")
});

static CBC_CTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:MODE_CBC|MODE_CTR|modes?\.CBC|modes?\.CTR|aes-?\d+-(?:cbc|ctr)\b|AES/C(?:BC|TR)/|\bAesCbc|\bCbcPadding|\bcbc::(?:Encryptor|Decryptor)|\bctr::Ctr\d+|createCipheriv\(\s*['\x22]aes-\d+-(?:cbc|ctr))")
        .expect("valid pattern")
});

static AUTHENTICATES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:hmac|\bgcm\b|_gcm|gcm_|poly1305|\baead\b|chacha20poly1305|encrypt_?then_?mac|finalize_with_tag|verify_?mac|\bcmac\b|\bsiv\b|\btag\b)")
        .expect("valid pattern")
});

/// One whole-file finding: rule id and a short description.
pub type FileFinding = (&'static str, &'static str);

/// Evaluate the whole-file rules over a code file's content.
pub fn evaluate(content: &str) -> Vec<FileFinding> {
    let mut out = Vec::new();
    if MENTIONS_PQC.is_match(content)
        && !USES_PQC.is_match(content)
        && DOES_CRYPTOGRAPHY.is_match(content)
    {
        // The description is the evidence of the finding, and so part of
        // its fingerprint: baselines depend on this text.
        out.push((
            "fake-pqc",
            "names a post-quantum algorithm but has no encapsulation, key generation, signing or hybrid-group call",
        ));
    }
    if CBC_CTR.is_match(content) && !AUTHENTICATES.is_match(content) {
        out.push((
            "cbc-ctr-without-mac",
            "uses CBC or CTR and no MAC or AEAD appears in this file (confirm authentication)",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(content: &str) -> Vec<&'static str> {
        evaluate(content).into_iter().map(|(id, _)| id).collect()
    }

    #[test]
    fn fake_pqc_positive() {
        let src = "# Quantum-safe channel using ML-KEM\nkey = os.urandom(32)\ncipher = AES.new(key, AES.MODE_GCM)\n";
        assert_eq!(ids(src), vec!["fake-pqc"]);
    }

    #[test]
    fn fake_pqc_negative_real_use() {
        let src = "import oqs\nwith oqs.KeyEncapsulation('ML-KEM-768') as kem:\n    pk = kem.generate_keypair()\n    ct, ss = kem.encap_secret(pk)\n";
        assert!(ids(src).is_empty());
    }

    #[test]
    fn fake_pqc_negative_hybrid_group() {
        let src = "// prefer ML-KEM in TLS\nlet groups = vec![kx_group::X25519MLKEM768];\n";
        assert!(ids(src).is_empty());
    }

    #[test]
    fn fake_pqc_negative_c_style_calls() {
        let src = "#include \"ml_dsa.h\"\nint ok = MLDSA65_sign(sig, &siglen, msg, len, sk);\n";
        assert!(ids(src).is_empty());
    }

    #[test]
    fn fake_pqc_names_with_parameters() {
        // Falcon and HQC count with a parameter set; the bare word "falcon"
        // is also a web framework.
        let seal = "box = SecretBox(key)\n";
        assert_eq!(
            ids(&format!("# signed with Falcon-512\n{seal}")),
            vec!["fake-pqc"]
        );
        assert_eq!(ids(&format!("# HQC-128 ready\n{seal}")), vec!["fake-pqc"]);
        assert!(ids(&format!("import falcon\napp = falcon.App()\n{seal}")).is_empty());
    }

    #[test]
    fn fake_pqc_needs_cryptography_in_the_file() {
        // Text about post-quantum cryptography protects nothing.
        let prompt = "PROMPT = \"\"\"Explain when a team should move to ML-KEM-768.\nAES-256 and SHA-384 stay as they are.\"\"\"\n\ndef build():\n    return PROMPT\n";
        assert!(ids(prompt).is_empty());
        let table =
            "ALGORITHMS = {\"ML-KEM-768\": \"safe\", \"RSA\": \"vulnerable\", \"AES\": \"safe\"}\n";
        assert!(ids(table).is_empty());
        // A hash is not a protected channel.
        let digest = "# ML-DSA ready\nimport hashlib\nh = hashlib.sha256(data).hexdigest()\n";
        assert!(ids(digest).is_empty());
    }

    #[test]
    fn cryptographic_operations() {
        for line in [
            "cipher = AES.new(key, AES.MODE_GCM)",
            "aead = ChaCha20Poly1305(key)",
            "token = Fernet(key).encrypt(data)",
            "key = x25519.X25519PrivateKey.generate()",
            "const c = crypto.createCipheriv('aes-256-gcm', key, iv);",
            "await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data);",
            "block, _ := aes.NewCipher(key)",
            "priv, _ := ecdh.P256().GenerateKey(rand.Reader)",
            "Cipher c = Cipher.getInstance(\"AES/GCM/NoPadding\");",
            "using var aes = Aes.Create();",
            "EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);",
            "let cipher = Aes256Gcm::new(&key);",
            "def encrypt_payload(data, key):",
            "openssl enc -aes-256-cbc -in a -out b",
            "ssh-keygen -t ed25519 -f id",
        ] {
            assert!(DOES_CRYPTOGRAPHY.is_match(line), "{line}");
        }
        for line in [
            "AES-256 remains safe against a quantum computer.",
            "The channel is encrypted with ChaCha20Poly1305 today",
            "h = hashlib.sha256(data).hexdigest()",
            "ALGORITHMS = [\"AES\", \"RSA\", \"ECDH\"]",
            "from fastapi import Depends",
            "rsa = \"vulnerable\"",
        ] {
            assert!(!DOES_CRYPTOGRAPHY.is_match(line), "{line}");
        }
    }

    #[test]
    fn cbc_without_mac_positive() {
        let src = "cipher = AES.new(key, AES.MODE_CBC, iv)\nct = cipher.encrypt(pad(data))\n";
        assert_eq!(ids(src), vec!["cbc-ctr-without-mac"]);
    }

    #[test]
    fn cbc_with_hmac_negative() {
        let src = "cipher = AES.new(k1, AES.MODE_CBC, iv)\nct = cipher.encrypt(pad(data))\nmac = hmac.new(k2, iv + ct, hashlib.sha256).digest()\n";
        assert!(ids(src).is_empty());
    }

    #[test]
    fn gcm_negative() {
        assert!(ids("cipher = AES.new(key, AES.MODE_GCM)\n").is_empty());
    }
}
