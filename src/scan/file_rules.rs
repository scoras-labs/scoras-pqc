// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Whole-file rules: conditions that only make sense over a full file, such
//! as "names a post-quantum algorithm, does cryptography, but never calls a
//! post-quantum one". They run on code files only (not configuration, not
//! documentation). Comments are told from code by the comment markers of the
//! language (the `comments` module).

use std::sync::LazyLock;

use regex::Regex;

use super::comments;
use super::enclosing::{self, Function};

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

/// CBC or CTR mode, of any block cipher, as the APIs and the command
/// lines name it.
static CBC_CTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:MODE_CBC|MODE_CTR|modes?\.CBC|modes?\.CTR",
        // Names of OpenSSL: `aes-256-cbc`, `des-ede3-cbc`, `camellia-128-ctr`.
        r"|\b(?:aes|des|des3|des-ede3?|3des|camellia|aria|bf|blowfish|cast5?|seed|sm4|idea|rc2)(?:-?\d+)?-(?:cbc|ctr)\b",
        // OpenSSL in C, called: `EVP_aes_256_cbc()`. `EVP_des_cbc(void)` is
        // the definition of the mode in a library.
        r"|\bEVP_\w+_(?:cbc|ctr)\s*\(\s*\)",
        // Java transformations: `AES/CBC/PKCS5Padding`, `DESede/CBC/NoPadding`.
        r"|\b(?:AES(?:_\d+)?|DESede|DES|TripleDES|Blowfish|RC2|RC5|Camellia|ARIA|SM4|SEED|IDEA|Twofish)/C(?:BC|TR)/",
        // Go, C#, Rust.
        r"|\bNewCBC(?:En|De)crypter\b|\bcipher\.NewCTR\b|\bCipherMode\.CBC\b",
        r"|\bAesCbc|\bCbcPadding|\bcbc::(?:Encryptor|Decryptor)|\bctr::Ctr\d+)",
    ))
    .expect("valid pattern")
});

static AUTHENTICATES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:hmac|gcm|poly1305|\baead\b|chacha20poly1305|encrypt_?then_?mac|finalize_with_tag|verify_?mac|(?:\b|_)[cg]mac(?:\b|_)|\bsiv\b|\btag\b)")
        .expect("valid pattern")
});

/// Where `text` has a MAC or an AEAD, as byte offsets. The HMAC inside the
/// name of a key derivation (`pbkdf2_hmac`, `PBKDF2WithHmacSHA256`, HKDF)
/// derives a key and authenticates nothing.
fn authentication(text: &str) -> impl Iterator<Item = usize> + '_ {
    AUTHENTICATES.find_iter(text).filter_map(move |m| {
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let start = text[..m.start()]
            .rfind(|c: char| !word(c))
            .map_or(0, |i| i + 1);
        let end = text[m.end()..]
            .find(|c: char| !word(c))
            .map_or(text.len(), |i| m.end() + i);
        let name = text[start..end].to_ascii_lowercase();
        (!(name.contains("pbkdf") || name.contains("hkdf"))).then_some(m.start())
    })
}

/// Where the code of the file `rel` names CBC or CTR mode, as byte offsets.
/// A comment that names one is not a use.
fn cbc_ctr_uses(rel: &str, content: &str) -> Vec<usize> {
    // Every form of the pattern has one of these two words in it and fits
    // on a line. Most files have neither word, and looking for them is
    // much cheaper than the pattern, which then reads only their lines.
    static MODE_WORD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new("(?i)cbc|ctr").expect("valid pattern"));
    let mut uses = Vec::new();
    let mut read = 0;
    for word in MODE_WORD.find_iter(content) {
        let start = content[..word.start()].rfind('\n').map_or(0, |i| i + 1);
        if start < read {
            continue;
        }
        let end = content[word.end()..]
            .find('\n')
            .map_or(content.len(), |i| word.end() + i);
        uses.extend(
            CBC_CTR
                .find_iter(&content[start..end])
                .map(|m| start + m.start()),
        );
        read = end;
    }
    if uses.is_empty() {
        return uses;
    }
    let comments = comments::any_style_for(rel)
        .map(|style| comments::spans(content, style))
        .unwrap_or_default();
    uses.retain(|offset| !comments.iter().any(|r| r.contains(offset)));
    uses
}

/// The first function that uses CBC or CTR and whose ciphertext nothing
/// around it authenticates, in a file that has a MAC or an AEAD somewhere:
/// none in the function itself, in a function that calls it or in one it
/// calls. A GCM cipher or an HMAC of a request in another function of the
/// file says nothing about this one. A use outside any function, or in a
/// language whose functions the layout does not give, is left alone.
fn unauthenticated_function(rel: &str, content: &str, uses: &[usize]) -> Option<String> {
    let lines: Vec<&str> = content.lines().collect();
    let starts: Vec<usize> = std::iter::once(0)
        .chain(content.match_indices('\n').map(|(i, _)| i + 1))
        .collect();
    let line_of = |offset: usize| starts.partition_point(|s| *s <= offset);
    let around = |offset: usize| enclosing::function_around(rel, &lines, line_of(offset));
    let mut authenticated: Vec<Function<'_>> = Vec::new();
    for f in authentication(content).filter_map(around) {
        if !authenticated.contains(&f) {
            authenticated.push(f);
        }
    }
    let body = |f: &Function<'_>| lines[f.first - 1..f.last].join("\n");
    let calls = |body: &str, name: &str| {
        Regex::new(&format!(r"\b{}\s*\(", regex::escape(name))).is_ok_and(|re| re.is_match(body))
    };
    for offset in uses {
        let Some(f) = around(*offset) else {
            continue;
        };
        if authenticated.contains(&f) {
            continue;
        }
        let own = body(&f);
        if authenticated
            .iter()
            .any(|g| calls(&body(g), f.name) || calls(&own, g.name))
        {
            continue;
        }
        return Some(f.name.to_string());
    }
    None
}

/// A comment that makes the claim: it says post-quantum in words. A name
/// of a post-quantum algorithm ([`MENTIONS_PQC`]) makes it too.
static CLAIMS_PQC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)post[-_ ]?quantum|quantum[-_ ]?(?:safe|resistant|secure|proof)|\bpqc\b")
        .expect("valid pattern")
});

/// Whether the file `rel`, which names a post-quantum algorithm, protects
/// something and has no post-quantum operation.
///
/// - The cryptographic operation has to be code. A page of documentation
///   that says "encryption (RFC ...)" protects nothing.
/// - A post-quantum operation counts wherever it is written, with one
///   exception: in a comment that itself says post-quantum or names a
///   post-quantum algorithm. `# Post-quantum key encapsulation of the data
///   key` above a classical call is the claim, not the operation.
fn is_a_facade(rel: &str, content: &str) -> bool {
    let comments = comments::any_style_for(rel)
        .map(|style| comments::spans(content, style))
        .unwrap_or_default();
    let comment_at = |offset: usize| comments.iter().find(|r| r.contains(&offset));
    if !DOES_CRYPTOGRAPHY
        .find_iter(content)
        .any(|m| comment_at(m.start()).is_none())
    {
        return false;
    }
    !USES_PQC.find_iter(content).any(|m| {
        comment_at(m.start()).is_none_or(|comment| {
            // The claim is looked for on the line of the comment.
            let from = content[..m.start()].rfind('\n').map_or(0, |i| i + 1);
            let to = content[m.end()..]
                .find('\n')
                .map_or(content.len(), |i| m.end() + i);
            let line = &content[from.max(comment.start)..to.min(comment.end).max(m.end())];
            !(CLAIMS_PQC.is_match(line) || MENTIONS_PQC.is_match(line))
        })
    })
}

/// One whole-file finding: rule id and a short description.
pub type FileFinding = (&'static str, String);

/// Evaluate the whole-file rules over the content of the code file `rel`.
pub fn evaluate(rel: &str, content: &str) -> Vec<FileFinding> {
    let mut out = Vec::new();
    if MENTIONS_PQC.is_match(content)
        && DOES_CRYPTOGRAPHY.is_match(content)
        && is_a_facade(rel, content)
    {
        // The description is the evidence of the finding, and so part of
        // its fingerprint: baselines depend on this text.
        out.push((
            "fake-pqc",
            "names a post-quantum algorithm but has no encapsulation, key generation, signing or hybrid-group call".to_string(),
        ));
    }
    let uses = cbc_ctr_uses(rel, content);
    if !uses.is_empty() {
        if authentication(content).next().is_none() {
            out.push((
                "cbc-ctr-without-mac",
                "uses CBC or CTR and no MAC or AEAD appears in this file (confirm authentication)"
                    .to_string(),
            ));
        } else if let Some(name) = unauthenticated_function(rel, content, &uses) {
            out.push((
                "cbc-ctr-without-mac",
                format!(
                    "uses CBC or CTR in {name}() and no MAC or AEAD appears in that function, in one that calls it or in one it calls (confirm authentication)"
                ),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(content: &str) -> Vec<&'static str> {
        ids_in("a.py", content)
    }

    fn ids_in(rel: &str, content: &str) -> Vec<&'static str> {
        evaluate(rel, content)
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    }

    #[test]
    fn fake_pqc_positive() {
        let src = "# Quantum-safe channel using ML-KEM\nkey = os.urandom(32)\ncipher = AES.new(key, AES.MODE_GCM)\n";
        assert_eq!(ids(src), vec!["fake-pqc"]);
    }

    #[test]
    fn fake_pqc_a_comment_that_makes_the_claim_is_not_the_operation() {
        // The comment says encapsulation and the code wraps the key with
        // RSA-OAEP.
        let claim = "\"\"\"Exports are protected with ML-KEM-768.\"\"\"\n\ndef wrap(public_key, data_key):\n    # Post-quantum key encapsulation of the data key.\n    return public_key.encrypt(data_key, oaep)\n";
        assert_eq!(ids(claim), vec!["fake-pqc"]);
        let claim = "// Kyber768 keygen happens before the session starts.\nfunc seal(key, nonce, data []byte) []byte {\n\tblock, _ := aes.NewCipher(key)\n\treturn wrap(block, nonce, data)\n}\n";
        assert_eq!(ids_in("seal.go", claim), vec!["fake-pqc"]);
        // The same comment above the operation it describes.
        let real = "# Post-quantum key encapsulation of the data key (ML-KEM-768).\nct, ss = kem.encap_secret(pk)\nbox = SecretBox(ss)\n";
        assert!(ids(real).is_empty());
        // A comment about something else still counts, as it did: the
        // groups of a TLS configuration may be the hybrid ones.
        let other = "// ML-DSA is for TLS 1.3 only.\n// The preference groups are set by the caller.\nEVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);\n";
        assert!(ids_in("suites.c", other).is_empty());
    }

    #[test]
    fn fake_pqc_the_operation_is_code() {
        // A page of documentation: every line is a comment.
        let page = "//! Features\n//!\n//! * Post-quantum hybrid key exchange with ML-KEM-768.\n//! * ChaCha20-Poly1305 bulk encryption (see the list of suites).\n";
        assert!(ids_in("src/manual/features.rs", page).is_empty());
        // The same text above code that encrypts.
        let code = format!(
            "{page}\npub fn seal(key: &Key, data: &[u8]) -> Vec<u8> {{\n    encrypt(key, data)\n}}\n"
        );
        assert_eq!(ids_in("src/seal.rs", &code), vec!["fake-pqc"]);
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

    fn evidence(rel: &str, content: &str) -> Vec<String> {
        evaluate(rel, content)
            .into_iter()
            .filter(|(id, _)| *id == "cbc-ctr-without-mac")
            .map(|(_, text)| text)
            .collect()
    }

    #[test]
    fn an_aead_in_another_function_does_not_authenticate_cbc() {
        let py = "def seal(key, data):\n    return AESGCM(key).encrypt(nonce, data, None)\n\ndef export(key, data):\n    cipher = AES.new(key, AES.MODE_CBC, iv)\n    return cipher.encrypt(pad(data, 16))\n";
        let found = evidence("app/box.py", py);
        assert_eq!(found.len(), 1);
        assert!(
            found[0].starts_with("uses CBC or CTR in export() "),
            "{found:?}"
        );
        let go = "func Seal(b cipher.Block, p []byte) []byte {\n\tgcm, _ := cipher.NewGCM(b)\n\treturn gcm.Seal(nil, nonce, p, nil)\n}\n\nfunc SealLegacy(b cipher.Block, iv, p []byte) []byte {\n\tout := make([]byte, len(p))\n\tcipher.NewCBCEncrypter(b, iv).CryptBlocks(out, p)\n\treturn out\n}\n";
        assert!(evidence("box/box.go", go)[0].contains("in SealLegacy()"));
        let java = "final class Ciphers {\n    static byte[] seal(SecretKey key, byte[] data) throws Exception {\n        Cipher cipher = Cipher.getInstance(\"AES/GCM/NoPadding\");\n        return cipher.doFinal(data);\n    }\n\n    static byte[] export(SecretKey key, byte[] data) throws Exception {\n        Cipher cipher = Cipher.getInstance(\"DESede/CBC/PKCS5Padding\");\n        return cipher.doFinal(data);\n    }\n}\n";
        assert!(evidence("src/Ciphers.java", java)[0].contains("in export()"));
        // An HMAC of something else, in a function of its own.
        let ts = "export function legacyEncrypt(data: string, key: Buffer, iv: Buffer): string {\n  const cipher = crypto.createCipheriv(\"des-ede3-cbc\", key, iv);\n  return cipher.update(data, \"utf8\", \"hex\") + cipher.final(\"hex\");\n}\n\nexport function signRequest(body: string): string {\n  return crypto.createHmac(\"sha256\", SECRET).update(body).digest(\"hex\");\n}\n";
        assert!(evidence("src/gateway.ts", ts)[0].contains("in legacyEncrypt()"));
    }

    #[test]
    fn a_mac_around_the_function_authenticates_cbc() {
        // In the function itself.
        let own = "def seal(k1, k2, data):\n    ct = AES.new(k1, AES.MODE_CBC, iv).encrypt(pad(data, 16))\n    return ct + hmac.new(k2, iv + ct, hashlib.sha256).digest()\n\ndef other(key):\n    return AESGCM(key)\n";
        assert!(evidence("app/a.py", own).is_empty());
        // In the function that calls it.
        let caller = "def _encrypt(key, data):\n    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(data, 16))\n\ndef seal(k1, k2, data):\n    ct = _encrypt(k1, data)\n    return ct + hmac.new(k2, ct, hashlib.sha256).digest()\n";
        assert!(evidence("app/b.py", caller).is_empty());
        // In a function it calls.
        let callee = "class Box:\n    def encrypt(self, data):\n        ct = AES.new(self.key, AES.MODE_CBC, iv).encrypt(pad(data, 16))\n        return ct + self._tag(ct)\n\n    def _tag(self, ct):\n        return hmac.new(self.mac_key, ct, hashlib.sha256).digest()\n";
        assert!(evidence("app/c.py", callee).is_empty());
        let c = "int seal(EVP_CIPHER_CTX *ctx, const unsigned char *key)\n{\n    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);\n    HMAC(EVP_sha256(), mac_key, 32, out, len, tag, NULL);\n    return 1;\n}\n\nint other(void)\n{\n    return EVP_aes_256_gcm() != NULL;\n}\n";
        assert!(evidence("src/seal.c", c).is_empty());
        // Outside any function the file is all there is to go by.
        let top = "cipher = AES.new(key, AES.MODE_CBC, iv)\n\ndef tag(ct):\n    return hmac.new(mac_key, ct, hashlib.sha256).digest()\n";
        assert!(evidence("app/d.py", top).is_empty());
    }

    #[test]
    fn a_key_derivation_is_not_a_mac() {
        let py = "def encrypt(password, data):\n    key = hashlib.pbkdf2_hmac(\"sha256\", password, salt, 600_000)\n    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(data, 16))\n";
        assert_eq!(
            evidence("app/a.py", py),
            ["uses CBC or CTR and no MAC or AEAD appears in this file (confirm authentication)"]
        );
        let java = "SecretKeyFactory f = SecretKeyFactory.getInstance(\"PBKDF2WithHmacSHA256\");\nCipher c = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");\n";
        assert_eq!(evidence("src/A.java", java).len(), 1);
    }

    #[test]
    fn modes_of_other_ciphers_and_apis() {
        for (rel, line) in [
            (
                "a.c",
                "EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);",
            ),
            (
                "a.c",
                "EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, key, iv);",
            ),
            (
                "a.java",
                "Cipher c = Cipher.getInstance(\"DESede/CBC/PKCS5Padding\");",
            ),
            (
                "a.java",
                "Cipher c = Cipher.getInstance(\"AES/CTR/NoPadding\");",
            ),
            ("a.go", "stream := cipher.NewCTR(block, iv)"),
            ("a.go", "mode := cipher.NewCBCDecrypter(block, iv)"),
            (
                "a.js",
                "const c = crypto.createCipheriv(\"camellia-256-cbc\", key, iv);",
            ),
            (
                "a.js",
                "await crypto.subtle.encrypt({ name: \"AES-CBC\", iv }, key, data);",
            ),
            ("a.cs", "aes.Mode = CipherMode.CBC;"),
            (
                "a.sh",
                "openssl enc -aes-256-cbc -in backup.tar -out backup.enc",
            ),
        ] {
            assert_eq!(evidence(rel, &format!("{line}\n")).len(), 1, "{line}");
        }
        for (rel, line) in [
            // A comment, the definition of a mode, a TLS suite, an AEAD.
            ("a.c", "/* the stream was AES-256-CBC before 2.0 */"),
            ("a.rs", "//! AES-CTR is not offered."),
            ("a.py", "# was: AES.new(key, AES.MODE_CBC, iv)"),
            (
                "a.c",
                "const EVP_CIPHER *EVP_des_cbc(void) { return &des_cbc; }",
            ),
            ("a.js", "const ciphers = \"DES-CBC3-SHA:AES128-SHA\";"),
            (
                "a.java",
                "Cipher c = Cipher.getInstance(\"AES/GCM/NoPadding\");",
            ),
            ("a.c", "CMAC_Init(ctx, key, 16, EVP_aes_128_cbc(), NULL);"),
        ] {
            assert!(evidence(rel, &format!("{line}\n")).is_empty(), "{line}");
        }
    }

    #[test]
    fn gcm_negative() {
        assert!(ids("cipher = AES.new(key, AES.MODE_GCM)\n").is_empty());
    }
}
