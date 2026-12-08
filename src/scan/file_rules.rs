// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Whole-file rules: conditions that only make sense over a full file, such
//! as "names a post-quantum algorithm, does cryptography, but never calls a
//! post-quantum one". They run on code files only (not configuration, not
//! documentation). Comments are told from code by the comment markers of the
//! language (the `comments` module).

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::comments;
use super::enclosing::{self, Function};

static PQC_ALGORITHM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:ml[-_]?kem(?:[-_]?(?:512|768|1024))?",
        r"|kyber(?:[-_]?\d+)?",
        r"|ml[-_]?dsa(?:[-_]?(?:44|65|87))?",
        r"|dilithium(?:[-_]?\d+)?",
        r"|falcon[-_]?(?:512|1024)",
        r"|fn[-_]?dsa(?:[-_]?(?:512|1024))?",
        r"|sphincs(?:\+|[-_]?plus)?",
        r"|slh[-_]?dsa(?:[-_]?(?:(?:sha2|shake)[-_]?)?(?:128|192|256)[sf]?)?",
        r"|hqc[-_]?(?:128|192|256))",
    ))
    .expect("valid pattern")
});

/// Post-quantum libraries, packages, standard provider calls and hybrid groups
/// written as code.
static PQC_LIBRARY_OR_GROUP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:\boqs\b|liboqs|\bOQS_(?:KEM|SIG)_\w+|\bKeyEncapsulation\b",
        r"|\bpqcrypto\b|\bkyber_py\b|\bdilithium_py\b|\bquantcrypt\b",
        r"|crypto/mlkem|\bmlkem\.\w+|circl/(?:kem|sign|hpke)",
        r#"|(?i:\b(?:KEM|KeyPairGenerator|KeyFactory|Signature|KeyGenerator)\.getInstance\s*\(\s*"[^"]*(?:ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA|Kyber|Dilithium|Falcon|FN[-_]?DSA|SPHINCS|HQC))"#,
        r"|\b(?:MLKEM|MLDSA|SLHDSA|Kyber|Dilithium|SPHINCSPlus|Falcon)ParameterSpec\b|\borg\.bouncycastle\.pqc\b",
        r"|\b(?:MLKem|MLDsa|SlhDsa|CompositeMLDsa)(?:Algorithm)?\.(?:GenerateKey|Import\w*|From\w*|MLKem|MLDsa|SlhDsa)",
        r"|\bNamedParameterSpec\.(?:ML_KEM|ML_DSA|SLH_DSA)\w*\b",
        r"|\b(?:ml_kem|ml_dsa|slh_dsa|fips203|fips204|fips205|pqcrypto_\w+|libcrux_ml_kem|libcrux_ml_dsa|pqc_kyber|pqc_dilithium|kyberlib|crystals_dilithium|aws_lc_rs::(?:kem|signature))::\w*",
        r"|\b(?:MlKem(?:512|768|1024)|MlDsa(?:44|65|87)|SlhDsa\w*)::",
        r"|\bPqdsa(?:KeyPair|SigningAlgorithm|VerificationAlgorithm|SigningKey)\b",
        r"|\b(?:signature|SignatureScheme|alg_id)::ML_DSA_(?:44|65|87)\w*\b|\bML_DSA_(?:44|65|87)_(?:SIGNING|VERIFICATION)\b",
        r#"|['"](?:@noble/post-quantum[^'"]*|mlkem|crystals-kyber|crystals-dilithium|liboqs[^'"]*|pqc-kyber|dilithium-crystals|superdilithium)['"]"#,
        r"|(?i:\bsubtle\.(?:generateKey|encapsulate|decapsulate|sign|verify)\s*\([^;\n]*(?:ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA))",
        r"|(?i:\bEVP_PKEY_(?:Q_keygen|CTX_new_from_name|sign_message_init)\s*\([^;\n]*(?:ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA))",
        r"|\bEVP_PKEY_(?:encapsulate|decapsulate)(?:_init)?\s*\(|\bEVP_PKEY_PQDSA\b",
        r"|\bNID_ML(?:DSA(?:44|65|87)|KEM(?:512|768|1024))\b|\bSSL_SIGN_MLDSA(?:44|65|87)\b|\bSSL_GROUP_\w*ML[-_]?KEM\w*\b",
        r"|\bPQCLEAN_\w+\s*\(|\bBCM_(?:mlkem|mldsa)\w*\s*\(",
        r"|\bBotan::(?:ML_KEM|ML_DSA|SLH_DSA|Kyber|Dilithium|SPHINCS)|\bwc_(?:MlKem|MlDsa|Kyber|Dilithium|Falcon)\w*\s*\(",
        r"|\b(?:MLKEM(?:512|768|1024)|MLDSA(?:44|65|87))\.(?:PrivateKey|PublicKey|EncapsulationResult)\b",
        r#"|OpenSSL::PKey\.generate_key\s*\(\s*["'](?:ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA)"#,
        r"|(?i:\bopenssl\s+(?:genpkey|pkeyutl|req)\b[^\n]*(?:ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA|mlkem|mldsa|slhdsa))",
        r"|(?i:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768|SecP256r1Kyber768|mlkem768x25519|sntrup761x25519)",
        r"|\b(?:kx_group|named_?groups|CurvePreferences|ssl_ecdh_curve|SSL_CTX_set1_groups_list|setNamedGroups|ecdhCurve|ecdh_curves|kex_algs|KeyExchanges|KexAlgorithms)\b)",
    ))
    .expect("valid pattern")
});

/// Calls that look like a post-quantum operation when they are not defined in
/// the same file (such as `kem.encap_secret(...)` or `MLDSA65_sign(...)`).
static PQC_EXTERNAL_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:\bkem\.(?P<kem>(?:encap|decap|keygen|key_gen|generate_?key|keypair|key_pair)\w*)\s*\(",
        r"|(?:->|\.)(?P<method>(?:encapsulat\w*|decapsulat\w*|encap_secret|decap_secret))\s*\(",
        r"|\b(?P<prefixed>(?:ml[-_]?kem|kyber|ml[-_]?dsa|dilithium|falcon|fn[-_]?dsa|sphincs|slh[-_]?dsa|hqc)(?:[-_]?\d+)?[._](?:encap\w*|decap\w*|keygen|key_gen|generate_?key\w*|keypair|key_pair|sign\w*|verify\w*))\s*\()",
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
        // Python: pycryptodome, cryptography, PyNaCl, PyJWT, Paramiko.
        r"(?:\bAES\.(?:new|MODE_[A-Z0-9]+|block_size)\b",
        r"|\b(?:AESGCM|AESCCM|AESSIV|AESGCMSIV|AESOCB3|ChaCha20Poly1305|XChaCha20Poly1305|Fernet|MultiFernet|SecretBox|SealedBox)\s*[(:.<]",
        r"|\balgorithms\.(?:AES(?:128|256)?|ChaCha20|TripleDES|Camellia|SM4)\b",
        r"|\b(?:x25519|x448|ed25519|ed448|ec|rsa|dh|dsa|ecdh|ecdsa)\.(?:X25519|X448|Ed25519|Ed448|P256|P384|P521|generate_private_key|generate_parameters|GenerateKey|ECDH|ECDSA|Sign|Verify|Encrypt|Decrypt)\w*",
        r"|\b(?:Ed25519|Ed448|X25519|X448)(?:PrivateKey|PublicKey)\.(?:generate|from_)\w*\s*\(",
        r"|\b(?:SigningKey|PrivateKey)\.(?:generate|from_)\w*\s*\(",
        r"|\bjwt\.(?:encode|decode)\s*\(",
        r"|\bparamiko\.(?:RSAKey|ECDSAKey|Ed25519Key|DSSKey)\.",
        // JavaScript and TypeScript: node:crypto, WebCrypto, jose, jsonwebtoken.
        r"|\b(?:create(?:De)?[Cc]ipher(?:iv)?|createECDH|createDiffieHellman(?:Group)?|createSign|createVerify|publicEncrypt|privateDecrypt|generateKeyPair(?:Sync)?)\s*\(",
        r"|\bcrypto\.(?:sign|verify|diffieHellman)\s*\(",
        r"|\bsubtle\.(?:encrypt|decrypt|sign|verify|deriveKey|deriveBits|generateKey|importKey|wrapKey|unwrapKey)\b",
        r"|\bjwt\.sign\s*\(|\b(?:SignJWT|EncryptJWT|jwtVerify)\s*\(",
        // Go.
        r"|\b(?:aes|des|cipher|chacha20poly1305|chacha20|curve25519|box|secretbox)\.(?:New\w*|Seal\w*|Open\w*|X25519|ScalarMult\w*)\s*\(",
        // Java, Kotlin, Scala and C#.
        r"|\b(?:Cipher|KeyPairGenerator|KeyFactory|KeyAgreement|Signature|KeyGenerator|SecretKeyFactory|SSLContext|KEM)\.getInstance\s*\(",
        r"|\bnew\s+(?:SecretKeySpec|GCMParameterSpec|IvParameterSpec|AesGcm|AesCcm|RSACryptoServiceProvider|ECDiffieHellman\w*|DSACryptoServiceProvider)\b",
        r"|\b(?:Aes|RSA|DSA|ECDsa|ECDiffieHellman|TripleDES)\.Create\s*\(",
        r"|\b(?:ECDsaCng|ECDiffieHellmanCng)\b",
        // C and C++: OpenSSL, libsodium, mbedTLS, GnuTLS, libgcrypt.
        r"|\bEVP_(?:Encrypt|Decrypt|Cipher|Seal|Open|DigestSign|DigestVerify)\w*\s*\(",
        r"|\bEVP_(?:RSA|EC)_gen\s*\(",
        r"|\bEVP_PKEY_(?:CTX_new|Q_keygen|keygen|derive|encrypt|decrypt|sign|verify|encapsulate|decapsulate)\w*\s*\(",
        r"|\bAES_(?:set_(?:en|de)crypt_key|\w*encrypt)\s*\(",
        r"|\b(?:RSA_generate_key\w*|RSA_public_encrypt|RSA_private_decrypt|ECDSA_sign|EC_KEY_new\w*|DH_generate_key)\s*\(",
        r"|\bcrypto_(?:box|secretbox|sign|aead)_\w+\s*\(",
        r"|\b(?:mbedtls_(?:pk|rsa|ecdh|ecdsa|gcm|aes)|gnutls_privkey|gcry_(?:pk|cipher))_\w+\s*\(",
        // Rust.
        r"|\b(?:Aes(?:128|192|256)\w*|ChaCha20Poly1305|XChaCha20Poly1305|XSalsa20Poly1305)::",
        r"|\b(?:RsaPrivateKey|RsaPublicKey|SigningKey|EphemeralSecret|StaticSecret)::\w+",
        r"|\.diffie_hellman\s*\(",
        r"|\b(?:aes_gcm|chacha20poly1305|x25519_dalek|ed25519_dalek)\b|\bring::(?:aead|agreement|signature)\b",
        r"|\b(?:p256|p384|k256)::(?:ecdsa|ecdh)\b|\baws_lc_rs::(?:aead|agreement|signature|rsa)\b|\bopenssl::(?:rsa|pkey|symm|sign)\b",
        // Ruby, PHP, Swift and Dart.
        r"|\bOpenSSL::(?:Cipher|PKey::(?:RSA|EC|DH|DSA))\.(?:new|generate)\b|\bJWT\.encode\s*\(|\bRbNaCl::",
        r"|\bopenssl_(?:encrypt|decrypt|public_encrypt|private_decrypt|pkey_new|sign|verify|seal|open)\s*\(",
        r"|\bsodium_crypto_(?:box|secretbox|aead|sign|kx)\w*\s*\(|\bJWT::encode\s*\(",
        r"|\b(?:Curve25519|P256|P384|P521)\.(?:KeyAgreement|Signing)\b|\b(?:AES\.GCM|ChaChaPoly)\.(?:seal|open)\b",
        r"|\bSecKeyCreate(?:RandomKey|EncryptedData|DecryptedData|Signature|VerifySignature)\s*\(",
        r"|\b(?:X25519|Ed25519)\(\)\.(?:newKeyPair|sharedSecretKey|sign)\b|\bRSA(?:KeyGenerator|Engine)\b",
        // Any language: something called to encrypt or decrypt (no space before
        // `(`, so English prose such as `"to encrypt (also ...)"` does not match).
        r"|\b\w*(?:en|de)crypt\w*\(",
        // Command lines.
        r"|\bopenssl\s+(?:enc|genrsa|genpkey|req|pkeyutl|rsautl|ecparam|dhparam|s_client|s_server|dgst)\b|\bssh-keygen\b)",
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

/// Mentions of post-quantum algorithms in `content`, respecting word and
/// camelCase/digit boundaries (`MlKemEnvelope`, `kyberEncapsulate`,
/// `Falcon512Signer`, `mlkem768_encaps`), while rejecting substrings such as
/// `skyberry`.
fn pqc_mentions(content: &str) -> Vec<Range<usize>> {
    let bytes = content.as_bytes();
    PQC_ALGORITHM
        .find_iter(content)
        .filter(|m| {
            let left_ok = m.start() == 0 || {
                let prev = bytes[m.start() - 1];
                let first = bytes[m.start()];
                !prev.is_ascii_alphanumeric()
                    || ((prev.is_ascii_lowercase() || prev.is_ascii_digit())
                        && first.is_ascii_uppercase())
            };
            let right_ok = m.end() == bytes.len() || {
                let last = bytes[m.end() - 1];
                let next = bytes[m.end()];
                !next.is_ascii_alphanumeric()
                    || (last.is_ascii_lowercase() && next.is_ascii_uppercase())
                    || (last.is_ascii_digit() && !next.is_ascii_digit())
            };
            left_ok && right_ok
        })
        .map(|m| m.range())
        .collect()
}

/// Whether column `col` (0-based) on `line` lies inside a string literal
/// delimited by `"`, `'` or `` ` `` on that line.
fn in_quotes_on_line(line: &str, col: usize) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let quote = bytes[i];
        if !matches!(quote, b'"' | b'\'' | b'`') {
            i += 1;
            continue;
        }
        let open = i + 1;
        let mut close = open;
        while close < bytes.len() && bytes[close] != quote {
            close += if bytes[close] == b'\\' { 2 } else { 1 };
        }
        if close >= bytes.len() {
            i += 1;
            continue;
        }
        if (open..close).contains(&col) {
            return true;
        }
        i = close + 1;
    }
    false
}

/// Whether `mentions` has at least one claim (a mention that is neither a
/// refusal/unsupported notice nor a `TODO`/`FIXME` migration plan).
fn has_pqc_claim(content: &str, mentions: &[Range<usize>], comments: &[Range<usize>]) -> bool {
    static UNSUPPORTED_ERROR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(?:NotImplementedError|UnsupportedOperationException|NotSupportedException|NotImplementedException|ErrUnsupported|ErrNotImplemented|unimplemented!|todo!)\b")
            .expect("valid pattern")
    });
    static SAME_LINE_COMPARISON: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:===?|!==?|\.(?:equals|equalsIgnoreCase)\s*\()").expect("valid pattern")
    });
    static SAME_LINE_REFUSAL_STMT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(?:throw|raise|panic|die|abort)\b|\breturn\s+(?:Err\s*\(|nil\s*,\s*(?:errors\.New|fmt\.Errorf))")
            .expect("valid pattern")
    });
    static REFUSAL_PHRASE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:not\s+(?:yet\s+)?(?:supported|implemented|available|accepted|enabled|allowed|used|offered|ready)|unsupported|unimplemented|unavailable|no\s+longer\s+(?:supported|accepted|used)|do\s+not\s+use|don't\s+use|does\s+not\s+(?:support|use|implement)|cannot\s+(?:use|handle|read|verify|sign)|can't\s+(?:use|handle|read|verify|sign)|disabled|refused|rejected)\b")
            .expect("valid pattern")
    });
    static TODO_PLAN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\b(?:TODO|FIXME)\b").expect("valid pattern"));

    let starts: Vec<usize> = mentions.iter().map(|r| r.start).collect();
    let refused = comments::refusals(content, &starts);
    mentions.iter().any(|r| {
        if refused.iter().any(|span| span.contains(&r.start)) {
            return false;
        }
        let from = content[..r.start].rfind('\n').map_or(0, |i| i + 1);
        let to = content[r.end..]
            .find('\n')
            .map_or(content.len(), |i| r.end + i);
        let line = &content[from..to];
        let col = r.start - from;
        let in_comment = comments.iter().any(|c| c.contains(&r.start));
        let in_quotes = in_quotes_on_line(line, col);
        if (in_comment || in_quotes) && UNSUPPORTED_ERROR.is_match(line) {
            return false;
        }
        if in_quotes && SAME_LINE_COMPARISON.is_match(line) && SAME_LINE_REFUSAL_STMT.is_match(line)
        {
            return false;
        }
        if (in_comment || in_quotes) && REFUSAL_PHRASE.is_match(line) {
            return false;
        }
        let trimmed = line.trim_start();
        !((in_comment || in_quotes || trimmed.starts_with(['*', '"', '\'']))
            && TODO_PLAN.is_match(line))
    })
}

/// Whether `content` executes a real post-quantum operation outside comments
/// (either a known library/group/API or a call not defined in this file).
fn has_pqc_operation(rel: &str, content: &str, comments: &[Range<usize>]) -> bool {
    let in_comment = |offset: usize| comments.iter().any(|c| c.contains(&offset));
    if PQC_LIBRARY_OR_GROUP
        .find_iter(content)
        .any(|m| !in_comment(m.start()))
    {
        return true;
    }
    let mut defined: Option<Vec<(usize, &str)>> = None;
    let starts: Vec<usize> = std::iter::once(0)
        .chain(content.match_indices('\n').map(|(i, _)| i + 1))
        .collect();
    let line_of = |offset: usize| starts.partition_point(|s| *s <= offset);
    for cap in PQC_EXTERNAL_CALL.captures_iter(content) {
        let Some(full) = cap.get(0) else { continue };
        if in_comment(full.start()) {
            continue;
        }
        let Some(name_m) = cap
            .name("kem")
            .or_else(|| cap.name("method"))
            .or_else(|| cap.name("prefixed"))
        else {
            continue;
        };
        let funcs = defined.get_or_insert_with(|| enclosing::defined_functions(rel, content));
        let line_no = line_of(full.start());
        let name = name_m.as_str();
        let short = name.rsplit_once('.').map_or(name, |(_, m)| m);
        let is_local = funcs.iter().any(|(def_line, def_name)| {
            *def_line == line_no
                || def_name.eq_ignore_ascii_case(name)
                || def_name.eq_ignore_ascii_case(short)
        });
        if !is_local {
            return true;
        }
    }
    false
}

/// Whether the file `rel`, which names a post-quantum algorithm, makes a
/// claim, protects something with code and has no post-quantum operation.
fn is_a_facade(rel: &str, content: &str, mentions: &[Range<usize>]) -> bool {
    let comments = comments::any_style_for(rel)
        .map(|style| comments::spans(content, style))
        .unwrap_or_default();
    if !has_pqc_claim(content, mentions, &comments) {
        return false;
    }
    if !DOES_CRYPTOGRAPHY
        .find_iter(content)
        .any(|m| !comments.iter().any(|r| r.contains(&m.start())))
    {
        return false;
    }
    !has_pqc_operation(rel, content, &comments)
}

/// One whole-file finding: rule id and a short description.
pub type FileFinding = (&'static str, String);

/// Evaluate the whole-file rules over the content of the code file `rel`.
pub fn evaluate(rel: &str, content: &str) -> Vec<FileFinding> {
    let mut out = Vec::new();
    let mentions = pqc_mentions(content);
    if !mentions.is_empty()
        && DOES_CRYPTOGRAPHY.is_match(content)
        && is_a_facade(rel, content, &mentions)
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
        // A comment mentioning ML-DSA without any post-quantum operation in
        // code is still reported, whereas setting a hybrid group in code is not.
        let comment_only = "// ML-DSA is for TLS 1.3 only.\n// The preference groups are set by the caller.\nEVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);\n";
        assert_eq!(ids_in("suites.c", comment_only), vec!["fake-pqc"]);
        let hybrid_code = "// ML-DSA is for TLS 1.3 only.\nSSL_CTX_set1_groups_list(ctx, \"X25519MLKEM768:X25519\");\nEVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);\n";
        assert!(ids_in("suites.c", hybrid_code).is_empty());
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
            "Use the wrapping key to encrypt (also known as key wrapping)",
            "h = hashlib.sha256(data).hexdigest()",
            "ALGORITHMS = [\"AES\", \"RSA\", \"ECDH\"]",
            "from fastapi import Depends",
            "rsa = \"vulnerable\"",
        ] {
            assert!(!DOES_CRYPTOGRAPHY.is_match(line), "{line}");
        }
    }

    #[test]
    fn fake_pqc_claims_in_identifiers_strings_and_spellings() {
        // Claims in class/function/constant names and JSON/headers.
        let py = "HEADER = {\"alg\": \"ML-KEM-768\"}\nclass MlKemEnvelope:\n    def wrap(self, key):\n        return rsa.generate_private_key(public_exponent=65537, key_size=3072)\n";
        assert_eq!(ids_in("envelope.py", py), vec!["fake-pqc"]);
        let ts = "export const TOKEN_ALG = \"ML-DSA-65\";\nexport function issue(k: string) { return jwt.sign({}, k, { algorithm: \"ES256\" }); }\n";
        assert_eq!(ids_in("tokens.ts", ts), vec!["fake-pqc"]);
        let cpp = "class Falcon512Signer {\npublic:\n    Falcon512Signer() { key_ = EVP_EC_gen(\"P-256\"); }\n};\n";
        assert_eq!(ids_in("signer.cpp", cpp), vec!["fake-pqc"]);

        // Algorithm spellings and substring rejection.
        let box_code = "key = Ed25519PrivateKey.generate()\n";
        for spelling in [
            "ALG = 'mlkem768'",
            "ALG = 'ML_DSA_65'",
            "ALG = 'Kyber1024'",
            "ALG = 'dilithium3'",
            "ALG = 'SPHINCS+'",
            "ALG = 'SLH_DSA_128s'",
            "ALG = 'Falcon512'",
        ] {
            assert_eq!(
                ids(&format!("{spelling}\n{box_code}")),
                vec!["fake-pqc"],
                "{spelling}"
            );
        }
        assert!(ids(&format!("BRAND = 'skyberry'\n{box_code}")).is_empty());
        assert!(ids(&format!("ALG = 'hqc'\n{box_code}")).is_empty());
    }

    #[test]
    fn fake_pqc_local_definitions_and_classical_verbs_do_not_hide() {
        let go = "const Alg = \"Kyber768\"\nfunc KyberEncapsulate(r *rsa.PublicKey, k []byte) ([]byte, error) {\n\treturn rsa.EncryptOAEP(sha256.New(), rand.Reader, r, k, nil)\n}\n";
        assert_eq!(ids_in("seal.go", go), vec!["fake-pqc"]);
        let rs = "pub const KEM: &str = \"ML-KEM-768\";\npub fn ml_kem_encapsulate(r: &RsaPublicKey, k: &[u8]) -> Vec<u8> {\n    r.encrypt(&mut OsRng, Oaep::new::<Sha256>(), k).unwrap()\n}\n";
        assert_eq!(ids_in("seal.rs", rs), vec!["fake-pqc"]);
        let c = "#define KEM_NAME \"ML-KEM-768\"\nint mlkem768_encaps(EVP_PKEY *r) {\n    return EVP_RSA_gen(3072) != NULL;\n}\n";
        assert_eq!(ids_in("seal.c", c), vec!["fake-pqc"]);
        let py_call = "SCHEME = \"ML-KEM-768\"\nclass Box:\n    def encapsulate(self, k):\n        return AESGCM(k)\n    def send(self, k):\n        return self.encapsulate(k)\n";
        assert_eq!(ids_in("box.py", py_call), vec!["fake-pqc"]);
        // Classical sign() and GenerateKey() do not count as post-quantum.
        let py_sign = "SCHEME = \"dilithium3\"\ndef new_key():\n    return Ed25519PrivateKey.generate()\ndef sign_doc(k, d):\n    return k.sign(d)\n";
        assert_eq!(ids_in("receipts.py", py_sign), vec!["fake-pqc"]);
    }

    #[test]
    fn fake_pqc_refusals_and_todo_plans_are_not_claims() {
        let py = "def unwrap(priv, hdr, wrapped):\n    if hdr.get(\"v\", 2) >= 3:\n        raise NotImplementedError(\"ML-KEM-768 envelopes are not handled here\")\n    return priv.decrypt(wrapped, padding.OAEP(mgf=None, algorithm=None, label=None))\n";
        assert!(ids_in("legacy.py", py).is_empty());
        let java = "class S {\n    byte[] sign(String alg, PrivateKey k, byte[] d) throws Exception {\n        if (alg.equals(\"ML-DSA-65\")) {\n            throw new UnsupportedOperationException(\"not available\");\n        }\n        Signature s = Signature.getInstance(\"SHA256withECDSA\");\n        return s.sign();\n    }\n}\n";
        assert!(ids_in("S.java", java).is_empty());
        let note = "// ML-KEM-768 is not supported in this build.\nEVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);\n";
        assert!(ids_in("seal.c", note).is_empty());
        let todo = "# TODO: migrate from RSA-OAEP to ML-KEM-768.\nreturn priv.decrypt(wrapped, padding.OAEP(mgf=None, algorithm=None, label=None))\n";
        assert!(ids_in("plan.py", todo).is_empty());
    }

    #[test]
    fn fake_pqc_negative_real_pqc_libraries() {
        let cases = [
            (
                "a.py",
                "from pqcrypto.kem.ml_kem_768 import generate_keypair, encrypt\npk, sk = generate_keypair()\n",
            ),
            (
                "a.go",
                "import \"crypto/mlkem\"\nfunc k() (*mlkem.DecapsulationKey768, error) { return mlkem.GenerateKey768() }\n",
            ),
            (
                "A.java",
                "KEM.getInstance(\"ML-KEM\").newEncapsulator(pk).encapsulate();\n",
            ),
            (
                "A.kt",
                "KeyPairGenerator.getInstance(\"ML-DSA\", \"BC\").apply { initialize(MLDSAParameterSpec.ml_dsa_65) }\n",
            ),
            (
                "A.cs",
                "var k = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);\n",
            ),
            (
                "a.rs",
                "use ml_kem::{KemCore, MlKem768};\nlet (dk, ek) = MlKem768::generate(&mut OsRng);\n",
            ),
            (
                "a.rs",
                "use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_65_SIGNING};\nlet k = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, bytes);\n",
            ),
            (
                "a.ts",
                "import { ml_kem768 } from \"@noble/post-quantum/ml-kem.js\";\nconst kp = ml_kem768.keygen();\n",
            ),
            (
                "a.c",
                "EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, \"ML-KEM-768\");\n",
            ),
            (
                "a.c",
                "if (EVP_PKEY_id(pkey) == EVP_PKEY_PQDSA && nid == NID_MLDSA65) { EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey); }\n",
            ),
            ("A.swift", "let k = try MLKEM768.PrivateKey()\n"),
            (
                "a.sh",
                "openssl genpkey -algorithm ML-DSA-65 -out key.pem\n",
            ),
        ];
        for (rel, src) in cases {
            assert!(ids_in(rel, src).is_empty(), "{rel}: {src}");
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
