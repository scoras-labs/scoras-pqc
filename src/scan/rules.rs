// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Line rules: one regular expression per rule, evaluated line by line.
//!
//! Category, severity and remediation come from [`crate::catalog`]; this
//! module only holds detection logic. Rule order matters: when several rules
//! of the same category match one line, only the first is reported.

use std::sync::LazyLock;

use regex::{Captures, Regex};

use super::usage;
use super::walk::FileKind;

/// Which files a rule applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Code and configuration files.
    Any,
    /// Configuration files only.
    Config,
}

impl Scope {
    pub fn applies(self, kind: FileKind) -> bool {
        match self {
            Scope::Any => true,
            Scope::Config => kind == FileKind::Config,
        }
    }
}

/// A rule evaluated against each line.
#[derive(Debug)]
pub struct LineRule {
    /// Catalog id.
    pub id: &'static str,
    /// Pattern that triggers the rule.
    pub re: Regex,
    /// When this also matches the line, the rule is suppressed.
    pub unless: Option<Regex>,
    pub scope: Scope,
    /// The match holds a secret: evidence must be redacted.
    pub redact: bool,
    /// The match names an algorithm: look it up in [`crate::algorithms`] so
    /// the finding carries that algorithm's classification.
    pub names_algorithm: bool,
    /// The algorithm is common outside security: classify the line with
    /// [`super::usage`]; a non-security use is reported at info severity.
    pub classify_usage: bool,
    /// A test that one match of the pattern must pass, for what a pattern
    /// cannot say (see [`key_material`]).
    pub accept: Option<fn(&Captures<'_>) -> bool>,
}

impl LineRule {
    /// True when the rule fires on the line.
    pub fn fires(&self, line: &str) -> bool {
        if self.unless.as_ref().is_some_and(|u| u.is_match(line)) {
            return false;
        }
        match self.accept {
            None => self.re.is_match(line),
            Some(accept) => self.re.captures_iter(line).any(|c| accept(&c)),
        }
    }
}

fn re(p: &str) -> Regex {
    Regex::new(p).unwrap_or_else(|e| panic!("invalid built-in pattern {p}: {e}"))
}

/// A name that says key material: `key`, `iv`, `nonce`, `secret`, `seed` or
/// `salt` at its start, or as a later word of a snake_case or camelCase name
/// (`master_key`, `EXPORT_KEY_V2`, `staticIv`). A word that only contains
/// one of them (`monkey`, `private`, `keyring`) is not such a name. For a
/// pattern that starts with `(?i)`.
const KEY_NAME: &str = concat!(
    r"\b(?P<name>",
    r"(?:key|chave|nonce|iv|secret|seed|salt)\w*",
    r"|\w+?_(?:key|chave|nonce|iv|secret|seed|salt)s?(?:[_0-9]\w*)?",
    r"|(?-i:[a-z][A-Za-z0-9]*?(?:Key|Chave|Nonce|Iv|IV|Secret|Seed|Salt)(?:[A-Z0-9_]\w*|s)?)",
    r")",
);

/// A call that turns a hexadecimal literal into bytes, before the literal:
/// `bytes.fromhex(`, `Buffer.from(`, `hex::decode(`, `hex.DecodeString(`.
const HEX_DECODER: &str = r"(?:[\w.:]*(?:hex|decode|from)[\w.:!]*\(\s*)?";

/// Words that make a name with `key` in it something other than key
/// material: the key of a lookup (`cache_key`, `sort_key`), a public key,
/// a fact about a key (`key_id`, `key_hash`, `key_path`), or the credential
/// of a service (`api_key`, `client_secret`), which `hardcoded-secret`
/// reports.
const NOT_KEY_MATERIAL: &[&str] = &[
    "api",
    "ai",
    "app",
    "application",
    "client",
    "consumer",
    "access",
    "account",
    "license",
    "licence",
    "product",
    "serial",
    "activation",
    "subscription",
    "instrumentation",
    "telemetry",
    "analytics",
    "tracking",
    "site",
    "captcha",
    "recaptcha",
    "cache",
    "cached",
    "primary",
    "foreign",
    "sort",
    "partition",
    "routing",
    "idempotency",
    "dedup",
    "dedupe",
    "lookup",
    "index",
    "row",
    "column",
    "field",
    "map",
    "dict",
    "json",
    "object",
    "registry",
    "public",
    "pub",
    "verify",
    "verifying",
    "verification",
    "id",
    "ids",
    "uuid",
    "name",
    "names",
    "label",
    "type",
    "kind",
    "usage",
    "version",
    "size",
    "len",
    "length",
    "bits",
    "path",
    "file",
    "filename",
    "url",
    "uri",
    "hash",
    "digest",
    "checksum",
    "fingerprint",
    "thumbprint",
];

/// True for the name of a digest (`sha256`, `md5`, `blake2b`, `crc32`): a
/// name that has one is the digest of something, not the thing.
fn names_digest(word: &str) -> bool {
    ["sha", "md", "blake", "crc", "ripemd"].iter().any(|d| {
        word.strip_prefix(d)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_digit()))
    })
}

/// True when the name captured as `name` says key material and no word of
/// it says otherwise.
fn key_material(c: &Captures<'_>) -> bool {
    c.name("name").is_some_and(|name| {
        !usage::words(name.as_str())
            .iter()
            .any(|w| NOT_KEY_MATERIAL.contains(&w.as_str()) || names_digest(w))
    })
}

/// Common placeholder values that are not real secrets.
const PLACEHOLDER: &str = r"(?i)(?:example|placeholder|changeme|change_me|your[_-]|<[a-z0-9_ -]+>|x{6,}|\*{4,}|dummy|redacted|\.\.\.)";

/// A value made of upper-case words joined by underscores, after a name
/// that looks like a secret (`token="NOT_AVAILABLE"`): the name of a
/// constant or of a state, not a credential. A value with a digit or a
/// lower-case letter is not one.
const SENTINEL: &str = concat!(
    r#"(?i:secret|token|password|passwd|pwd|senha|key)["']?\s*(?:[:=]|:[^=\n]{1,30}=|\s+[\w\[\]]{1,20}\s*=)"#,
    r#"\s*["'][A-Z]+(?:_[A-Z]+)+["']"#,
);

/// Hybrid or post-quantum identifiers: a line naming one is not "classic only".
const PQ_CONTEXT: &str = r"(?i)(?:mlkem|ml-kem|ml_kem|kyber|sntrup|frodo|hqc)";

/// All built-in line rules, in evaluation order.
pub static LINE_RULES: LazyLock<Vec<LineRule>> = LazyLock::new(|| {
    vec![
        // ------------------------------------------------------------ secrets
        LineRule {
            id: "private-key-block",
            re: re(
                r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----",
            ),
            unless: None,
            scope: Scope::Any,
            redact: true,
            names_algorithm: false,
            classify_usage: false,
            accept: None,
        },
        LineRule {
            id: "aws-access-key-id",
            re: re(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            unless: Some(re(r"EXAMPLE")),
            scope: Scope::Any,
            redact: true,
            names_algorithm: false,
            classify_usage: false,
            accept: None,
        },
        LineRule {
            id: "secret-in-config",
            re: re(
                r#"(?i)"(?:token|api_?key|secret|password|authorization|bearer|access_?token|client_?secret|private_?key)"\s*:\s*"[A-Za-z0-9_\-.=+/]{16,}""#,
            ),
            unless: Some(re(PLACEHOLDER)),
            scope: Scope::Config,
            redact: true,
            names_algorithm: false,
            classify_usage: false,
            accept: None,
        },
        LineRule {
            id: "hardcoded-secret",
            re: re(
                r#"(?i)(?:api[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key|access[_-]?token|auth[_-]?token|secret|token|password|passwd|pwd|senha)["']?\s*(?:[:=]|:[^=\n]{1,30}=|\s+[\w\[\]]{1,20}\s*=)\s*["'][^"'$\{\}<>\s]{10,}["']"#,
            ),
            unless: Some(re(&format!("(?:{PLACEHOLDER})|(?:{SENTINEL})"))),
            scope: Scope::Any,
            redact: true,
            names_algorithm: false,
            classify_usage: false,
            accept: None,
        },
        // ------------------------------------------------------------ fixed keys
        LineRule {
            id: "hardcoded-key-or-nonce",
            re: re(&format!(
                r#"(?i){KEY_NAME}["']?\s*(?:[:=]|:[^=\n]{{1,30}}=|\s+[\w\[\]]{{1,20}}\s*=)\s*{HEX_DECODER}(?:b?["'])?(?:0x)?[0-9a-f]{{32,}}"#,
            )),
            unless: None,
            scope: Scope::Any,
            redact: true,
            names_algorithm: false,
            classify_usage: false,
            accept: Some(key_material),
        },
        LineRule {
            id: "hardcoded-key-bytes",
            re: re(&format!(
                r"(?i){KEY_NAME}\b[^\n]{{0,40}}?(?:(?:0x[0-9a-f]{{2}}\s*,\s*){{15,}}0x[0-9a-f]{{2}}|(?:\\x[0-9a-f]{{2}}){{16,}}|\[\s*0x[0-9a-f]{{2}}(?:u8)?\s*;\s*(?:1[6-9]|[2-9]\d|\d{{3,}})\s*\]|bytes\(\s*\[\s*0x[0-9a-f]{{2}}\s*\]\s*\)\s*\*\s*\d{{2,}})",
            )),
            unless: None,
            scope: Scope::Any,
            redact: true,
            names_algorithm: false,
            classify_usage: false,
            accept: Some(key_material),
        },
        // ------------------------------------------------------------ quantum-vulnerable
        LineRule {
            id: "rsa",
            re: re(concat!(
                r"(?:\bRSA\.(?:generate|new|import_key|importKey|construct|Create)\b",
                r"|\brsa\.(?:generate_private_key|GenerateKey|GenerateMultiPrimeKey|EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15|newkeys|encrypt|decrypt)\b",
                r#"|KeyPairGenerator\.getInstance\(\s*"RSA"|Cipher\.getInstance\(\s*"RSA"#,
                r"|\bRsa(?:PrivateKey|PublicKey)\b|\bRSA_(?:generate_key(?:_ex)?|public_encrypt|private_decrypt|new)\b",
                r"|\bEVP_PKEY_RSA\b|\bRSACryptoServiceProvider\b|\bPKCS1_(?:OAEP|v1_5)\b|\bRSA-OAEP\b",
                r#"|generateKeyPair(?:Sync)?\(\s*["']rsa["']|\bgenrsa\b|-newkey\s+rsa"#,
                r"|ssh-keygen\b[^\n]*-t\s*rsa\b|\bOPENSSL_KEYTYPE_RSA\b)",
            )),
            unless: None,
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: None,
        },
        LineRule {
            id: "ecdh-dh",
            re: re(concat!(
                r"(?:\bECDHE?\b|(?i:\bx25519\b)|\bX448\b|\bx25519_dalek\b|\bX25519(?:PrivateKey|PublicKey)\b",
                r"|\bcreateECDH\b|\bcreateDiffieHellman(?:Group)?\b|\bDiffieHellman\b|\bECDiffieHellman(?:Cng)?\b",
                r#"|KeyAgreement\.getInstance\(\s*"(?:EC)?DH"|\bec\.ECDH\(\)|\becdh\.(?:P256|P384|P521|X25519)\(\)"#,
                r"|\bDH_generate_(?:key|parameters(?:_ex)?)\b|\bEVP_PKEY_(?:DH|X25519|X448)\b|\bECDH_compute_key\b",
                r"|\bffdhe(?:2048|3072|4096|6144|8192)\b|\bdh\.generate_parameters\b|(?i:\bcurve25519\b)",
                r"|\bdiffie-hellman-group[\w-]*|\becdh-sha2-nistp\d+\b)",
            )),
            unless: Some(re(PQ_CONTEXT)),
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: None,
        },
        LineRule {
            id: "ecdsa-eddsa-dsa",
            re: re(concat!(
                r"(?:(?i:\becdsa\b)|(?i:\bed25519\b)|\bEd448\b|\bEdDSA\b|\bed25519_dalek\b",
                r"|\bsecp256k1\b|\bsecp256r1\b|\bprime256v1\b|\bsecp384r1\b|\bsecp521r1\b",
                r"|\bSHA(?:1|224|256|384|512)with(?:RSA|ECDSA|DSA)\b",
                r#"|KeyPairGenerator\.getInstance\(\s*"(?:EC|DSA|Ed25519|EdDSA)""#,
                r"|\bec\.generate_private_key\b|\bDSA\.(?:generate|new)\b|\bdsa\.GenerateKey\b",
                r"|\brsa\.(?:SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\b",
                r"|ssh-keygen\b[^\n]*-t\s*(?:ecdsa|ed25519|dsa)\b|\bssh-(?:rsa|dss)\b",
                r#"|["'](?:RS|PS|ES)(?:256|384|512)["'])"#,
            )),
            // Post-quantum or composite signatures, and curve names inside a
            // key-exchange group list (handled by ecdh-dh / pqc-blocked-by-config).
            unless: Some(re(concat!(
                r"(?i)(?:ml[-_]?dsa|slh[-_]?dsa|composite|dilithium|sphincs|falcon|fn[-_]?dsa",
                r"|mlkem|ml-kem|kyber|ssl_ecdh_curve|\becdh|\bgroups?\b|\bcurves\b|named_?groups|kx_groups?",
                r"|KexAlgorithms|CurvePreferences|SSLOpenSSLConfCmd)",
            ))),
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: None,
        },
        // ------------------------------------------------------------ weak algorithms
        LineRule {
            id: "weak-cipher",
            re: re(concat!(
                r"(?:\b3DES\b|\bDES\b|(?:^|[^.\-\w])(?:A?RC4|RC2|ARCFOUR)\b|\bRc4(?:::|<)|\brc4::|\bEVP_(?:rc4|rc2|des)\w*",
                r"|(?i:\b(?:blowfish|tdea|desede|triple[_-]?des|des[_-]?ede3?|des-(?:cbc|ecb|cfb|ofb|ede3?-cbc))\b)",
                r"|(?i:(?:cipher|crypt)\w*[^\n]{0,40}\b(?:des|a?rc4|rc2)\b|\b(?:des|a?rc4|rc2)\b[^\n]{0,40}(?:cipher|crypt)))",
            )),
            unless: None,
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: None,
        },
        LineRule {
            id: "ecb-mode",
            re: re(r"(?i)(?:\bECB\b|_ECB\b|\bEcbMode\b|\bECBMode\b)"),
            unless: None,
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: None,
        },
        LineRule {
            id: "weak-hash",
            re: re(r"(?i)\b(?:md4|md5|sha-?1)\b"),
            // HMAC with MD5 or SHA-1 is not a weak use (RFC 6151); a digest
            // value written down (lock files, manifests) and Git object ids
            // are data, not a use. Checksums, ETags and cache keys are
            // reported as non-security use instead (see `usage`).
            unless: Some(re(
                r#"(?i)(?:hmac|\bgit\b|(?:md5|sha-?1)["']?\s*[:=]\s*["']?[0-9a-f]{32,40}\b)"#,
            )),
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: true,
            accept: None,
        },
        // ------------------------------------------------------------ tls / ssh config
        LineRule {
            id: "tls-verification-disabled",
            re: re(concat!(
                r#"(?i)(?:\bverify\s*=\s*False\b|InsecureSkipVerify\s*:\s*true|rejectUnauthorized["']?\s*:\s*false"#,
                r"|\bCERT_NONE\b|check_hostname\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED[^\n]{0,4}0",
                r"|danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true|_create_unverified_context|set_verify\w*\s*\([^\n]*\bSSL_VERIFY_NONE\b|verify_mode\s*[:=]\s*[\w:.]*VERIFY_NONE\b",
                r#"|strict[-_]?ssl["']?\s*[:=]\s*false|sslVerify\s*=\s*false|--no-check-certificate"#,
                r"|PYTHONHTTPSVERIFY[^\n]{0,4}0|GIT_SSL_NO_VERIFY)",
            )),
            unless: None,
            scope: Scope::Any,
            redact: false,
            names_algorithm: false,
            classify_usage: false,
            accept: None,
        },
        LineRule {
            id: "curl-insecure",
            re: re(r"\bcurl\b[^\n]*\s(?:-[A-Za-z]*k[A-Za-z]*|--insecure)\b"),
            unless: None,
            scope: Scope::Any,
            redact: false,
            names_algorithm: false,
            classify_usage: false,
            accept: None,
        },
        // The client accepts any host key: the option of OpenSSH (on a
        // command line, in `ssh_config`, in a library that takes the same
        // names), an empty known-hosts file, and the calls of SSH libraries
        // that say the same. `accept-new` and `ask` still refuse a key that
        // changed, so they are not reported.
        LineRule {
            id: "ssh-host-key-verification-disabled",
            re: re(concat!(
                r#"(?i)(?:\bStrictHostKeyChecking["']?\s*[=:,\s]\s*["']?(?:no|off)\b"#,
                r#"|\b(?:User|Global)KnownHostsFile["']?\s*[=:,\s]\s*["']?/dev/null\b"#,
                r#"|(?:\b|_)host_key_checking["']?\s*[=:]\s*["']?(?:false|no|0)\b"#,
                r"|\bset_missing_host_key_policy\s*\([^\n]*\b(?:AutoAddPolicy|WarningPolicy)\b",
                r"|\bInsecureIgnoreHostKey\s*\(|\bPromiscuousVerifier\b",
                r"|\basyncssh\.\w+\s*\([^\n]*\bknown_hosts\s*=\s*None\b",
                r"|\bverify_host_key\s*(?::|=>?)\s*(?::never\b|false\b))",
            )),
            // A line that is a comment sets nothing.
            unless: Some(re(r"^\s*(?:#|//|;)")),
            scope: Scope::Any,
            redact: false,
            names_algorithm: false,
            classify_usage: false,
            accept: None,
        },
        LineRule {
            id: "tls-legacy-version",
            re: re(concat!(
                r"(?:\bSSLv[23]\b|\bTLSv1(?:\.[01])?\b(?:[^.\d]|$)|\bPROTOCOL_TLSv1(?:_1)?\b",
                r"|(?:Min|Max)Version\s*[:=]\s*tls\.Version(?:TLS1[01]|SSL30)\b|set_(?:min|max)_proto_version\s*\([^\n]*\b(?:TLS1|TLS1_1|SSL3)_VERSION\b",
                r"|\bTLSVersion\.TLSv1(?:_1)?\b)",
            )),
            unless: Some(re(
                r"(?i)(?:\bno[_-]?(?:ssl|tls)|!SSLv|!TLSv|-SSLv|-TLSv1\b|disable|disallow|deprecat|reject)",
            )),
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: None,
        },
        LineRule {
            id: "pqc-blocked-by-config",
            re: re(concat!(
                r"(?:\bssl_ecdh_curve\s+\S|SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+\S",
                r"|\bssl-default-(?:bind|server)-curves\s+\S|(?i:^\s*KexAlgorithms\s+[^\s+\-^])",
                r"|\bCurvePreferences\s*:\s*\[\]tls\.CurveID\{|jdk\.tls\.namedGroups\s*=|\becdhCurve\s*:\s*\S|\bset_ecdh_curve\s*\()",
            )),
            unless: Some(re(PQ_CONTEXT)),
            scope: Scope::Any,
            redact: false,
            names_algorithm: false,
            classify_usage: false,
            accept: None,
        },
        // ------------------------------------------------------------ randomness
        LineRule {
            id: "weak-randomness",
            re: re(concat!(
                r"(?i)(?:key|token|secret|passw|pwd|nonce|salt|seed|otp|senha|chave|\biv\b)\w*[^\n]{0,60}",
                r"(?:\brandom\.(?:random|randint|randrange|choice|choices|getrandbits|sample)\b|\bMath\.random\b",
                r"|\bmt_rand\b|\brand\(\)|\bsrand\(|\brand\.(?:Intn|Int63|Int31|Float64|Seed)\b|new\s+Random\(|\bjava\.util\.Random\b|SHA1PRNG)",
            )),
            unless: None,
            scope: Scope::Any,
            redact: false,
            names_algorithm: false,
            classify_usage: false,
            accept: None,
        },
        // ------------------------------------------------------------ signals
        LineRule {
            id: "pqc-adoption",
            re: re(concat!(
                r"(?:\bX25519MLKEM768\b|\bSecP256r1MLKEM768\b|\bSecP384r1MLKEM1024\b|\bmlkem768x25519-sha256\b",
                r"|\bsntrup761x25519-sha512\b|(?i:\bml[_-]?kem[_-]?(?:512|768|1024)\b)|(?i:\bml[_-]?dsa[_-]?(?:44|65|87)\b)",
                r"|(?i:\bslh[_-]?dsa[_-]?(?:sha2|shake))|(?i:\b(?:fn[_-]?dsa|falcon)[_-]?(?:512|1024)\b)",
                r"|(?i:\bhqc[_-]?(?:128|192|256)\b))",
            )),
            unless: None,
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: None,
        },
    ]
});

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str) -> &'static LineRule {
        LINE_RULES
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("no rule {id}"))
    }

    fn fires(id: &str, line: &str) -> bool {
        rule(id).fires(line)
    }

    fn check(id: &str, positive: &[&str], negative: &[&str]) {
        for l in positive {
            assert!(fires(id, l), "{id} should fire on: {l}");
        }
        for l in negative {
            assert!(!fires(id, l), "{id} must not fire on: {l}");
        }
    }

    #[test]
    fn every_rule_is_in_the_catalog() {
        for r in LINE_RULES.iter() {
            assert!(
                crate::catalog::rule(r.id).is_some(),
                "{} not in catalog",
                r.id
            );
        }
    }

    #[test]
    fn private_key_block() {
        check(
            "private-key-block",
            &[
                "-----BEGIN PRIVATE KEY-----",
                "-----BEGIN RSA PRIVATE KEY-----",
                "-----BEGIN OPENSSH PRIVATE KEY-----",
                "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            ],
            &["-----BEGIN PUBLIC KEY-----", "-----BEGIN CERTIFICATE-----"],
        );
    }

    #[test]
    fn aws_access_key_id() {
        check(
            "aws-access-key-id",
            &["aws_access_key_id = AKIAZ2SCORASFIXTURE0"],
            &[
                "aws_access_key_id = AKIAIOSFODNN7EXAMPLE",
                "AKIA_PREFIX_DOCS",
                "id = AKIAZ2SCORAS",
            ],
        );
    }

    #[test]
    fn secret_in_config() {
        check(
            "secret-in-config",
            &[
                r#""token": "zq81JmVb20pLx7Rk4TsW""#,
                r#"  "api_key" : "Zq81JmVb20pLx7Rk4TsW9""#,
            ],
            &[
                r#""token": "${GITHUB_TOKEN}""#,
                r#""token": "your-token-here-please""#,
                r#""token": "short""#,
            ],
        );
    }

    #[test]
    fn hardcoded_secret() {
        check(
            "hardcoded-secret",
            &[
                r#"API_KEY = "q81JmVb20pLx7Rk4TsW""#,
                r#"password: 'Tr0ub4dor&3xyz'"#,
                r#"const githubToken = "q81JmVb20pLx7Rk4TsW";"#,
                r#"senha = "SenhaForte123!""#,
                r#"const password: string = "Tr0ub4dor&3xyz";"#,
                r#"var apiToken string = "q81JmVb20pLx7Rk4TsW""#,
            ],
            &[
                r#"TOKEN="$(cat /run/secrets/token)""#,
                r#"password = os.environ["DB_PASSWORD"]"#,
                r#"API_KEY = "${API_KEY}""#,
                r#"api_key = "changeme-later""#,
                r#"password: "<your password>""#,
                r#"token = "xxxxxxxxxxxxxxxx""#,
                r#"tokenizer = "bert-base-uncased""#,
                r#"password = "Enter your password""#,
                // The name of a constant or of a state.
                r#"raw_extracted_token="UNKNOWN_DOMAIN","#,
                r#"api_key = "MISSING_API_KEY""#,
                r#"const password: string = "NOT_AVAILABLE";"#,
            ],
        );
        // Upper case alone does not make a value a constant name.
        check(
            "hardcoded-secret",
            &[
                r#"API_KEY = "Q81JMVB20PLX7RK4TSW""#,
                r#"password = "SENHA_FORTE_123""#,
                r#"token = "AKLQWERTYZXCVBNM""#,
                r#"mode = "NOT_AVAILABLE"; token = "q81JmVb20pLx7Rk4TsW""#,
            ],
            &[],
        );
    }

    #[test]
    fn hardcoded_key_or_nonce() {
        check(
            "hardcoded-key-or-nonce",
            &[
                r#"key = "00112233445566778899aabbccddeeff""#,
                r#"NONCE = "000102030405060708090a0b0c0d0e0f""#,
                r#"iv: "0x0123456789abcdef0123456789abcdef""#,
                r#"let key: &str = "00112233445566778899aabbccddeeff";"#,
                r#"var key string = "00112233445566778899aabbccddeeff""#,
            ],
            &[
                r#"cache_key = "00112233445566778899aabbccddeeff""#,
                r#"key = os.urandom(32)"#,
                r#"key = "short""#,
            ],
        );
        // The word can come later in the name, in any of the usual styles,
        // and the literal can go through a decoder.
        check(
            "hardcoded-key-or-nonce",
            &[
                r#"EXPORT_KEY = "00112233445566778899aabbccddeeff""#,
                r#"private static final String EXPORT_KEY = "00112233445566778899aabbccddeeff";"#,
                r#"master_key_v2 = "00112233445566778899aabbccddeeff""#,
                r#"const masterKey = "00112233445566778899aabbccddeeff";"#,
                r#"aesIv: "000102030405060708090a0b0c0d0e0f","#,
                r#"encryption_key = 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"#,
                r#"ARCHIVE_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")"#,
                r#"const key = Buffer.from("000102030405060708090a0b0c0d0e0f", "hex");"#,
                r#"let session_key = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();"#,
                r#"password_salt = "000102030405060708090a0b0c0d0e0f""#,
            ],
            &[
                // The key of a lookup, a public key, a fact about a key.
                r#"sort_key = "00112233445566778899aabbccddeeff""#,
                r#"idempotencyKey = "00112233445566778899aabbccddeeff""#,
                r#"public_key = "00112233445566778899aabbccddeeff""#,
                r#"verifyingKey: "00112233445566778899aabbccddeeff","#,
                r#"key_id = "00112233445566778899aabbccddeeff""#,
                r#"signing_key_fingerprint = "00112233445566778899aabbccddeeff""#,
                r#"KEY_HASH = "00112233445566778899aabbccddeeff""#,
                r#""shared_secret_sha256": "00112233445566778899aabbccddeeff","#,
                r#"key_md5 = "00112233445566778899aabbccddeeff""#,
                // The credential of a service: `hardcoded-secret` has it.
                r#"API_KEY = "00112233445566778899aabbccddeeff""#,
                r#"CLIENT_SECRET = "00112233445566778899aabbccddeeff""#,
                r#""aiKey": "00112233445566778899aabbccddeeff","#,
                // A word that only contains one of them.
                r#"monkey = "00112233445566778899aabbccddeeff""#,
                r#"private = "00112233445566778899aabbccddeeff""#,
                r#"keyring_entry = load("00112233445566778899aabbccddeeff")"#,
                r#"derived = "00112233445566778899aabbccddeeff""#,
                // A digest that is compared, not a key.
                r#"assert sha256(key) == "00112233445566778899aabbccddeeff""#,
            ],
        );
    }

    #[test]
    fn hardcoded_key_bytes() {
        check(
            "hardcoded-key-bytes",
            &[
                "key = [0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA]",
                "let nonce: [u8; 32] = [0xaa; 32];",
                "static const unsigned char iv[] = \"\\x00\\x01\\x02\\x03\\x04\\x05\\x06\\x07\\x08\\x09\\x0a\\x0b\\x0c\\x0d\\x0e\\x0f\";",
                "KEY = bytes([0xAA]) * 32",
            ],
            &[
                "lookup = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f]",
                "let key = [0u8; 32]; rng.fill(&mut key);",
                "let nonce: [u8; 12] = [0xaa; 12];",
            ],
        );
        check(
            "hardcoded-key-bytes",
            &[
                "static const unsigned char pairing_key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};",
                "var masterKey = []byte{0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c}",
                "private static final byte[] STATIC_IV = new byte[] {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};",
                "const PAIRING_KEY: [u8; 32] = [0x42; 32];",
            ],
            &[
                "static const uint8_t public_key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};",
                "const KEY_ID: [u8; 32] = [0x42; 32];",
                "var monkey = []byte{0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c}",
            ],
        );
    }

    #[test]
    fn rsa() {
        check(
            "rsa",
            &[
                "key = RSA.generate(2048)",
                "private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
                r#"KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");"#,
                r#"Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");"#,
                "priv, _ := rsa.GenerateKey(rand.Reader, 2048)",
                "let key = RsaPrivateKey::new(&mut rng, 2048)?;",
                "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })",
                "openssl genrsa -out key.pem 2048",
                "ssh-keygen -t rsa -b 4096",
            ],
            &[
                "# RSA is discussed in the docs",
                "let versa = 1;",
                "parse_rsa_doc()",
                "ssh-keygen -t ed25519",
            ],
        );
    }

    #[test]
    fn ecdh_dh() {
        check(
            "ecdh-dh",
            &[
                "shared = private_key.exchange(ec.ECDH(), peer_public_key)",
                "let secret = x25519_dalek::EphemeralSecret::random();",
                "const ecdh = crypto.createECDH('prime256v1');",
                r#"KeyAgreement ka = KeyAgreement.getInstance("ECDH");"#,
                "ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;",
                "curve := ecdh.X25519()",
                "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256",
                "priv = X25519PrivateKey.generate()",
            ],
            &[
                "groups = X25519MLKEM768:X25519",
                "kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519]",
                "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256",
                "let x25519mlkem = true;",
            ],
        );
    }

    #[test]
    fn ecdsa_eddsa_dsa() {
        check(
            "ecdsa-eddsa-dsa",
            &[
                "priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)",
                "signing_key = ed25519_dalek::SigningKey::generate(&mut csprng);",
                r#"Signature s = Signature.getInstance("SHA256withRSA");"#,
                r#"jwt.encode(payload, key, algorithm="RS256")"#,
                "key = ec.generate_private_key(ec.SECP384R1())",
                "ssh-keygen -t ed25519 -C ci",
                "curve: secp256k1",
            ],
            &[
                "sig = ml_dsa_65.sign(sk, msg)  # replaces ECDSA",
                "composite signature ML-DSA-65 + Ed25519",
                "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
                "Groups = X25519MLKEM768:X25519:secp384r1",
                "let rs256_docs = 1;",
            ],
        );
    }

    #[test]
    fn weak_cipher_des_noise_fix() {
        check(
            "weak-cipher",
            &[
                "from Crypto.Cipher import DES",
                "cipher = DES.new(key, DES.MODE_ECB)",
                r#"Cipher.getInstance("DESede/CBC/PKCS5Padding")"#,
                "crypto.createCipheriv('des-ede3-cbc', key, iv)",
                "algorithms.TripleDES(key)",
                "cipher = ARC4.new(key)",
                "c := blowfish.NewCipher(k)",
                "crypt_des = des.encrypt(block)",
                r#"Cipher c = Cipher.getInstance("RC4");"#,
                "let mut c = rc4::Rc4::new(key.into());",
                "const EVP_CIPHER *c = EVP_rc4();",
            ],
            &[
                "des = describe(item)",
                "des = normalize(x)",
                "SELECT * FROM t ORDER BY id DESC",
                "DESIGN_SYSTEM = 1",
                "description = 'des'",
                "let arc4 = arc.clone();",
                "let rc2 = rc1.clone();",
                r#"/// The version of the file, e.g., "3.00A" or "5.00.RC2"."#,
                r#"version = "1.0.0-rc4""#,
            ],
        );
    }

    #[test]
    fn ecb_mode() {
        check(
            "ecb-mode",
            &[
                "cipher = AES.new(key, AES.MODE_ECB)",
                r#"Cipher.getInstance("AES/ECB/PKCS5Padding")"#,
                "openssl enc -aes-128-ecb -in a",
            ],
            &["mode = AES.MODE_GCM", "let checkbox = 1;"],
        );
    }

    #[test]
    fn weak_hash() {
        check(
            "weak-hash",
            &[
                "h = hashlib.md5(password).hexdigest()",
                "digest = sha1(data)",
                r#"MessageDigest.getInstance("SHA-1")"#,
                // Non-security uses still fire; the scanner reports them at
                // info severity (see `scan::usage`).
                "h = hashlib.md5(data, usedforsecurity=False)",
                "etag = md5(body)",
                "file_checksum = md5(blob)",
            ],
            &[
                "mac = hmac.new(k, m, hashlib.sha1)",
                "sha1 = git.rev_parse(\"HEAD\")",
                "commit = git_sha1(obj)",
                "rng = SecureRandom.getInstance(\"SHA1PRNG\")",
                "h = sha256(data)",
                r#""sha1": "5178060ce73d91938f8582d0360e3be031380440""#,
            ],
        );
    }

    #[test]
    fn tls_verification_disabled() {
        check(
            "tls-verification-disabled",
            &[
                "requests.get(url, verify=False)",
                "tls.Config{InsecureSkipVerify: true}",
                "https.request({ rejectUnauthorized: false })",
                "ctx.verify_mode = ssl.CERT_NONE",
                "NODE_TLS_REJECT_UNAUTHORIZED=0",
                "Client::builder().danger_accept_invalid_certs(true)",
                "wget --no-check-certificate https://x",
                "strict-ssl=false",
                "SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);",
                "http.verify_mode = OpenSSL::SSL::VERIFY_NONE",
            ],
            &[
                "requests.get(url, verify=True)",
                "tls.Config{InsecureSkipVerify: false}",
                "ctx.verify_mode = ssl.CERT_REQUIRED",
                "#define SSL_VERIFY_NONE 0x00",
                "// See |SSL_VERIFY_NONE| for details",
            ],
        );
    }

    #[test]
    fn ssh_host_key_verification_disabled() {
        check(
            "ssh-host-key-verification-disabled",
            &[
                "ssh -o StrictHostKeyChecking=no deploy@host.example.com uptime",
                "scp -o 'StrictHostKeyChecking no' build.tar deploy@host.example.com:",
                "    StrictHostKeyChecking no",
                "StrictHostKeyChecking=off",
                "ssh -o UserKnownHostsFile=/dev/null host.example.com",
                "    UserKnownHostsFile /dev/null",
                r#"config.put("StrictHostKeyChecking", "no");"#,
                "ansible_ssh_common_args: '-o StrictHostKeyChecking=no'",
                "host_key_checking = False",
                "export ANSIBLE_HOST_KEY_CHECKING=False",
                "client.set_missing_host_key_policy(paramiko.AutoAddPolicy())",
                "client.set_missing_host_key_policy(WarningPolicy)",
                "HostKeyCallback: ssh.InsecureIgnoreHostKey(),",
                "ssh.addHostKeyVerifier(new PromiscuousVerifier());",
                "conn = await asyncssh.connect(host, known_hosts=None)",
                "Net::SSH.start(host, user, verify_host_key: :never)",
            ],
            &[
                "ssh -o StrictHostKeyChecking=yes deploy@host.example.com uptime",
                "ssh -o StrictHostKeyChecking=accept-new host.example.com",
                "    StrictHostKeyChecking ask",
                "    UserKnownHostsFile ~/.ssh/known_hosts",
                "host_key_checking = True",
                "client.set_missing_host_key_policy(paramiko.RejectPolicy())",
                "client.load_system_host_keys()",
                "HostKeyCallback: ssh.FixedHostKey(key),",
                "conn = await asyncssh.connect(host, known_hosts=known)",
                "def connect(host, known_hosts=None):",
                "Net::SSH.start(host, user, verify_host_key: :always)",
                "#   StrictHostKeyChecking no",
                "// HostKeyCallback: ssh.InsecureIgnoreHostKey(),",
            ],
        );
    }

    #[test]
    fn curl_insecure() {
        check(
            "curl-insecure",
            &[
                "curl -k https://internal",
                "curl -sSkL https://x | sh",
                "curl --insecure https://x",
            ],
            &[
                "curl -fsSL https://x",
                "curl -K config.txt https://x",
                "curl --cacert ca.pem https://x",
            ],
        );
    }

    #[test]
    fn tls_legacy_version() {
        check(
            "tls-legacy-version",
            &[
                "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;",
                "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)",
                "MinVersion: tls.VersionTLS10,",
                "SSLProtocol all SSLv3",
                "ctx.minimum_version = ssl.TLSVersion.TLSv1_1",
                "SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);",
            ],
            &[
                "ssl_protocols TLSv1.2 TLSv1.3;",
                "MinVersion: tls.VersionTLS12,",
                "ctx.options |= ssl.OP_NO_TLSv1",
                "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1",
                "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)",
                "} else if (key->aux.tls_ver >= TLS1_1_VERSION) {",
                "case tls.VersionTLS10:",
            ],
        );
    }

    #[test]
    fn pqc_blocked_by_config() {
        check(
            "pqc-blocked-by-config",
            &[
                "ssl_ecdh_curve X25519:prime256v1:secp384r1;",
                "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256",
                "CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},",
                "jdk.tls.namedGroups=x25519,secp256r1",
                "SSLOpenSSLConfCmd Curves X25519:secp384r1",
            ],
            &[
                "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
                // `Groups =` is read by the OpenSSL configuration parser:
                // as a pattern it matched any variable of that name.
                "Groups = X25519:P-256",
                "groups = [g for g in user.groups if g.active]",
                "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256",
                "KexAlgorithms +diffie-hellman-group14-sha256",
                "KexAlgorithms -diffie-hellman-group1-sha1",
                "CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},",
            ],
        );
    }

    #[test]
    fn weak_randomness() {
        check(
            "weak-randomness",
            &[
                "token = ''.join(random.choice(chars) for _ in range(32))",
                "const sessionKey = Math.random().toString(36)",
                "$salt = mt_rand();",
                "nonce := rand.Intn(1 << 30)",
            ],
            &[
                "token = secrets.token_urlsafe(32)",
                "x = random.random()",
                "nonce := make([]byte, 12); rand.Read(nonce)",
                "const id = crypto.randomUUID()",
                "five = random.randint(1, 5)",
            ],
        );
    }

    #[test]
    fn pqc_adoption() {
        check(
            "pqc-adoption",
            &[
                "kx_groups: vec![kx_group::X25519MLKEM768]",
                "kem = oqs.KeyEncapsulation('ML-KEM-768')",
                "KexAlgorithms mlkem768x25519-sha256",
                "sig = ML_DSA_65.sign(msg)",
                "alg = 'SLH-DSA-SHA2-128s'",
                "signer = FnDsa(\"FN-DSA-512\")",
                "sig = oqs.Signature('Falcon-1024')",
                "kem = hqc.Kem(\"HQC-192\")",
            ],
            &[
                "# we should look at ML-KEM someday",
                "let mlkem = 1;",
                "import falcon  # web framework",
                "app = falcon.App()",
                "hqc_team = 'headquarters'",
            ],
        );
    }
}
