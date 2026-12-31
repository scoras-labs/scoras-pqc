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
    /// cannot say (see [`key_material`]). It is given the match and the
    /// text the match is in, for what comes before it.
    pub accept: Option<fn(&Captures<'_>, &str) -> bool>,
    /// A cheap pattern that every line the rule fires on matches, for a
    /// rule whose own pattern is too large to run on every line.
    pub gate: Option<Regex>,
}

/// Groups that capture the value of a secret, in the rules that find one
/// after other text of the line (a default value, a password in a URL).
const VALUE_GROUPS: &[&str] = &[
    "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
    "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28",
    "v29", "v30", "v31", "pw",
];

impl LineRule {
    /// Where the secret that the pattern matches is, for redaction: the
    /// match, or the value alone when the pattern captures it. For a value,
    /// the range is empty: everything from its start on is hidden, and an
    /// `=` or a `:` inside the value cannot move the cut into it.
    pub fn secret_span(&self, line: &str) -> Option<(usize, usize)> {
        let c = self.re.captures(line)?;
        match VALUE_GROUPS.iter().find_map(|g| c.name(g)) {
            Some(v) => Some((v.start(), v.start())),
            // `from` leaves out what the pattern reads before the name.
            None => c.name("from").or(c.get(0)).map(|m| (m.start(), m.end())),
        }
    }

    /// Where the secret is when the rule fires on a value that starts on
    /// `line` and goes on over the next lines (`value` is
    /// [`Continued::text`]): an offset past the end of the line when the
    /// secret is on a later one. The match itself starts on the line: one
    /// that starts on a later line belongs to that line.
    pub fn fires_over(&self, line: &str, value: &str) -> Option<usize> {
        if self.gate.as_ref().is_some_and(|g| !g.is_match(value)) {
            return None;
        }
        if self.unless.as_ref().is_some_and(|u| u.is_match(value)) {
            return None;
        }
        self.re
            .captures_iter(value)
            .filter(|c| self.accept.is_none_or(|accept| accept(c, value)))
            .find(|c| c.get(0).is_some_and(|m| m.start() < line.len()))
            .and_then(|c| {
                // What to hide starts at the value when the pattern
                // captures one, which can be on a later line.
                VALUE_GROUPS
                    .iter()
                    .find_map(|g| c.name(g))
                    .or(c.name("from"))
                    .or(c.get(0))
                    .map(|m| m.start())
            })
    }

    /// True when the rule fires on the line.
    pub fn fires(&self, line: &str) -> bool {
        if self.gate.as_ref().is_some_and(|g| !g.is_match(line)) {
            return false;
        }
        let found = match self.accept {
            None => self.re.is_match(line),
            Some(accept) => self.re.captures_iter(line).any(|c| accept(&c, line)),
        };
        // The exception is looked for last: the pattern is on few lines,
        // and the exception would be searched for on every one.
        found && !self.unless.as_ref().is_some_and(|u| u.is_match(line))
    }
}

fn re(p: &str) -> Regex {
    Regex::new(p).unwrap_or_else(|e| panic!("invalid built-in pattern {p}: {e}"))
}

/// A name that says key material: `key`, `iv`, `nonce`, `secret`, `seed` or
/// `salt` at its start, or as a later word of a snake_case, camelCase or
/// PascalCase name (`master_key`, `EXPORT_KEY_V2`, `staticIv`,
/// `SigningKey`). A word that only contains one of them (`monkey`,
/// `private`, `keyring`, `NATIVE`) is not such a name: in a name that starts
/// with a capital, the word has a lower-case letter or a digit before it.
/// For a pattern that starts with `(?i)`.
const KEY_NAME: &str = concat!(
    r"\b(?P<name>",
    r"(?:key|chave|nonce|iv|secret|seed|salt)\w*",
    r"|\w+?_(?:key|chave|nonce|iv|secret|seed|salt)s?(?:[_0-9]\w*)?",
    r"|(?-i:(?:[a-z][A-Za-z0-9]*?|[A-Z][A-Za-z0-9]*?[a-z0-9])(?:Key|Chave|Nonce|Iv|IV|Secret|Seed|Salt)(?:[A-Z0-9_]\w*|s)?)",
    r")",
);

/// A generator that is not cryptographic by its name alone, wherever the
/// name stands: the default generators of the JVM languages and of C#
/// (`ThreadLocalRandom`, Kotlin's and Scala's `Random.nextInt`,
/// `Random.Shared`), a helper built on them (`RandomStringUtils`), the
/// fast generators of Rust (`SmallRng`, `fastrand::`) and any generator
/// seeded with a number (`StdRng::seed_from_u64(now)`).
const NON_CRYPTO_RNG_NAME: &str = concat!(
    r"(?-i:\bThreadLocalRandom\b|\bSplittableRandom\b|\bRandomStringUtils\b",
    r"|\bRandom\.(?:next[A-Z]\w*|Next\w*|alphanumeric|Shared|Default|new\.rand|rand)\b",
    r"|\bSmallRng\b|Rng::seed_from_u64\b|\bfastrand::)",
);

/// Plain words, one of which is on every line that [`NON_CRYPTO_RNG`]
/// matches: the gate of `weak-randomness`, and the first look at a file.
const NON_CRYPTO_RNG_GATE: &str = "(?i)rand|rng|str_shuffle|uniqid|lcg_value";

/// [`NON_CRYPTO_RNG_GATE`], for the whole of a file.
pub(crate) static NON_CRYPTO_RNG_HINT: LazyLock<Regex> = LazyLock::new(|| re(NON_CRYPTO_RNG_GATE));

/// A call to a generator that is not cryptographic. For a pattern that
/// starts with `(?i)`.
const NON_CRYPTO_RNG: &str = concat!(
    r"(?:\brandom\.(?:random|randint|randrange|choice|choices|getrandbits|sample)\b|\bMath\.random\b",
    r"|\bmt_rand\b|\brand\(\)|\bsrand\(|\brand\.(?:Intn|Int63|Int31|Float64|Seed)\b|new\s+Random\(|\bjava\.util\.Random\b|SHA1PRNG",
    // A generator made with no `new` (Dart, Kotlin, Scala, Python's
    // `random.Random()`), the 48-bit generators of C, and `rand` with the
    // range it draws in (Ruby, PHP).
    r"|(?-i:\bRandom\(\s*\d*\s*\)|\b[dlm]rand48\(|\bsrand48\(",
    r"|\brand\(\s*(?-u:[\w$.]+)(?:\(\))?\s*(?:,\s*(?-u:[\w$.]+)\s*)?\)",
    // PHP: what is shuffled or named by the general-purpose generator or
    // by the clock.
    r"|\b(?:str_shuffle|uniqid|lcg_value|array_rand)\()",
    r"|{NAME})",
);

/// The calls of [`NON_CRYPTO_RNG`], wherever they are on a line.
pub(crate) static NON_CRYPTO_RNG_CALL: LazyLock<Regex> =
    LazyLock::new(|| re(&format!("(?i){}", non_crypto_rng())));

/// [`NON_CRYPTO_RNG`] with the names of [`NON_CRYPTO_RNG_NAME`] in it.
fn non_crypto_rng() -> String {
    NON_CRYPTO_RNG.replace("{NAME}", NON_CRYPTO_RNG_NAME)
}

/// True when what [`NON_CRYPTO_RNG_CALL`] matched is a generator by its
/// name, with no call needed after it (`ThreadLocalRandom.current()`,
/// `SmallRng::from_entropy()`).
pub(crate) fn names_a_generator(matched: &str) -> bool {
    static NAME: LazyLock<Regex> = LazyLock::new(|| re(NON_CRYPTO_RNG_NAME));
    NAME.is_match(matched)
}

/// The declaration of a function or of a constant of a C API, in the
/// library itself or in a binding to it, which is not a use of it: the
/// function in Rust or Python (`pub fn ECDH_compute_key(`,
/// `def crypto_box_keypair(`), the constant and the name of the symbol in
/// Rust, a macro of that name in C, and a prototype in C, where the first
/// parameter has a type (`int ECDSA_sign(int type, const uint8_t *digest,`).
const API_DECLARATION: &str = concat!(
    r"(?-i:\b(?:fn|def)\s+(?:EC_KEY_|ECDSA_|ECDH_|DH_|EVP_EC_gen|crypto_(?:sign|box|kx|scalarmult))",
    r"|\bconst\s+(?:EVP_PKEY_|RSA_PKCS1_)\w+\s*:|#\[link_name\b",
    r"|#\s*define\s+_?(?:ECDSA_(?:do_)?(?:sign|verify)(?:_ex)?|EC_KEY_(?:new_by_curve_name|generate_key)|(?:EC)?DH_compute_key)\b",
    r"|\b(?:ECDSA_\w+|EC_KEY_\w+|(?i:dh_compute_key)|EVP_EC_gen)\s*\(\s*(?:const|int|unsigned|void|uint8_t|EC_KEY|DH|BIGNUM)\b)",
);

/// Plain words, one of which is on every line that the first pattern of
/// `rsa` matches. The three rules of the classic public-key algorithms ran
/// their patterns on every line; with a gate each one runs only where its
/// algorithm can be named.
const RSA_GATE: &str = "(?i)rsa|pkcs1|oaep|public_?(?:en|de)crypt|private_?(?:en|de)crypt";

/// The same for the first pattern of `ecdh-dh`.
const KEY_AGREEMENT_GATE: &str =
    "(?i)dh|25519|x448|diffie|keyagreement|curvep|crypto_box|crypto_kx|crypto_scalarmult";

/// The same for the first pattern of `ecdsa-eddsa-dsa`.
const SIGNATURE_GATE: &str = concat!(
    "(?i:dsa|ed25519|ed448|rsa|pkcs1|secp|prime256)|ssh-|KeyPairGenerator|generate_private_key",
    "|Pss::|[RPE]S(?:256|384|512)|Signing|kSecAttrKeyType|KEYTYPE_|crypto_sign|EVP_|EC_KEY_",
);

/// False for a version that the line compares with another value, which
/// sets nothing: `if (negotiated == SslProtocols.Tls)`,
/// `version === "TLSv1"`, `if version in (ssl.TLSVersion.TLSv1, ...)`.
fn not_compared(c: &Captures<'_>, line: &str) -> bool {
    static OPERATOR: LazyLock<Regex> = LazyLock::new(|| {
        re(r#"(?:[=!]==?|\.(?:equals|Equals|equalsIgnoreCase|eql\?)\s*\(|\bcase)\s*[\w.:]*["']?$"#)
    });
    // One of the values of a membership test, and not of a loop over them.
    static MEMBER: LazyLock<Regex> =
        LazyLock::new(|| re(r#"\b(?:not\s+)?in\s*[(\[{][^)\]}]*\s*[\w.:]*["']?$"#));
    static LOOP: LazyLock<Regex> = LazyLock::new(|| re(r"\bfor\s+[\w, ]+\s+in\s*[(\[{][^)\]}]*$"));
    static AFTER: LazyLock<Regex> = LazyLock::new(|| re(r#"^["']?\s*(?:[=!]==?)"#));
    c.get(0).is_none_or(|m| {
        let before = &line[..m.start()];
        !(OPERATOR.is_match(before)
            || (MEMBER.is_match(before) && !LOOP.is_match(before))
            || AFTER.is_match(&line[m.end()..]))
    })
}

/// False for the curve of a key agreement where the name goes on to say a
/// signature: `Curve25519.Signing.PrivateKey()`.
fn not_a_signing_key(c: &Captures<'_>, line: &str) -> bool {
    c.get(0)
        .is_none_or(|m| !line[m.end()..].starts_with(".Signing"))
}

/// False for the `ECB` in the transformation of a public-key cipher, which
/// has no mode of operation: `"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"`.
fn a_mode_of_a_block_cipher(c: &Captures<'_>, line: &str) -> bool {
    c.get(0).is_none_or(|m| {
        let before = line[..m.start()].to_ascii_lowercase();
        !(before.ends_with("rsa/") || before.ends_with("elgamal/"))
    })
}

/// A type of a Rust crate of one algorithm, imported by its name: the
/// crate (group `crate`, with `kind` for the half of a curve crate) and
/// what is imported from it (`names`).
/// `use ed25519_dalek::SigningKey;`, `use p256::ecdh::{EphemeralSecret, PublicKey};`.
pub(crate) static KEY_TYPE_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+(?P<crate>ed25519_dalek|x25519_dalek|(?:p256|p384|p521|k256)::(?P<kind>ecdsa|ecdh))",
        r"::(?P<names>\{[^}\n]*\}|\w+(?:\s+as\s+\w+)?)",
    ))
});

/// The types of those crates that hold a private key.
pub(crate) const KEY_TYPES: &[&str] = &[
    "SigningKey",
    "EphemeralSecret",
    "StaticSecret",
    "ReusableSecret",
    "SecretKey",
];

/// False for the seed of a generator that is named, which says how the
/// generator starts and not what is drawn from it: `SeedableRng`,
/// `let mut seed = SmallRng::seed_from_u64(7)`.
fn drawn_for_a_secret(c: &Captures<'_>, _line: &str) -> bool {
    let seed = c
        .name("word")
        .is_some_and(|w| w.as_str().eq_ignore_ascii_case("seed"));
    !(seed && names_a_generator(&c[0]))
}

/// A block cipher called on blocks, with no mode around it. In Rust, one
/// block (`cipher.encrypt_block(block)`, group `block`) or several at once
/// (`cipher.encrypt_blocks(blocks)`, group `many`). In Go, which has no
/// ECB mode, one block from a slice to another
/// (`block.Encrypt(dst[i:], src[i:])`): the names of the slices are `dst`
/// and `src`, and where each block starts is `to` and `of`.
pub(crate) static BLOCK_ALONE: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"\.(?:en|de)crypt_block(?:_mut)?\(\s*(?:&mut\s+)?\*?(?P<block>\w+)\s*\)",
        r"|\.(?:en|de)crypt_(?P<many>blocks)(?:_mut)?\(",
        r"|\.(?:Encrypt|Decrypt)\(\s*(?P<dst>\w+)(?:\[(?P<to>[^:\]\n]*):?[^\]\n]*\])?",
        r"\s*,\s*(?P<src>\w+)(?:\[(?P<of>[^:\]\n]*):?[^\]\n]*\])?\s*\)",
    ))
});

/// Words that say a secret on their own.
const SECRET: &[&str] = &[
    "token",
    "tokens",
    "secret",
    "secrets",
    "password",
    "passwords",
    "passwd",
    "pwd",
    "passphrase",
    "nonce",
    "salt",
    "otp",
    "csrf",
    "xsrf",
    "credential",
    "credentials",
    "apikey",
    "iv",
];

/// Words that say what a code, an identifier or a link is for...
const SECRET_PURPOSE: &[&str] = &[
    "reset",
    "invite",
    "invitation",
    "recovery",
    "activation",
    "verification",
    "confirm",
    "confirmation",
    "magic",
    "login",
    "signin",
    "auth",
    "access",
    "session",
    "api",
    "pairing",
];

/// ...and the words for the code, identifier or link itself.
const SECRET_OBJECT: &[&str] = &["code", "id", "key", "link", "pin", "url", "cookie"];

/// Verbs that make a key.
const MAKES: &[&str] = &["generate", "gen", "derive", "create", "make", "new"];

/// Words that make a name with one of the above something else: a rate
/// limiter (`token_bucket`), noise in an image (`salt_and_pepper`).
const NOT_A_SECRET: &[&str] = &["bucket", "noise", "pepper"];

/// True when the name of a function says it makes a secret:
/// `generate_password`, `reset_code`, `newSessionId`, `InviteCode`,
/// `make_key`. `random_key` (a key picked from a map) and `cache_key` are
/// not such names.
pub(crate) fn makes_a_secret(name: &str) -> bool {
    let words = usage::words(name);
    let has = |list: &[&str]| words.iter().any(|w| list.contains(&w.as_str()));
    if has(NOT_A_SECRET) {
        return false;
    }
    has(SECRET)
        || (has(SECRET_PURPOSE) && has(SECRET_OBJECT))
        || (has(MAKES) && has(&["key", "keys"]) && !has(NOT_KEY_MATERIAL))
}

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
    "table",
    "tables",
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
        !usage::words(name.as_str()).iter().any(|w| {
            // A word after the digits of an algorithm is a word of its own
            // (`Ed25519PublicKey` gives `ed25519public`).
            let after_digits = w.rsplit(|c: char| c.is_ascii_digit()).next().unwrap_or(w);
            NOT_KEY_MATERIAL.contains(&w.as_str())
                || NOT_KEY_MATERIAL.contains(&after_digits)
                || names_digest(w)
        })
    })
}

/// True for a text that reads as generated characters and not as words
/// or as a path: sixteen characters or more, with two digits, a fifth or
/// more of capitals and of small letters (a name in camelCase,
/// `userSessionStorageKeyV12`, has few capitals), the symbols of one
/// alphabet of base64 and not of both, and `=` at its end only.
fn reads_as_generated(text: &str) -> bool {
    let count = |of: fn(&u8) -> bool| text.bytes().filter(of).count();
    let has = |symbols: &[u8; 2]| text.bytes().any(|b| symbols.contains(&b));
    text.len() >= 16
        && count(u8::is_ascii_digit) >= 2
        && count(u8::is_ascii_uppercase) * 5 >= text.len()
        && count(u8::is_ascii_lowercase) * 5 >= text.len()
        && !(has(b"+/") && has(b"-_"))
        && !text.trim_end_matches('=').contains('=')
}

/// The most characters of a text that is the key of a cipher or of a MAC,
/// in base64 or in hexadecimal: 64 bytes. A longer one is the encoding of
/// something else (a public key, a certificate).
const MAX_KEY_TEXT: usize = 128;

/// A name that says key material and, when its value is a text that is
/// not turned into bytes on the line (the group `text`), a text that is
/// key material too:
///
/// - any text of a name that says a salt (`KDF_SALT = "..."`), since a salt
///   has no length or shape of its own;
/// - a text that a decoder is given (`Base64.getDecoder().decode("...")`),
///   or one that reads as generated, of sixteen characters or more of the
///   alphabets of base64. A name that `hardcoded-secret` reports is left to
///   that rule.
fn key_material_or_text(c: &Captures<'_>, line: &str) -> bool {
    static PLACEHOLDER_RE: LazyLock<Regex> = LazyLock::new(|| re(PLACEHOLDER));
    if !key_material(c) {
        return false;
    }
    let Some(text) = c.name("text") else {
        return true;
    };
    let name = c.name("name").map_or("", |n| n.as_str());
    let value = text
        .as_str()
        .trim_start_matches('b')
        .trim_matches(['"', '\'']);
    if PLACEHOLDER_RE.is_match(value) {
        return false;
    }
    // The words before a hyphen are words of the name too
    // (`ssh-public-keys="..."`), and the pattern starts after them.
    let start = c.get(0).map_or(0, |m| m.start());
    let before = line[..start]
        .rsplit(|ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-')))
        .next()
        .unwrap_or("");
    if before.ends_with('-')
        && usage::words(before)
            .iter()
            .any(|w| NOT_KEY_MATERIAL.contains(&w.as_str()))
    {
        return false;
    }
    if usage::words(name).iter().any(|w| w == "salt") {
        return true;
    }
    let base64 = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'=' | b'-');
    (16..=MAX_KEY_TEXT).contains(&value.len())
        && value.bytes().all(base64)
        && !names_a_secret(name)
        && (c.name("decoded").is_some() || reads_as_generated(value))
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

/// A word for a secret somewhere in a name; [`names_a_secret`] decides.
const SECRET_WORD: &str = r"(?i:secret|pass|pwd|senha|token|key)";

/// A quoted literal of eight characters or more with no interpolation.
const QUOTED: &str = r#"["'`][^"'`$\{\}<>\n]{8,}["'`]"#;

/// A secret written as the value used when the environment or the
/// configuration gives none:
/// `os.environ.get("JWT_SECRET", "...")`, `process.env.JWT_SECRET || "..."`,
/// `env::var("JWT_SECRET").unwrap_or_else(|_| "...".into())`,
/// `${JWT_SECRET:-...}`. The program runs with that value wherever the
/// variable is not set.
fn default_value() -> String {
    [
        // A lookup that takes the default as its second argument.
        format!(
            concat!(
                r#"(?:environ\.get|[gG]et_?[eE]nv\w*|\benv(?:\.\w+)?|\bENV\.fetch|getOrDefault|\bconfig"#,
                r#"|getProperty|[sS]et_?[dD]efault|\b[eE]nv_?[oO]r\w*|GetValue(?:<\w+>)?)"#,
                r#"\(\s*["'](?P<n1>[\w.:\-]*{w}[\w.:\-]*)["']\s*,\s*(?:default\s*=\s*)?(?P<v1>{q})"#,
            ),
            w = SECRET_WORD,
            q = QUOTED,
        ),
        // The environment or the configuration, then `||`, `??`, `?:`, `or`.
        format!(
            concat!(
                r#"(?:process\.env|import\.meta\.env|\bENV|\$_ENV|\$_SERVER|os\.environ|\b[cC]onfig(?:uration)?)"#,
                r#"(?:(?P<n2>(?:\.\w+)*?\.\w*{w}\w*)|\[\s*["'](?P<n3>[\w.:\-]*{w}[\w.:\-]*)["']\s*\])"#,
                r#"\s*(?:\|\||\?\?|\?:|\bor\b)\s*(?P<v2>{q})"#,
            ),
            w = SECRET_WORD,
            q = QUOTED,
        ),
        // A lookup by name, then the same operators or a method that gives
        // the value to use instead.
        format!(
            concat!(
                r#"(?:[gG]et_?[eE]nv\w*|environ\.get|GetEnvironmentVariable|\bvar|\bENV\.fetch|\bconfig\.get|getProperty)"#,
                r#"\(\s*["'](?P<n4>[\w.:\-]*{w}[\w.:\-]*)["']\s*\)\)?\s*"#,
                r#"(?:\|\||\?\?|\?:|\bor\b|\{{|\.orElse\(|\.unwrap_or(?:_else)?\(\s*(?:\|[^|\n]*\|\s*)?(?:String::from\(\s*)?)"#,
                r#"\s*(?P<v3>{q})"#,
            ),
            w = SECRET_WORD,
            q = QUOTED,
        ),
        // The default of a parameter expansion or of a property reference.
        format!(
            r#"\$\{{(?P<n5>[\w.\-]*{w}[\w.\-]*):[-=]?(?P<v4>[^}}\s"'$?+=:\-][^}}\s"'$]{{7,}})\}}"#,
            w = SECRET_WORD,
        ),
    ]
    .join("|")
}

/// A password inside a URL: `scheme://user:password@host`.
const URL_PASSWORD: &str = concat!(
    r#"\b[A-Za-z][A-Za-z0-9+.\-]{1,20}://(?P<user>[^\s:/@"'`?#]{0,64})"#,
    r#":(?P<pw>[^\s@/"'`?#&\\]{6,})@(?P<host>[\w\[][\w.\-]*)"#,
);

/// A name and a value with no quotes on a line of their own, in a
/// configuration file: `spring.datasource.password=...`, `api_key = ...`,
/// `DB_PASSWORD: ...`, `- DB_PASSWORD=...`.
fn unquoted_value() -> String {
    format!(
        r#"^\s*(?:-\s+)?(?:export\s+)?(?P<n6>[\w.\-]*{SECRET_WORD}[\w.\-]*)\s*[=:]\s*(?P<v5>[^\s"'`]{{8,}})(?:\s+[#;].*)?\s*$"#
    )
}

/// A secret whose name is not next to it, in a configuration file:
/// the text of an element (`<password>...</password>`), an entry with a
/// name and a value (`- name: DB_PASSWORD` and `value: ...` on the next
/// line, `{{"name": "DB_PASSWORD", "value": "..."}}`), the default of a
/// variable (`variable "db_password" {{ default = "..." }}`). The last two
/// are read over several lines (see [`continued`]).
fn named_value() -> String {
    let name = format!(r"[\w.\-]*{SECRET_WORD}[\w.\-]*");
    [
        format!(r#"<(?P<n10>{name})>(?P<v24>[^<>\s]{{8,}})</"#),
        format!(
            r#"["']?\bname["']?\s*:\s*["']?(?P<n11>{name})["']?\s*,?\s+["']?value["']?\s*:\s*["']?(?P<v25>[^\s"',}}]{{8,}})"#
        ),
        format!(
            r#"\bvariable\s+"(?P<n12>{name})"\s*\{{[^{{}}]*?\bdefault\s*=\s*"(?P<v26>[^"\n]{{8,}})""#
        ),
    ]
    .join("|")
}

/// A quoted literal with no white space in it.
const WORD: &str = r#"["'`][^"'`$\{\}<>\s]{6,}["'`]"#;

/// A password with no quotes around it.
const BARE: &str = r#"[^\s;&"'`$%{}<>,()]{8,}"#;

/// A secret next to its name, in the forms that are not an assignment with
/// a quoted value. Each group of forms is a pattern of its own behind a
/// filter that costs little: one pattern with all of them is slow on every
/// line that has a word for a secret. For the same reason the names are
/// read as ASCII here.
fn named_forms() -> String {
    // A character of a name, and a name with a word for a secret in it.
    let c = r"[A-Za-z0-9_.\-]";
    let name = format!("{c}*{SECRET_WORD}{c}*");
    [
        // `'password' => '...'`, `:password => "..."`.
        format!(r#"(?:["']|(?:^|[^:A-Za-z0-9_]):)(?P<n7>{name})["']?[ \t]*=>[ \t]*(?P<v6>{WORD})"#),
        // A password under a shorter name: `smtp_pass = "..."`,
        // `"Pass": "..."`, `DB_PASS: '...'`.
        format!(
            r#"(?:^|[^A-Za-z0-9_/\-])(?P<n13>[A-Za-z0-9_]*(?i:pass))["']?[ \t]*(?:[:=]|:[^=\n]{{1,30}}=|[ \t]+[A-Za-z0-9_\[\]]{{1,20}}[ \t]*=)[ \t]*(?P<v27>{WORD})"#
        ),
        // The entry of a table of settings: `config["SECRET_KEY"] = "..."`.
        format!(r#"\[[ \t]*["'](?P<n14>{name})["'][ \t]*\][ \t]*=[ \t]*(?P<v30>{WORD})"#),
        // `define('DB_PASSWORD', '...')`, `setProperty("db.password", "...")`.
        format!(
            r#"(?:define|setProperty|setenv|putenv)\([ \t]*["'](?P<n8>{name})["'][ \t]*,[ \t]*(?P<v7>{WORD})"#
        ),
        // No quotes and no space around `=`, as a shell and a Dockerfile
        // have it: `ENV DB_PASSWORD=...`, `export API_TOKEN=...`,
        // `PGPASSWORD=... pg_dump`.
        r#"^[ \t]*(?:(?:export|ENV|ARG|readonly|local|declare(?:[ \t]+-[A-Za-z]+)?)[ \t]+)?(?P<n9>[A-Za-z_][A-Za-z0-9_]*)=(?P<v8>[^\s"'`$(){}<>|;&,\\]{8,})(?:\s|$)"#
            .to_string(),
    ]
    .join("|")
}

/// What a line has when one of [`named_forms`] can be on it: a word for a
/// secret and, after the rest of the name, what joins it to its value in
/// one of those forms.
fn named_forms_gate() -> String {
    format!(
        concat!(
            r#"{w}(?:[A-Za-z0-9_.\-]*["']?[ \t]*(?:=>|\][ \t]*=)|[A-Za-z0-9_]*=[^\s=])"#,
            r#"|(?i:pass)["']?[ \t]*(?:[:=]|[ \t][A-Za-z0-9_\[\]]{{1,20}}[ \t]*=)"#,
            r#"|(?:define|setProperty|setenv|putenv)\("#,
        ),
        w = SECRET_WORD,
    )
}

/// A password inside a connection string or on a command line.
fn password_forms() -> String {
    [
        // A pair inside a connection string or the query of an address:
        // `;Password=...`, `&password=...`.
        format!(r#"[?&;](?i:password|passwd|pwd)=(?P<v9>{BARE})"#),
        // A pair in a string of pairs separated by spaces:
        // `"host=db user=app password=..."`.
        format!(
            r#"["'`](?:[^"'`\n,()]*?\s)?(?i:password|passwd|pwd)=(?P<v10>{BARE})(?:\s[^"'`\n,()]*)?["'`]"#
        ),
        // `user:password@tcp(host)/database`.
        r#"["'`][\w.\-]{1,64}:(?P<v11>[^@\s"'`/:]{8,})@(?:tcp|unix)\("#.to_string(),
        // Command lines: `mysql -p...`, `sshpass -p ...`, `--password ...`,
        // `curl -u user:...`.
        r#"\bmysql\w*\b[^\n|;&]*?\s-p(?P<v12>[^\s"'`$\-][^\s"'`$]{7,})"#.to_string(),
        r#"\bsshpass\s+-p\s*["']?(?P<v13>[^\s"'`$]{8,})"#.to_string(),
        r#"--password(?:=|\s+)["']?(?P<v14>[^\s"'`$<\[{\-][^\s"'`$]{7,})"#.to_string(),
        r#"\bcurl\b[^\n|;&]*?\s(?:-u|--user)\s+["']?[^\s:"'`$]{1,64}:(?P<v15>[^\s"'`$]{8,})"#
            .to_string(),
    ]
    .join("|")
}

/// The credentials of a request (RFC 6750, RFC 7617) and a JSON Web Token
/// (RFC 7519).
fn request_forms() -> String {
    // The name of the header, with a quote before it or before its value:
    // `Authorization: "Bearer ..."`, `"Authorization", "Basic ..."`,
    // `-H "Authorization: Bearer ..."`. A header with no quotes at all is a
    // message shown in a text.
    let header = concat!(
        r#"(?:["'`](?i:(?:proxy-)?authorization)\s*:\s*"#,
        r#"|(?i:authorization)["']?\s*[:=,]\s*["'`])"#,
    );
    [
        // Header, claims and signature.
        r"\b(?P<v16>eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,})".to_string(),
        format!(r"{header}(?i:bearer)\s+(?P<v17>[A-Za-z0-9+/=_.\-]{{16,}})"),
        format!(r"{header}(?i:basic)\s+(?P<v28>[A-Za-z0-9+/]{{8,}}={{0,2}})"),
    ]
    .join("|")
}

/// A literal where a function takes a secret.
fn argument_forms() -> String {
    // The argument before the secret, where a function signs a token.
    let claims = r"(?:\{[^{}\n]*\}|[^,(){}\n]+(?:\([^()\n]*\))?)";
    [
        // The secret that signs a token.
        format!(r#"\bjwt\.(?:sign|verify|encode|decode)\(\s*{claims},\s*(?P<v18>{WORD})\s*[,)]"#),
        format!(r#"\.SignedString\(\s*\[\]byte\(\s*(?P<v29>{WORD})"#),
        format!(r#"\.(?:signWith\(\s*[\w.]+,|setSigningKey\()\s*(?P<v31>{WORD})"#),
        // The key of a MAC.
        format!(r#"\bcreateHmac\(\s*["'][\w\-]+["']\s*,\s*(?P<v19>{WORD})"#),
        format!(r#"\bhmac\.new\(\s*b?(?P<v20>{WORD})"#),
        format!(r#"\bhmac\.New\([^,\n]+,\s*\[\]byte\(\s*(?P<v21>{WORD})"#),
        // The password.
        format!(r#"(?:\.|\b)(?:set|with)?[Pp]assword\(\s*(?P<v22>{WORD})\s*\)"#),
        format!(
            r#"(?:\.login|(?i:basic_?auth)\w*|\bCredentials\.basic|\bPasswordAuthentication|\bauth\s*=\s*)\(\s*[^,()\n]+,\s*(?P<v23>{WORD})"#
        ),
    ]
    .join("|")
}

/// What a line has when one of [`password_forms`], [`request_forms`] or
/// [`argument_forms`] can be on it: plain pieces of text, in the cases
/// that the forms have, so that the search for them is one fast pass.
const FORMS_GATE: &str = concat!(
    r"assword=|ASSWORD=|asswd=|ASSWD=|pwd=|PWD=|Pwd=|--password|assword\(|PasswordAuthentication",
    r"|@tcp\(|@unix\(|mysql|sshpass|curl|eyJ|uthorization|UTHORIZATION",
    r"|jwt\.|SignedString|signWith|setSigningKey|createHmac|hmac\.",
    r"|\.login\(|asic_auth|asicAuth|asicauth|BASIC_AUTH|Credentials\.basic|auth=|auth =",
);

/// Words before `key` that make the name a credential of a service. A key
/// for a cipher (`encryption_key`) is the matter of
/// `hardcoded-key-or-nonce`.
const CREDENTIAL_KEY: &[&str] = &["api", "secret", "private", "access", "auth"];

/// Words before `token` that make the name something else: a piece of
/// text, a page of results, a count.
const NOT_A_CREDENTIAL_TOKEN: &[&str] = &[
    "pad",
    "eos",
    "bos",
    "mask",
    "sep",
    "unk",
    "cls",
    "stop",
    "start",
    "end",
    "special",
    "next",
    "prev",
    "page",
    "continuation",
    "max",
    "min",
    "num",
    "input",
    "output",
    "total",
];

/// Last words of a name that holds a password.
const PASSWORD: &[&str] = &["password", "passwd", "pwd", "passphrase", "senha"];

/// What a password written `pass` is of: `smtp_pass`, `DB_PASS`,
/// `ansible_become_pass`. After another word `pass` is something else
/// (`render_pass`, `first_pass`, `low_pass`).
const PASS_OF: &[&str] = &[
    "db",
    "database",
    "sql",
    "mysql",
    "pg",
    "postgres",
    "redis",
    "mongo",
    "amqp",
    "ldap",
    "smtp",
    "imap",
    "pop",
    "mail",
    "email",
    "ftp",
    "sftp",
    "ssh",
    "http",
    "basic",
    "auth",
    "login",
    "user",
    "admin",
    "root",
    "sudo",
    "become",
    "api",
    "app",
    "keystore",
    "truststore",
    "store",
    "key",
    "cert",
    "wifi",
    "vnc",
];

/// True when the words of a name end in one for a password: `password`,
/// `smtp_pass`, `pass` alone, and a word that joins the two
/// (`PGPASSWORD`, `dbpasswd`, `SSHPASS`).
fn names_a_password(words: &[String]) -> bool {
    let Some(last) = words.last().map(String::as_str) else {
        return false;
    };
    let before = words.len().checked_sub(2).map(|i| words[i].as_str());
    PASSWORD.contains(&last)
        || (last == "pass" && before.is_none_or(|w| PASS_OF.contains(&w)))
        || ["password", "passwd", "pwd", "pass"]
            .iter()
            .any(|p| last.strip_suffix(p).is_some_and(|of| PASS_OF.contains(&of)))
}

/// The words of a name, without a version at the end (`JWT_SECRET_V2`)
/// and without the `base` of `SECRET_KEY_BASE`.
fn name_words(name: &str) -> Vec<String> {
    let mut words = usage::words(name);
    while words.last().is_some_and(|w| {
        let digits = w.strip_prefix('v').unwrap_or(w);
        digits.bytes().all(|b| b.is_ascii_digit())
    }) {
        words.pop();
    }
    if words.ends_with(&["key".to_string(), "base".to_string()]) {
        words.pop();
    }
    words
}

/// True when a name ends in a word for a secret: `JWT_SECRET`,
/// `spring.datasource.password`, `apiKey`, `auth-token`. A name that only
/// has such a word in it is not one: `PASSWORD_FILE`, `token_ttl_seconds`,
/// `secretName`, `cache_key`, `MAX_TOKENS`, `next_page_token`.
fn names_a_secret(name: &str) -> bool {
    let words = name_words(name);
    let Some(last) = words.last().map(String::as_str) else {
        return false;
    };
    let before = words.len().checked_sub(2).map(|i| words[i].as_str());
    match last {
        "secret" | "apikey" => true,
        "token" => !before.is_some_and(|w| NOT_A_CREDENTIAL_TOKEN.contains(&w)),
        "key" => before.is_some_and(|w| CREDENTIAL_KEY.contains(&w)),
        _ => names_a_password(&words),
    }
}

/// Starts of a value that says no secret is set.
const ABSENT: &[&str] = &[
    "no-",
    "no_",
    "no ",
    "not",
    "none",
    "null",
    "missing",
    "unset",
    "undefined",
    "empty",
    "todo",
    "fixme",
    "replace",
    "insert",
    "anonymous",
    "n/a",
];

/// Words in a value that say the same.
const ABSENT_WITHIN: &[&str] = &[
    "required", "needed", "unused", "ignored", "not set", "not-set",
];

/// True for a value that stands for a secret still to be set: a
/// placeholder, the name of a constant, a note that there is none.
pub(crate) fn stands_in(value: &str) -> bool {
    static PLACEHOLDER_VALUE: LazyLock<Regex> = LazyLock::new(|| re(PLACEHOLDER));
    static CONSTANT_NAME: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Z]+(?:_[A-Z]+)+$"));
    let lower = value.to_ascii_lowercase();
    PLACEHOLDER_VALUE.is_match(value)
        || CONSTANT_NAME.is_match(value)
        || ABSENT.iter().any(|w| lower.starts_with(w))
        || ABSENT_WITHIN.iter().any(|w| lower.contains(w))
}

/// Endings of a value that is the name of a file.
const FILE_ENDINGS: &[&str] = &[
    ".pem",
    ".key",
    ".crt",
    ".cer",
    ".jks",
    ".p12",
    ".pfx",
    ".txt",
    ".json",
    ".yaml",
    ".yml",
    ".env",
    ".properties",
];

/// True for a value that says where a secret is, not what it is: a path
/// or an address.
pub(crate) fn is_location(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    value.starts_with(['/', '~'])
        || value.starts_with("./")
        || value.starts_with("../")
        || value.contains("://")
        || FILE_ENDINGS.iter().any(|e| lower.ends_with(e))
}

/// A default value: a secret when the name it is for ends in a word for
/// one and the value is a literal that works.
fn default_secret(c: &Captures<'_>) -> bool {
    if c.name("pw").is_some() {
        return url_secret(c);
    }
    let name = ["n1", "n2", "n3", "n4", "n5"]
        .iter()
        .find_map(|g| c.name(g));
    let value = ["v1", "v2", "v3", "v4"].iter().find_map(|g| c.name(g));
    let (Some(name), Some(value)) = (name, value) else {
        return false;
    };
    let value = value.as_str().trim_matches(['"', '\'', '`']);
    names_a_secret(name.as_str())
        && value.chars().count() >= 8
        && !stands_in(value)
        && !is_location(value)
}

/// Names reserved for documentation and tests (RFC 2606, RFC 6761).
const DOCUMENTATION_HOSTS: &[&str] = &[
    "example.com",
    "example.net",
    "example.org",
    "example",
    "invalid",
    "test",
];

/// True for a host under a name reserved for documentation.
fn documentation_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    DOCUMENTATION_HOSTS.iter().any(|d| {
        host.strip_suffix(d)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    })
}

/// A secret in one of the forms of [`named_forms`], [`password_forms`],
/// [`request_forms`] and [`argument_forms`].
fn secret_in_code(c: &Captures<'_>) -> bool {
    let unquoted = |v: regex::Match<'_>| v.as_str().trim_matches(['"', '\'', '`']).to_string();
    let first = |groups: &[&str]| groups.iter().find_map(|g| c.name(g));
    // A name and a quoted value: the name decides, and the value is not a
    // word of a language (`'password' => 'Wachtwoord'`) nor a number
    // (`'Report::Password' => '2.000154'`).
    if let Some((name, value)) = [("n7", "v6"), ("n8", "v7"), ("n14", "v30")]
        .iter()
        .find_map(|(n, v)| c.name(n).zip(c.name(v)))
    {
        let value = unquoted(value);
        return names_a_secret(name.as_str())
            && value.chars().count() >= 8
            && value.chars().any(|ch| !ch.is_alphabetic())
            && !value.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && !stands_in(&value)
            && !is_location(&value);
    }
    if let Some((name, value)) = c.name("n9").zip(c.name("v8")) {
        return unquoted_secret(name.as_str(), value.as_str());
    }
    // `pass` says less than `password`: the value has to look like one.
    if let Some((name, value)) = c.name("n13").zip(c.name("v27")) {
        let value = unquoted(value);
        return names_a_password(&name_words(name.as_str())) && password_alone(&value);
    }
    // A password with no name of its own, and the key of a MAC, which can
    // be a label that everyone knows (`hmac.new(b"session-keys", master)`).
    if let Some(value) = first(&[
        "v9", "v10", "v11", "v12", "v13", "v14", "v15", "v19", "v20", "v21", "v22", "v23",
    ]) {
        return password_alone(&unquoted(value));
    }
    // A token: one that was signed, or one that looks generated.
    if c.name("v16").is_some() {
        return true;
    }
    if let Some(value) = c.name("v17") {
        let value = value.as_str();
        return letter_digit_changes(value) >= 4 && !stands_in(value);
    }
    // The user and the password of RFC 7617, in Base64.
    if let Some(value) = c.name("v28") {
        return data_encoding::BASE64_NOPAD
            .decode(value.as_str().trim_end_matches('=').as_bytes())
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .and_then(|pair| {
                pair.split_once(':')
                    .map(|(user, password)| url_password(user, password))
            })
            .unwrap_or(false);
    }
    // What signs a token is a secret whatever it looks like.
    first(&["v18", "v29", "v31"]).is_some_and(|value| !is_location(&unquoted(value)))
}

/// A password with no name next to it that says so: as in a URL, it has a
/// digit and is not a word that stands for one, and it is not an address.
fn password_alone(value: &str) -> bool {
    url_password("", value) && !is_location(value)
}

/// The password of a URL found by [`URL_PASSWORD`].
fn url_secret(c: &Captures<'_>) -> bool {
    let group = |name| c.name(name).map_or("", |m| m.as_str());
    url_password(group("user"), group("pw")) && !documentation_host(group("host"))
}

/// The password of a URL: a literal with a digit in it, not the user name
/// again, not a word that stands for a password (`user:password@`,
/// `account_id:application_key@`), not something to be filled in.
fn url_password(user: &str, password: &str) -> bool {
    let lower = password.to_ascii_lowercase();
    !(password.contains(['$', '{', '}', '<', '>', '(', ')', '[', ']', '*', '|', ','])
        || password.eq_ignore_ascii_case(user)
        || password.bytes().all(|b| b.is_ascii_digit())
        || !password.bytes().any(|b| b.is_ascii_digit())
        || (password.starts_with('%') && password.ends_with('%'))
        || lower.contains("pass")
        || ["secret", "token", "apikey", "api_key", "x-oauth-basic"].contains(&lower.as_str())
        || stands_in(password))
}

/// Places where a letter is next to a digit: many in a generated value
/// (`pk-7Hd3Js5Kq7`), few in a name (`app-secret-v2`).
pub(crate) fn letter_digit_changes(value: &str) -> usize {
    value
        .as_bytes()
        .windows(2)
        .filter(|w| {
            (w[0].is_ascii_alphabetic() && w[1].is_ascii_digit())
                || (w[0].is_ascii_digit() && w[1].is_ascii_alphabetic())
        })
        .count()
}

/// Values with no quotes that are not a secret, of eight characters or more.
const NOT_A_VALUE: &[&str] = &[
    "required",
    "optional",
    "disabled",
    "encrypted",
    "undefined",
    "changeit",
    "password",
    "postgres",
];

/// A value with no quotes in a configuration file: a secret when its name
/// ends in a word for one and the value is a literal. A reference
/// (`${X}`, `var.db_password`, `vault:...`), a path, a list and a word
/// alone are not: for a password the value must have a digit, for a token
/// or a key it must look generated.
fn config_secret(c: &Captures<'_>) -> bool {
    if c.name("pw").is_some() {
        return url_secret(c);
    }
    [("n6", "v5"), ("n10", "v24"), ("n11", "v25"), ("n12", "v26")]
        .iter()
        .find_map(|(n, v)| c.name(n).zip(c.name(v)))
        .is_some_and(|(name, value)| unquoted_secret(name.as_str(), value.as_str()))
}

/// A value with no quotes that is a secret, by its name and by what it
/// looks like (see [`config_secret`]).
fn unquoted_secret(name: &str, value: &str) -> bool {
    static REFERENCE: LazyLock<Regex> =
        LazyLock::new(|| re(r"^[A-Za-z_]\w*(?:\.[A-Za-z_][\w\-]*)+$"));
    if !names_a_secret(name)
        || !value.is_ascii()
        || value.contains([
            '$', '{', '}', '<', '>', '(', ')', '[', ']', '%', '|', ',', ':', '\\',
        ])
        || value.starts_with(['!', '&', '*', '@', '-'])
        || value.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || NOT_A_VALUE.contains(&value.to_ascii_lowercase().as_str())
        || REFERENCE.is_match(value)
        || stands_in(value)
        || is_location(value)
    {
        return false;
    }
    if names_a_password(&name_words(name)) {
        value.bytes().any(|b| b.is_ascii_digit())
    } else {
        value.len() >= 16 && letter_digit_changes(value) >= 4
    }
}

/// The name of a setting for the lowest or the highest version of TLS,
/// after `min` or `max`: `min_tls_version`, `tls-min-version`,
/// `ssl_minimal_tls_version_enforced`, `minimum_protocol_version`,
/// `sslVersionMax`. For a pattern under `(?i)`; `{0}` is `min` or `max`.
fn version_setting(bound: &str) -> String {
    format!(
        concat!(
            r"\b(?:{0}(?:imum|imal)?[_.\-]?(?:tls|ssl)[_.\-]?(?:protocol[_.\-]?)?version",
            r"|(?:tls|ssl)[_.\-]?{0}(?:imum|imal)?[_.\-]?(?:(?:tls|protocol)[_.\-]?)?version",
            r"|(?:tls|ssl)[_.\-]?version[_.\-]?{0}(?:imum)?",
            r"|{0}(?:imum)?[_.\-]?protocol[_.\-]?version)\w*",
        ),
        bound
    )
}

/// What ends the value of a setting.
const END_OF_VALUE: &str = r#"["']?\s*(?:[,;#})\]]|$)"#;

/// For a match that is a list of protocols (`ssl-protocols: "TLSv1.1
/// TLSv1.2"`): true when the list enables TLS and leaves TLS 1.3 out. A
/// setting for the lowest version is not such a list. Any other match
/// stands as it is.
fn leaves_tls13_out(c: &Captures<'_>) -> bool {
    let Some(list) = c.name("protocols") else {
        return true;
    };
    let key = c
        .name("key")
        .map_or("", |m| m.as_str())
        .to_ascii_lowercase();
    !key.contains("min") && enables_tls_below_13_only(list.as_str())
}

/// True when a list of protocols names a version of TLS up to 1.2 and not
/// TLS 1.3, however the versions are written: `TLSv1.2`, `TLSv1_2`,
/// `Tls12`, `tls1.2`.
fn enables_tls_below_13_only(list: &str) -> bool {
    // `Tls` alone is TLS 1.0 in .NET; `TLS` alone is any version.
    static TLS: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?i:\btls_?v?1(?:[._]?[012])?\b|\bssl_?v?[23](?:[._]0)?\b)|\bTls\b"));
    static TLS13: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)1[._]3|tls13|\ball\b"));
    // A version that the list takes out is not one that it enables:
    // `SSLv23:!SSLv3:!TLSv1`.
    static TAKEN_OUT: LazyLock<Regex> = LazyLock::new(|| re(r"![\w.]+"));
    let list = TAKEN_OUT.replace_all(list, "");
    TLS.is_match(&list) && !TLS13.is_match(&list)
}

/// For a match of the settings in code:
///
/// - a list of groups (the group `groups` is the rest of the line) counts
///   unless it has a hybrid group or is `auto`;
/// - a list of protocols (the groups `p1` to `p4`) counts when it leaves
///   TLS 1.3 out: `setEnabledProtocols(new String[] {"TLSv1.2"})`,
///   `SslProtocols = SslProtocols.Tls12`. A list that is a variable says
///   nothing;
/// - any other match stands as it is.
fn blocks_the_hybrid_in_code(c: &Captures<'_>) -> bool {
    if let Some(rest) = c.name("groups") {
        // The whole match: the first name of the list is at its end.
        let all = c.get(0).map_or("", |m| m.as_str());
        return !PQ_CONTEXT_RE.is_match(all) && !rest.as_str().starts_with("auto");
    }
    match ["p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9"]
        .iter()
        .find_map(|g| c.name(g))
    {
        Some(list) => enables_tls_below_13_only(list.as_str()),
        None => true,
    }
}

/// [`PQ_CONTEXT`], compiled.
static PQ_CONTEXT_RE: LazyLock<Regex> = LazyLock::new(|| re(PQ_CONTEXT));

/// A classical group of TLS at the start of a value, as servers, OpenSSL
/// and Go name them. For a pattern under `(?i)`.
const CLASSICAL_GROUP: &str = concat!(
    r"(?:prime256v1|secp(?:256|384|521)r1|x25519|x448|P-?(?:256|384|521)",
    r"|CurveP(?:256|384|521)|Curve25519|brainpoolP\d+\w*|ffdhe\d+)\b",
);

/// A line that gives a TLS suite its number: the definition of the name in
/// a library, not a suite in use. `TLS_RSA_WITH_RC4_128_SHA uint16 = 0x0005`,
/// `SUITE => 0x000a,`, `#define ...`, `{ 0x00, 0x0a, "TLS_..." }`.
const SUITE_DEFINITION: &str = concat!(
    r"(?:(?:TLS|SSL)_\w+_WITH_\w+\s*(?::?\s*[\w:]+)?\s*(?:=>|=)\s*\d",
    r"|(?:TLS|SSL)_\w+_WITH_[^\n]*\b0x[0-9A-Fa-f]{2,4}\b|\b0x[0-9A-Fa-f]{2,4}\b[^\n]*(?:TLS|SSL)_\w+_WITH_",
    r"|#\s*define\s+\w*(?:TLS|SSL)_\w+_WITH_)",
);

/// A line that removes or refuses the legacy versions of TLS it names.
const LEGACY_VERSION_REMOVED: &str = r"(?i)(?:\bno[_-]?(?:ssl|tls)|!SSLv|!TLSv|(?:^|[^-])-(?:SSLv|TLSv1\b)|disable|disallow|deprecat|reject)";

/// A line that is not about a classical signature: it names a post-quantum
/// or composite one, or lists the groups of a key exchange.
const NOT_A_CLASSICAL_SIGNATURE: &str = concat!(
    r"(?i)(?:ml[-_]?dsa|slh[-_]?dsa|composite|dilithium|sphincs|falcon|fn[-_]?dsa",
    r"|mlkem|ml-kem|kyber|ecdh[-_]curve|\becdh|\bgroups?\b|\bcurves\b|named_?groups|kx_groups?",
    r"|ec_curves|(?:curves?|groups)_list",
    r"|KexAlgorithms|CurvePreferences|SSLOpenSSLConfCmd)",
);

/// One byte in a list, with what a language needs around it: a cast in
/// Java and C (`(byte) 0x9c`), a conversion in Kotlin (`0x9c.toByte()`), a
/// suffix in Rust (`0x9cu8`). For a pattern that starts with `(?i)`.
const BYTE: &str = r"(?:\(\s*(?:s?byte|(?:unsigned\s+)?char|uint8_t|u8)\s*\)\s*)?0x[0-9a-f]{2}(?:\.toByte\(\)|_?u8|u)?";

/// What opens a list of bytes: in such a list, numbers in decimal are bytes
/// too (`new byte[] {12, -87, 3}`, `bytes([12, 169, 3])`). For a pattern
/// that starts with `(?i)`.
const BYTE_LIST_OPENS: &str = concat!(
    r"(?:bytes\(\s*\[|bytearray\(\s*\[|byteArrayOf\(|new\s+s?byte\s*\[\s*\]\s*\{|\[\d*\]byte\{",
    r"|Uint8Array(?:\.of\(|\(\s*\[)|Buffer\.from\(\s*\[|\[u8;\s*\d+\]\s*=\s*\[)\s*",
);

/// A text of sixteen characters or more with nothing that says a path, a
/// format or a name with parts (`:`, `%`, `{`, `/`, an escape).
const TEXT: &str = r#"["'][^"'\n:%{}/\\]{16,}["']"#;

/// A call that turns the text it is given into bytes: a decoder of base64
/// or of hexadecimal, or a conversion of the text
/// (`Base64.getDecoder().decode(`, `Convert.FromBase64String(`, `[]byte(`,
/// `Buffer.from(`, `Data(base64Encoded: `). The name of the function says
/// so, not the name of what it is called on (`decoded_token.pop(`), and a
/// call that reads a value by its name (`System.getenv(`) is not one.
const TO_BYTES: &str = concat!(
    r"(?-u:(?:(?:[\w.:]*[.:])?\w*(?:[Bb]ase64|[Hh]ex|[Dd]ecode|GetBytes)\w*!?(?:\(\)\.\w+)*",
    r"|new\s+TextEncoder\(\)\.encode|Buffer\.from|\[\]byte|\bData|\bbytes|\batob)\(\s*(?:\w+:\s*)?)",
);

/// One argument of a call and the comma after it, with one level of
/// parentheses in it (`EVP_aes_256_gcm(),`, `passphrase.encode(),`).
const ARG: &str = r"(?:(?u:[^,()\n])|\((?u:[^()\n])*\))+,\s*";

/// A buffer that the language fills with zeros, whatever its size is
/// written as.
const ZEROS: &str = concat!(
    r"(?-u:new\s+byte\s*\[\s*[\w.]+\s*\]|ByteArray\(\s*[\w.]+\s*\)|new\s+Array\[Byte\]\(\s*[\w.]+\s*\)",
    r"|make\(\s*\[\]byte\s*,\s*[\w.]+(?:\(\))?\s*\)|&?\[\s*0(?:u8|x00|x00u8)?\s*;\s*\w+\s*\])",
);

/// The same where the call is also a conversion: the size is a number or a
/// constant (`bytes(12)`, `Buffer.alloc(NONCE_BYTES)`; `bytes(nonce)` and
/// `new Uint8Array(buffer)` are copies).
const ZEROS_SIZED: &str = concat!(
    r#"(?-u:bytes\(\s*\d+\s*\)|b?["']\\(?:x00|0)["']\s*\*\s*\w+"#,
    r"|Buffer\.alloc\(\s*(?:\d+|[A-Z][A-Z0-9_]*)\s*(?:,\s*0\s*)?\)|new\s+Uint8Array\(\s*(?:\d+|[A-Z][A-Z0-9_]*)\s*\))",
);

/// Zeros that nothing can fill later: `bytes` of Python and Ruby cannot be
/// written to.
const ZEROS_FOR_GOOD: &str = r#"(?-u:bytes\(\s*\d+\s*\)|b?["']\\(?:x00|0)["']\s*\*\s*\w+)"#;

/// A buffer of zeros given to a name that says IV or nonce, as the whole
/// statement: what is in it when the cipher takes it depends on the lines
/// after (see [`takes_an_iv`]).
pub(crate) static ZERO_BUFFER: LazyLock<Regex> = LazyLock::new(|| {
    re(&[
        r"\b(?P<name>(?:\w+_)?(?:iv|nonce)|\w*(?:Iv|IV|Nonce)|(?:\w+_)?NONCE)\b(?:\s*:\s*[\w\[\]<>;, ]+?)?",
        r"(?:\s*:?=\s*(?:{ZEROS}|Buffer\.alloc\(\s*\w+\s*(?:,\s*0\s*)?\)|new\s+Uint8Array\(\s*\d+\s*\)|bytearray\(\s*\d+\s*\))",
        r"|\s*\[[^\]\n]*\]\s*=\s*\{\s*0?\s*\}|\s*\{\s*\})\s*;?\s*$",
    ]
    .concat()
    .replace("{ZEROS}", ZEROS))
});

/// True for the name of a function that computes a MAC with a block cipher
/// (`CMAC_Init`, `cbc_mac`): the IV of zeros is part of its definition.
pub(crate) fn computes_a_mac(function: &str) -> bool {
    usage::words(function).iter().any(|w| w.ends_with("mac"))
}

/// True when the line gives the value to a cipher: the call that starts
/// the encryption, what builds its parameters, or the property of a cipher
/// (`cipher.iv = iv`, `aes.IV = iv;`). A field of the object itself
/// (`this.iv = iv;`) keeps the value and is not a cipher.
pub(crate) fn takes_an_iv(line: &str) -> bool {
    static TAKES: LazyLock<Regex> = LazyLock::new(|| {
        re(concat!(
            r"\.Seal\b|\.Open\b|\bcipher\.New\w+|\bcreate(?:Cipheriv|Decipheriv)\b|\bEVP_(?:Encrypt|Decrypt|Cipher)Init",
            r"|\bcrypto_(?:secretbox|aead|box|stream)\w*|\b(?:IvParameterSpec|GCMParameterSpec)\b",
            r"|\.(?:encrypt|decrypt|Encrypt|Decrypt)\w*\s*\(|\bmodes\.\w+|\bAES\.new\b|\bCipher\s*\(",
            r"|\bNonce(?:::<[^>\n]*>)?::from_slice|\bAES_\w+_encrypt\b",
        ))
    });
    static SET: LazyLock<Regex> =
        LazyLock::new(|| re(r"\b(?P<on>\w+)\.(?:iv|IV|nonce)\s*=(?:[^=]|$)"));
    TAKES.is_match(line)
        || SET
            .captures_iter(line)
            .any(|c| !matches!(&c["on"], "this" | "self"))
}

/// What may be a buffer of zeros, anywhere in a text: where
/// [`ZERO_BUFFER`] is worth looking at. Plain words, which are searched
/// for in the whole of every file.
pub(crate) static ZEROS_HINT: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"new byte|ByteArray\(|Array\[Byte\]|\[\]byte,|0u8;|\[0;|\[0x00;|Buffer\.alloc\(|Uint8Array\(|bytearray\(",
        r"|\{0\}|\{ 0 \}|\{\};",
    ))
});

/// A key written in the call that takes it. The call says what the value
/// is, so no name is needed: `new SecretKeySpec("...".getBytes(), "AES")`,
/// `Fernet(b"...")`, `hash_hmac('sha256', $body, '...')`.
fn key_in_the_call() -> String {
    [
        r"(?:(?:\bSecretKeySpec|\b(?:aes|des)\.New(?:TripleDES)?Cipher|\bchacha20poly1305\.NewX?|::new_from_slice",
        r"|\bKey(?:::<(?u:[^>\n])*>)?::from_slice|\b(?:Fernet|AESGCM|AESCCM|AESSIV|AESOCB3|AESGCMSIV|ChaCha20Poly1305|SecretBox)",
        r"|\balgorithms\.(?:AES\d*|TripleDES|ChaCha20|Camellia|SM4|Blowfish|CAST5|SEED|IDEA|ARC4)",
        r"|\b(?:AES|DES3?|ChaCha20(?:_Poly1305)?|Salsa20|Blowfish)\.new",
        r"|\bnew\s+(?:AesGcm|AesCcm|ChaCha20Poly1305|HMAC[A-Z0-9]+)|\bAES_set_(?:en|de)crypt_key|\bSymmetricKey",
        r"|\b(?:Key|IV)\.from(?:Utf8|Base64|Base16))\s*\(\s*",
        r"|(?:\bcreate(?:Cipheriv|Decipheriv)|\bOpenSSL::HMAC\.\w*digest)\s*\(\s*{ARG}",
        r"|\bHMAC\s*\(\s*EVP_\w+\s*\(\s*\)\s*,\s*",
        r"|(?:\bhash_hmac|\bopenssl_(?:en|de)crypt|\bsodium_crypto_secretbox(?:_open)?",
        r"|\bEVP_(?:Encrypt|Decrypt|Cipher)Init(?:_ex2)?)\s*\(\s*{ARG}{ARG}",
        r"|\bEVP_(?:Encrypt|Decrypt|Cipher)Init_ex\s*\(\s*{ARG}{ARG}{ARG})",
        r#"(?:data:\s*|key\s*=\s*)?(?:{TO_BYTES}){0,2}&?(?:\(\s*(?:const\s+)?(?:unsigned\s+)?(?:char|uint8_t)\s*\*\s*\)\s*)?b?["'](?u:[^"'\n]){8,}["']"#,
    ]
    .concat()
    .replace("{TO_BYTES}", TO_BYTES)
    .replace("{ARG}", ARG)
}

/// A buffer of zeros, or a text, where a call takes the IV or the nonce:
/// `new IvParameterSpec(new byte[16])`, `Nonce::from_slice(&[0u8; 12])`,
/// `createCipheriv(alg, key, Buffer.alloc(16))`, `iv=bytes(16)`.
fn zeros_in_the_call() -> String {
    [
        r"(?:\b(?:IvParameterSpec|GCMParameterSpec)\s*\(\s*(?:{ARG})?{ZEROS}\s*\)",
        r"|\bcipher\.New(?:CBC(?:En|De)crypter|CTR|CFB(?:En|De)crypter|OFB)\s*\(\s*{ARG}{ZEROS}\s*\)",
        r"|\.Seal\s*\(\s*{ARG}{ZEROS}\s*,",
        r#"|\bX?Nonce(?:::<(?u:[^>\n])*>)?::from_slice\s*\(\s*(?:{ZEROS}|b"(?u:[^"\n]){8,}")"#,
        // The nonce is the first of the three arguments of an AEAD.
        r"|\.encrypt\s*\(\s*{ZEROS_SIZED}\s*,(?u:[^,\n])+,(?u:[^,\n])*\)",
        r"|\bmodes\.\w+\s*\(\s*{ZEROS_SIZED}",
        r"|\b(?:\w+_)?(?:iv|IV|nonce|NONCE)\s*=\s*{ZEROS_FOR_GOOD}",
        r"|\bcreate(?:Cipheriv|Decipheriv)\s*\((?u:[^\n])*,\s*{ZEROS_SIZED}\s*[,)]",
        r"|\.(?:Encrypt|Decrypt)\s*\(\s*new\s+byte\s*\[\s*\w+\s*\]\s*,(?u:[^,\n])+,(?u:[^,\n])+,",
        r"|\.IV\s*=\s*new\s+byte\s*\[\s*[\w.]+\s*\]\s*;",
        r"|\bNonce\s*\(\s*data:\s*Data\(\s*(?:repeating:\s*0\s*,\s*)?count:",
        r"|\bIV\.(?:fromLength|allZerosOfLength)\s*\()",
    ]
    .concat()
    .replace("{ZEROS_SIZED}", ZEROS_SIZED)
    .replace("{ZEROS_FOR_GOOD}", ZEROS_FOR_GOOD)
    .replace("{ZEROS}", ZEROS)
    .replace("{ARG}", ARG)
}

/// A word of the calls of [`key_in_the_call`], [`zeros_in_the_call`] and
/// [`salt_in_the_call`]. Plain words with no word boundary, as every gate
/// is: the gates of all the rules are searched as one pattern on every
/// line, and a boundary makes that search slow on a line that is not
/// ASCII.
const MATERIAL_IN_THE_CALL_GATE: &str = concat!(
    r"SecretKeySpec|NewCipher|NewTripleDESCipher|chacha20poly1305|from_slice|Fernet|AESGCM|AESCCM|AESSIV|AESOCB3",
    r"|ChaCha20|SecretBox|algorithms\.|\.new|Cipheriv|AesGcm|AesCcm|HMAC|EVP_|AES_set_|hash_hmac|openssl_",
    r"|sodium_crypto_secretbox|SymmetricKey|Key\.from|IV\.|ParameterSpec|cipher\.New|\.Seal|Nonce|\.encrypt",
    r"|modes\.|\.Encrypt|\.Decrypt|\.IV|iv\s*=|IV\s*=|nonce\s*=|NONCE\s*=|PBEKeySpec|scrypt|pbkdf2|Rfc2898|argon2",
);

/// A text where a derivation takes the salt:
/// `new PBEKeySpec(passphrase, "...".getBytes(), 65536, 256)`,
/// `scryptSync(passphrase, "...", 32)`.
fn salt_in_the_call() -> String {
    [
        r"(?:(?:\bPBEKeySpec|\b(?:scrypt|pbkdf2)(?:Sync)?|\bRfc2898DeriveBytes(?:\.Pbkdf2)?|\bscrypt\.Key",
        r"|\bargon2\.(?:ID)?Key)\s*\(\s*{ARG}|(?:\bpbkdf2_hmac|\bhash_pbkdf2|\bpbkdf2\.Key)\s*\(\s*{ARG}(?:{ARG})?)",
        r#"(?:{TO_BYTES}){0,2}b?["'](?u:[^"'\n$])+["']"#,
    ]
    .concat()
    .replace("{TO_BYTES}", TO_BYTES)
    .replace("{ARG}", ARG)
}

/// The most lines, after the one that starts it, that a value is read over.
const MAX_CONTINUATION_LINES: usize = 64;

/// The most bytes of a value that is read over several lines.
const MAX_CONTINUATION_BYTES: usize = 4096;

/// One of the words of [`KEY_NAME`], anywhere: what every line with such a
/// name has. The patterns about keys are large, and most lines have none of
/// these words.
static KEY_WORD: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)key|chave|nonce|iv|secret|seed|salt"));

/// The start of a value given to a name that says key material, with no
/// parenthesis before the name (a parameter is not a value):
/// `EXPORT_KEY = {`, `MASTER_KEY: [u8; 32] = [`, `"encryption_key": [`.
static KEY_VALUE_STARTS: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(
        r#"(?i)^[^()\n]*?{KEY_NAME}["']?[^\n=(){{}}]{{0,40}}(?:=(?:[^=]|$)|:(?:[^:]|$))"#
    ))
});

/// A list of groups that opens at the end of a line, with one group on each
/// of the next lines: the groups of Go's `crypto/tls`, the methods of Go's
/// `ssh`, and a block list in YAML (`curvePreferences:`, `ecdh_curves:`).
static GROUP_LIST_STARTS: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"(?:\bCurvePreferences\s*[:=]\s*\[\]tls\.CurveID\{|\bKeyExchanges\s*[:=]\s*\[\]string\{",
        r#"|(?i:\b(?:curve_?preferences|ecdh_curves)["']?\s*:))\s*$"#,
    ))
});

/// How a line that may open a block list of groups ends. Cheap to see, and
/// few lines pass it on to the pattern.
fn may_open_a_block_of_groups(end: &str) -> bool {
    let bytes = end.as_bytes();
    [&b"preferences:"[..], &b"curves:"[..]]
        .iter()
        .any(|suffix| {
            bytes.len() >= suffix.len()
                && bytes[bytes.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
        })
}

/// A value that starts on one line and goes on over the next ones: the bytes
/// of a key in a list that a formatter wraps, a list of groups with one name
/// on each line. The rules that read such a value see it whole, and report
/// it on the line where it starts.
pub(crate) struct Continued {
    /// The line, then the lines of its value with no comments, joined by
    /// spaces. The text of the line itself is unchanged, so an offset inside
    /// it is the same in both.
    pub text: String,
    /// The value is given to a name that says key material.
    keys: bool,
    /// The value is a list of key-exchange groups.
    groups: bool,
    /// The line names a setting whose value is on the next lines: an entry
    /// with `name` and `value`, a variable with its default.
    named: bool,
}

impl Continued {
    /// True when `rule` reads this value rather than the line alone.
    pub fn read_by(&self, rule: &str) -> bool {
        match rule {
            "hardcoded-key-or-nonce" | "hardcoded-key-bytes" => self.keys,
            "pqc-blocked-by-config" => self.groups,
            "secret-in-config" => self.named,
            _ => false,
        }
    }
}

/// A line that only names an entry, with a word for a secret in the name:
/// `- name: DB_PASSWORD`, `"name": "API_TOKEN",`. Its value is on the next
/// line.
static NAME_LINE: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(
        r#"^\s*(?:-\s+)?["']?name["']?\s*:\s*["']?[\w.\-]*{SECRET_WORD}[\w.\-]*["']?,?\s*$"#
    ))
});

/// The first line of a variable with a word for a secret in its name:
/// `variable "db_password" {{`.
static VARIABLE_STARTS: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(
        r#"^\s*variable\s+"[\w.\-]*{SECRET_WORD}[\w.\-]*"\s*\{{\s*$"#
    ))
});

/// Opening brackets less closing brackets in `text`, outside its strings.
fn nesting(text: &str) -> i32 {
    let bytes = text.as_bytes();
    let (mut depth, mut quote, mut i) = (0, 0u8, 0);
    while i < bytes.len() {
        let c = bytes[i];
        if quote != 0 {
            if c == b'\\' {
                i += 1;
            } else if c == quote {
                quote = 0;
            }
        } else {
            match c {
                // A quote with no second one after it is not a string (a
                // lifetime in Rust, an apostrophe).
                b'"' | b'\'' | b'`' if bytes[i + 1..].contains(&c) => quote = c,
                b'{' | b'[' | b'(' => depth += 1,
                b'}' | b']' | b')' => depth -= 1,
                _ => {}
            }
        }
        i += 1;
    }
    depth
}

/// A line of a value without the comment at its end, trimmed.
fn without_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let (mut quote, mut i) = (0u8, 0);
    while i < bytes.len() {
        let c = bytes[i];
        if quote != 0 {
            if c == b'\\' {
                i += 1;
            } else if c == quote {
                quote = 0;
            }
        } else if matches!(c, b'"' | b'\'' | b'`') && bytes[i + 1..].contains(&c) {
            quote = c;
        } else if (c == b'/' && bytes.get(i + 1) == Some(&b'/'))
            || (c == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()))
        {
            return line[..i].trim();
        }
        i += 1;
    }
    line.trim()
}

/// The value that starts on `line` and goes on over the next lines, when a
/// rule reads such values. `rest` is the text of the file from the end of
/// the line on.
pub(crate) fn continued(line: &str, rest: &str) -> Option<Continued> {
    // An entry named on this line: its value is the next line. The start
    // of the line says whether to look, which costs less than a search.
    let start = line.trim_start_matches([' ', '\t', '-', '"', '\'']);
    if start.starts_with("name") && NAME_LINE.is_match(line) {
        let next = rest.lines().nth(1).map(without_comment)?;
        if line.len() + next.len() + 1 > MAX_CONTINUATION_BYTES {
            return None;
        }
        return Some(Continued {
            text: format!("{line} {next}"),
            keys: false,
            groups: false,
            named: true,
        });
    }
    let end = line.trim_end();
    // A block list of YAML: one `- name` on each of the next lines.
    if may_open_a_block_of_groups(end) && GROUP_LIST_STARTS.is_match(line) {
        let mut text = String::from(line);
        for next in rest.lines().skip(1).take(MAX_CONTINUATION_LINES) {
            let part = without_comment(next);
            if !part.starts_with('-') || text.len() + part.len() + 1 > MAX_CONTINUATION_BYTES {
                break;
            }
            text.push(' ');
            text.push_str(part);
        }
        return Some(Continued {
            text,
            keys: false,
            groups: true,
            named: false,
        });
    }
    // What is cheap to see first: the line ends inside a value.
    let goes_on = match *end.as_bytes().last()? {
        b'{' | b'[' | b'(' | b'=' => true,
        b',' => nesting(end) > 0,
        // The brace of the list on the next line (`= new byte[]`).
        b']' => rest
            .lines()
            .nth(1)
            .is_some_and(|l| l.trim_start().starts_with('{')),
        _ => false,
    };
    if !goes_on {
        return None;
    }
    let keys = KEY_WORD.is_match(line) && KEY_VALUE_STARTS.is_match(line);
    let groups = GROUP_LIST_STARTS.is_match(line);
    let named = line.contains("variable") && VARIABLE_STARTS.is_match(line);
    if !keys && !groups && !named {
        return None;
    }
    let mut text = String::with_capacity(line.len() + 256);
    text.push_str(line);
    let mut depth = nesting(line);
    // `rest` starts with the end of the line: its first line is empty.
    for next in rest.lines().skip(1).take(MAX_CONTINUATION_LINES) {
        let part = without_comment(next);
        if text.len() + part.len() + 1 > MAX_CONTINUATION_BYTES {
            break;
        }
        text.push(' ');
        text.push_str(part);
        depth += nesting(part);
        if depth <= 0 {
            break;
        }
    }
    Some(Continued {
        text,
        keys,
        groups,
        named,
    })
}

/// Hybrid or post-quantum identifiers: a line naming one is not "classic only".
const PQ_CONTEXT: &str = r"(?i)(?:mlkem|ml-kem|ml_kem|kyber|sntrup|frodo|hqc)";

/// The gates of the rules that apply to a kind of file, as one pattern: a
/// line that it does not match passes the gate of none of them.
fn some_gate(kind: FileKind) -> Regex {
    let mut gates: Vec<String> = Vec::new();
    for rule in LINE_RULES.iter().filter(|r| r.scope.applies(kind)) {
        if let Some(gate) = &rule.gate {
            let gate = format!("(?:{})", gate.as_str());
            if !gates.contains(&gate) {
                gates.push(gate);
            }
        }
    }
    re(&gates.join("|"))
}

/// For the files that only the rules of any scope apply to.
static SOME_GATE: LazyLock<Regex> = LazyLock::new(|| some_gate(FileKind::Code));
/// For configuration files, which have rules of their own.
static SOME_GATE_IN_CONFIG: LazyLock<Regex> = LazyLock::new(|| some_gate(FileKind::Config));

/// True when the line passes the gate of some rule that applies to the
/// kind of file. Most lines pass none, and one search says so for all the
/// rules that have a gate.
pub(crate) fn passes_some_gate(line: &str, kind: FileKind) -> bool {
    match kind {
        FileKind::Config => SOME_GATE_IN_CONFIG.is_match(line),
        FileKind::Code | FileKind::Keys => SOME_GATE.is_match(line),
    }
}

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
            gate: None,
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
            gate: None,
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
            gate: None,
        },
        LineRule {
            id: "secret-in-config",
            re: re(&format!("{}|{URL_PASSWORD}", unquoted_value())),
            unless: None,
            scope: Scope::Config,
            redact: true,
            names_algorithm: false,
            classify_usage: false,
            accept: Some(|c, _| config_secret(c)),
            gate: Some(re(r"(?i)secret|pass|pwd|senha|token|key|://")),
        },
        LineRule {
            id: "secret-in-config",
            re: re(&named_value()),
            unless: None,
            scope: Scope::Config,
            redact: true,
            names_algorithm: false,
            classify_usage: false,
            accept: Some(|c, _| config_secret(c)),
            gate: Some(re(&format!(
                r#"{SECRET_WORD}[\w.\-]*>|name["']?\s*:\s*["']?[\w.\-]*{SECRET_WORD}|variable\s+""#
            ))),
        },
        LineRule {
            id: "hardcoded-secret",
            re: re(
                // The name is not the last part of a path
                // (`"dialogs/export/token": "text/export.html#id"`).
                r#"(?i)(?:^|[^\w.\-/])(?P<from>[\w.\-]*?(?:api[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key|access[_-]?token|auth[_-]?token|secret|token|password|passwd|pwd|senha)["']?\s*(?:[:=]|:[^=\n]{1,30}=|\s+[\w\[\]]{1,20}\s*=)\s*["'][^"'$\{\}<>\s]{10,}["'])"#,
            ),
            unless: Some(re(&format!("(?:{PLACEHOLDER})|(?:{SENTINEL})"))),
            scope: Scope::Any,
            redact: true,
            names_algorithm: false,
            classify_usage: false,
            accept: None,
            gate: Some(re(r"(?i)secret|token|passw|pwd|senha|key")),
        },
        // ------------------------------------------------------------ fixed keys
        LineRule {
            id: "hardcoded-secret",
            re: re(&format!("{}|{URL_PASSWORD}", default_value())),
            unless: None,
            scope: Scope::Any,
            redact: true,
            names_algorithm: false,
            classify_usage: false,
            accept: Some(|c, _| default_secret(c)),
            gate: Some(re(r"(?i)secret|pass|pwd|senha|token|key|://")),
        },
        LineRule {
            id: "hardcoded-secret",
            re: re(&named_forms()),
            unless: None,
            scope: Scope::Any,
            redact: true,
            names_algorithm: false,
            classify_usage: false,
            accept: Some(|c, _| secret_in_code(c)),
            gate: Some(re(&named_forms_gate())),
        },
        // The forms that a few words announce share one filter, so that
        // a line is read once for the three.
        LineRule {
            id: "hardcoded-secret",
            re: re(&format!(
                "{}|{}|{}",
                password_forms(),
                request_forms(),
                argument_forms()
            )),
            unless: None,
            scope: Scope::Any,
            redact: true,
            names_algorithm: false,
            classify_usage: false,
            accept: Some(|c, _| secret_in_code(c)),
            gate: Some(re(FORMS_GATE)),
        },

        LineRule {
            id: "hardcoded-key-or-nonce",
            re: re(&format!(
                r#"(?i){KEY_NAME}["']?\s*(?:[:=]|:[^=\n]{{1,30}}=|\s+[\w\[\]]{{1,20}}\s*=)\s*{HEX_DECODER}\[?(?:b?["'])?(?:0x)?[0-9a-f]{{32,}}"#,
            )),
            unless: None,
            scope: Scope::Any,
            redact: true,
            names_algorithm: false,
            classify_usage: false,
            accept: Some(|c, _| key_material(c)),
            gate: Some(KEY_WORD.clone()),
        },
        LineRule {
            id: "hardcoded-key-bytes",
            re: re(&[
                r"(?i){KEY_NAME}\b(?:[^\n]{0,40}?(?:",
                // Twelve bytes or more (the nonce of AES-GCM has twelve).
                r"(?:{BYTE}\s*,\s*){11,}{BYTE}",
                r"|(?:\\x[0-9a-f]{2}){12,}",
                // One byte repeated.
                r"|\[\s*0x[0-9a-f]{2}(?:u8)?\s*;\s*(?:1[6-9]|[2-9]\d|\d{3,})\s*\]",
                r"|bytes\(\s*\[\s*0x[0-9a-f]{2}\s*\]\s*\)\s*\*\s*\d{2,}",
                // Numbers in decimal, in what opens a list of bytes.
                r"|{BYTE_LIST_OPENS}(?:-?\d{1,3}\s*,\s*){11,}-?\d{1,3}\b)",
                // A text as the bytes of the key: an array of characters in
                // C, a literal of bytes, a text that is turned into bytes.
                r"|\[\d*\]\s*=\s*{TEXT}",
                r#"|(?:\[\w*\])?["']?(?:\s*,\s*\w+)?\s*(?::?=|:|:[^=\n]{1,30}=|\s+[\w\[\]]{1,20}\s*=)\s*(?:"#,
                r#"b["']\\x[0-9a-f]{2}["']\s*\*\s*\d{2,}"#,
                r"|\*?b{TEXT}|\[\]byte\(\s*{TEXT}",
                r"|{TEXT}\s*\.\s*(?:getBytes|toByteArray|encodeToByteArray|encode|as_bytes)\b",
                r"|[\w.]*(?:GetBytes|Buffer\.from|\.encode)\(\s*{TEXT}",
                // A text as it is, or given to a decoder: what it is
                // decides (see `key_material_or_text`).
                r#"|(?P<decoded>(?:{TO_BYTES}){1,3})?(?P<text>b?["'](?:[A-Za-z0-9+/_=-]{16,}|[^"'\n:%{}/\\$ ]{5,})["'])))"#,
            ]
            .concat()
            .replace("{TO_BYTES}", TO_BYTES)
            .replace("{KEY_NAME}", KEY_NAME)
            .replace("{BYTE_LIST_OPENS}", BYTE_LIST_OPENS)
            .replace("{BYTE}", BYTE)
            .replace("{TEXT}", TEXT)),
            unless: None,
            scope: Scope::Any,
            redact: true,
            names_algorithm: false,
            classify_usage: false,
            accept: Some(key_material_or_text),
            gate: Some(KEY_WORD.clone()),
        },
        // Key material written in the call that takes it.
        LineRule {
            id: "hardcoded-key-bytes",
            // Classes and boundaries of ASCII: the names of these calls
            // are ASCII, and the pattern is several times smaller.
            re: re(&format!(
                "(?-u)(?:{}|{}|{})",
                key_in_the_call(),
                zeros_in_the_call(),
                salt_in_the_call()
            )),
            unless: Some(re(PLACEHOLDER)),
            scope: Scope::Any,
            redact: true,
            names_algorithm: false,
            classify_usage: false,
            accept: None,
            gate: Some(re(MATERIAL_IN_THE_CALL_GATE)),
        },
        // ------------------------------------------------------------ quantum-vulnerable
        LineRule {
            id: "rsa",
            re: re(concat!(
                r"(?:\bRSA\.(?:generate|new|import_key|importKey|construct|Create)\b",
                r"|\brsa\.(?:generate_private_key|GenerateKey|GenerateMultiPrimeKey|EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15|newkeys|encrypt|decrypt)\b",
                r#"|KeyPairGenerator\.getInstance\(\s*"RSA"|Cipher\.getInstance\(\s*"RSA"#,
                r"|\bRsa(?:PrivateKey|PublicKey)\b|\bRSA_(?:generate_key(?:_ex)?|public_encrypt|private_decrypt|new)\b",
                r"|\bEVP_PKEY_RSA\b|\bRSACryptoServiceProvider\b|\bPKCS1_(?:OAEP|v1_5)\b|\b(?:RSA_|OPENSSL_)?PKCS1_OAEP_PADDING\b|\bRSA-OAEP\b",
                // OpenSSL 3: `EVP_RSA_gen(2048)`, `EVP_PKEY_Q_keygen(..., "RSA", ...)`.
                r#"|\bEVP_RSA_gen\b|\bEVP_PKEY_Q_keygen\([^)\n]*"RSA"|\bEVP_PKEY_CTX_set_rsa_keygen_bits\b"#,
                // A TLS suite with RSA key transport, by its registered name:
                // the session key travels under the RSA key of the server.
                r"|\b(?:TLS|SSL)_RSA_WITH_\w+",
                // The option of the tool that creates the key.
                r"|-keyalg\s+RSA\b|--key-type[=\s]+rsa\b",
                // The paddings of the Rust `rsa` crate, given to `encrypt`
                // and `decrypt`.
                r"|\bPkcs1v15Encrypt\b|\bOaep::new(?:_with_\w+)?\b",
                r#"|generateKeyPair(?:Sync)?\(\s*["']rsa["']|\bgenrsa\b|-newkey\s+rsa"#,
                r"|ssh-keygen\b[^\n]*-t\s*rsa\b|\bOPENSSL_KEYTYPE_RSA\b",
                // The key generators, the engine and the padding of other
                // libraries (Dart, Java, C#), and the key type and the
                // encryption algorithms of the Security framework (Swift).
                r"|\bRSAKey(?:Pair)?Gen\w*|\bRSAEngine\b|\bRSAEncryptionPadding\b",
                r"|\bkSecAttrKeyTypeRSA\b|\.rsaEncryption[A-Z]\w*",
                // Encryption with a public key in Ruby, PHP and Node.js,
                // which is RSA there: `key.public_encrypt(...)`,
                // `openssl_public_encrypt(...)`, `publicEncrypt(...)`.
                r"|(?i:\b(?:openssl_)?(?:public|private)_?(?:en|de)crypt\s*\())",
            )),
            // The definition of a suite, and the declaration of a function
            // of the API in a library, are not uses.
            unless: Some(re(&format!(
                r"{SUITE_DEFINITION}|\bfn\s+EVP_|#\s*define\s+EVP_RSA_gen\b|\bEVP_PKEY_CTX_set_rsa_keygen_bits\s*\(\s*EVP_PKEY_CTX\b|{API_DECLARATION}"
            ))),
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: None,
            gate: Some(re(RSA_GATE)),
        },
        // In a configuration file, the kind of key to create by the name of
        // the setting: `algorithm = "RSA"`, `keyAlgorithm: rsa`,
        // `key_type = "RSA_2048"`.
        LineRule {
            id: "rsa",
            re: re(
                &r#"(?i)(?:key[_-]?(?:algorithm|algo|alg|type)|algorithm)["']?\s*[:=]\s*["']?rsa(?:[_-]?\d\d\d\d)?{end}"#
                    .replace("{end}", END_OF_VALUE),
            ),
            unless: None,
            scope: Scope::Config,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: None,
            gate: Some(re(r"(?i)rsa")),
        },
        LineRule {
            id: "ecdh-dh",
            re: re(concat!(
                r"(?:\bECDHE?\b|(?i:\bx25519\b)|\bX448\b|\bx25519_dalek\b|\bX25519(?:PrivateKey|PublicKey)\b",
                r"|\bcreateECDH\b|\bcreateDiffieHellman(?:Group)?\b|\bDiffieHellman\b|\bECDiffieHellman(?:Cng)?\b",
                r#"|KeyAgreement\.getInstance\(\s*"(?:EC)?DH"|\bec\.ECDH\(\)|\becdh\.(?:P256|P384|P521|X25519)\(\)"#,
                r"|\bDH_generate_(?:key|parameters(?:_ex)?)\b|\bEVP_PKEY_(?:DH|X25519|X448)\b|\bECDH_compute_key\b",
                r"|\bffdhe(?:2048|3072|4096|6144|8192)\b|\bdh\.generate_parameters\b|(?i:\bcurve25519\b)",
                r"|\bdiffie-hellman-group[\w-]*|\becdh-sha2-nistp\d+\b",
                // The agreement itself in the Rust crates
                // (`secret.diffie_hellman(&peer)`), and the classical groups
                // of Go's `crypto/tls` by their constants.
                r"|\.diffie_hellman\s*\(|\btls\.CurveP(?:256|384|521)\b",
                // The generation of finite-field parameters.
                r"|\bopenssl\s+dhparam\b",
                // The agreement algorithms of a Rust library by their
                // constants, the computation of the shared secret in
                // OpenSSL, Ruby and PHP, and the DH keys of Ruby.
                r"|\bECDH_P(?:256|384)\b|(?i:(?:\b|_)dh_compute_key\s*\()|\bPKey::DH\b",
                // CryptoKit and the Security framework (Swift).
                r"|\bP(?:256|384|521)\.KeyAgreement\b|\bsharedSecretFromKeyAgreement\b|\.ecdhKeyExchange[A-Z]\w*",
                // The key types of PHP, and the boxes and the key exchange
                // of libsodium in any binding (`crypto_box_keypair()`,
                // `sodium_crypto_kx_client_session_keys(...)`): X25519.
                r"|\bOPENSSL_KEYTYPE_(?:DH|X25519|X448)\b|(?:\b|_)crypto_(?:box|kx|scalarmult)(?:_\w+)?\s*\()",
            )),
            unless: Some(re(&format!(r"{PQ_CONTEXT}|{API_DECLARATION}"))),
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: Some(not_a_signing_key),
            gate: Some(re(KEY_AGREEMENT_GATE)),
        },
        // A classical curve as the value of a setting of the groups, by the
        // names that say only a curve (`prime256v1`, `P-256`):
        // `ssl-ecdh-curve: "prime256v1"`, `-Djdk.tls.namedGroups=secp256r1`,
        // `SSL_CTX_set1_groups_list(ctx, "P-256:P-384")`,
        // `openssl s_server -groups P-256`, `curl --curves prime256v1`.
        LineRule {
            id: "ecdh-dh",
            re: re(concat!(
                r"(?i)(?:ssl[-_]ecdh[-_]curve|ssl_curve_list|ssl_groups|ecdh_?curves?|curve_?preferences",
                r"|named_?groups|set1_(?:groups|curves)_list|ec_curves|\s-(?:groups|curves)\s|--curves\s)",
                r"[^\n]*?\b(?:prime256v1|secp(?:256|384|521)r1|P-?(?:256|384|521))\b",
            )),
            unless: Some(re(PQ_CONTEXT)),
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: None,
            // Plain words, which cost less to look for on every line than
            // the same words in any case.
            gate: Some(re(r"curve|Curve|CURVE|groups|Groups|GROUPS")),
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
                // The algorithm constants of Go's `ssh` package
                // (`ssh.KeyAlgoED25519`, `ssh.CertAlgoRSAv01`), and the
                // signature paddings of the Rust `rsa` crate.
                r"|\bssh\.(?:Key|Cert)Algo(?:SK)?(?:ED25519|ECDSA(?:256|384|521)|RSA(?:SHA(?:256|512))?|DSA)(?:v01)?\b",
                r"|\bPkcs1v15Sign\b|\bPss::new(?:_with_salt)?\b",
                // C#: DSA, and the padding of an RSA signature. The RSA
                // signature schemes by their registered names.
                r"|\bDSA\.Create\b|\bDSA(?:CryptoServiceProvider|Cng|OpenSsl)\b|\bRSASignaturePadding\b",
                r"|\bRSASSA-(?:PSS|PKCS1-v1_5)\b",
                // CryptoKit and the Security framework (Swift).
                r"|\b(?:P(?:256|384|521)|Curve25519)\.Signing\b|\bkSecAttrKeyTypeEC(?:SECPrimeRandom|DSA)?\b",
                r"|\.(?:ecdsa|rsa)Signature[A-Z]\w*",
                // The key types of PHP, the signatures of libsodium
                // (Ed25519), and the elliptic-curve keys and the ECDSA
                // calls of OpenSSL.
                r"|\bOPENSSL_KEYTYPE_(?:EC|DSA|ED25519|ED448)\b|(?:\b|_)crypto_sign(?:_\w+)?\s*\(",
                r"|\bEVP_EC_gen\b|\bEVP_PKEY_(?:EC|DSA|ED25519|ED448)\b|\bECDSA_(?:do_)?(?:sign|verify)(?:_ex)?\b",
                r"|\bEC_KEY_(?:new_by_curve_name|generate_key)\b",
                r#"|["'](?:RS|PS|ES)(?:256|384|512)["'])"#,
            )),
            // Post-quantum or composite signatures, and curve names inside a
            // key-exchange group list (handled by ecdh-dh / pqc-blocked-by-config).
            unless: Some(re(&format!(
                r"{NOT_A_CLASSICAL_SIGNATURE}|{API_DECLARATION}"
            ))),
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: None,
            gate: Some(re(SIGNATURE_GATE)),
        },
        // In a configuration file, the names of the signature algorithms of
        // a token with no quotes, as the value of a setting:
        // `jwt.signature-algorithm=RS256`, `algorithm: ES256`,
        // `algorithms: [ES256, RS256]`.
        LineRule {
            id: "ecdsa-eddsa-dsa",
            re: re(
                r#"(?i:alg(?:orithm)?s?)["']?\s*[:=]\s*\[?\s*(?:RS|PS|ES)(?:256|384|512)\b"#,
            ),
            unless: Some(re(NOT_A_CLASSICAL_SIGNATURE)),
            scope: Scope::Config,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: None,
            gate: Some(re(r"[RPE]S(?:256|384|512)")),
        },
        // ------------------------------------------------------------ weak algorithms
        LineRule {
            id: "weak-cipher",
            re: re(concat!(
                r"(?:\b3DES\b|\bDES\b|(?:^|[^.\-\w])(?:A?RC4|RC2|ARCFOUR)\b|\bRc4(?:::|<)|\brc4::|\bEVP_(?:rc4|rc2|des)\w*",
                // The cipher inside the registered name of a TLS suite:
                // `TLS_RSA_WITH_3DES_EDE_CBC_SHA`, `TLS_ECDHE_RSA_WITH_RC4_128_SHA`.
                r"|\b(?:TLS|SSL)_\w+_WITH_(?:3DES_EDE|DES|DES40|RC4_(?:40|128)|RC2_CBC_40)_\w+",
                r"|(?i:\b(?:blowfish|tdea|desede|triple[_-]?des|des[_-]?ede3?|des-(?:cbc|ecb|cfb|ofb|ede3?-cbc))\b)",
                // A word that says cipher and the name, in either order. The
                // group marks the name: what holds it (a sentence, a
                // parameter) decides, not what holds the other word.
                r"|(?i:(?:cipher|crypt)\w*[^\n]{0,40}\b(?P<alg>des|a?rc4|rc2)\b|\b(?:des|a?rc4|rc2)\b[^\n]{0,40}(?:cipher|crypt)))",
            )),
            unless: Some(re(SUITE_DEFINITION)),
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: None,
            gate: None,
        },
        LineRule {
            id: "ecb-mode",
            // A Java transformation with the cipher alone has the mode of
            // the provider, which is ECB: `Cipher.getInstance("AES")`.
            re: re(concat!(
                r"(?i)(?:\bECB\b|_ECB\b|\bEcbMode\b|\bECBMode\b",
                r#"|\bCipher\.getInstance\(\s*"(?:AES|DES|DESede|TripleDES|Blowfish)"\s*[,)]"#,
                // The mode in the name of a call or of an option:
                // `aes.EncryptEcb(...)`, `kCCOptionECBMode`.
                r"|(?-i:\b(?:Try)?(?:Encrypt|Decrypt)Ecb\b|\bkCCOptionECBMode\b))",
            )),
            unless: None,
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: Some(a_mode_of_a_block_cipher),
            gate: None,
        },
        LineRule {
            id: "weak-hash",
            re: re(concat!(
                r"(?i)(?:\b(?:md4|md5|sha-?1)\b",
                // OpenSSL: `EVP_sha1()`, `EVP_md5_sha1()`, `SHA1_Init`, `MD5_Update`.
                r"|\bEVP_(?:md4|md5|sha1)(?:_sha1)?\b|\b(?:md4|md5|sha1)_(?:init|update|final|transform)\b",
                // Signature names, as a value: `"SHA1withRSA"`, `"MD5withRSA"`,
                // `sigalg = sha1WithRSAEncryption`.
                r#"|["'](?:md5|sha-?1)with(?:rsa|dsa|ecdsa)\w*["']|[:=]\s*(?:md5|sha-?1)with(?:rsa|dsa|ecdsa)\w*\s*$"#,
                // Classes: `SHA1Managed`, `MD5CryptoServiceProvider`, `CC_SHA1`.
                r"|\b(?:md5|sha1)(?:managed|cryptoserviceprovider|cng)\b|\bCC_(?:md4|md5|sha1)\b",
                // PHP: the digest of a file, as a call (`md5_file` is also
                // the name of a file of checksums).
                r"|(?-i:\b(?:md5|sha1)_file\s*\())",
            )),
            // HMAC with MD5 or SHA-1 is not a weak use (RFC 6151); a digest
            // value written down (lock files, manifests) and Git object ids
            // are data, not a use. Checksums, ETags and cache keys are
            // reported as non-security use instead (see `usage`).
            // The declaration of a function of the API is not a call of it:
            // `pub fn EVP_sha1() -> *const EVP_MD;`, `EVP_sha1(void)`,
            // `int SHA1_Init(SHA_CTX *c);`.
            unless: Some(re(concat!(
                r#"(?i)(?:hmac|\bgit\b|(?:md5|sha-?1)["']?\s*[:=]\s*["']?[0-9a-f]{32,40}\b"#,
                r"|\bfn\s+(?:EVP_|MD4_|MD5_|SHA1_)|\bEVP_(?:md4|md5|sha1)\w*\s*\(\s*void\s*\)|#\s*define\s+_?(?:EVP_(?:md4|md5|sha1)|(?:MD4|MD5|SHA1)_)",
                r"|\b(?:md4|md5|sha1)_(?:init|update|final|transform)\s*\([^)\n]*\b(?:sha_ctx|md5_ctx|md4_ctx)\b)",
            ))),
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: true,
            accept: None,
            gate: None,
        },
        // ------------------------------------------------------------ tls / ssh config
        LineRule {
            id: "tls-verification-disabled",
            re: re(concat!(
                r"(?i)(?:",
                // Libraries and runtimes.
                r#"\bverify\s*=\s*False\b|rejectUnauthorized["']?\s*[:=]\s*false\b"#,
                r"|\bCERT_NONE\b|NODE_TLS_REJECT_UNAUTHORIZED[^\n]{0,4}0",
                r"|danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true|_create_unverified_context",
                r"|(?:set_verify\w*|conf_authmode)\s*\([^\n]*VERIFY_NONE\b|verify_mode\s*[:=]>?\s*[\w:.]*VERIFY_NONE\b",
                r"|SslVerifyMode::NONE\b|tls_insecure_set\s*\(\s*True\b",
                r#"|(?:\b|_)SSL_VERIFY(?:PEER|HOST)["']?\s*(?:,|[:=]>?)\s*(?:0L?|false)\b"#,
                r#"|checkServerIdentity["']?\s*[:=]\s*(?:function\s*)?\([^)\n]*\)\s*(?:=>\s*(?:undefined|null|true|\{\s*\})|\{\s*\})"#,
                // A trust manager or a verifier that accepts everything.
                r"|checkServerTrusted\s*\([^)\n]*\)\s*(?:throws\s+[\w.]+\s*)?(?:\{\s*\}|=\s*Unit\b)",
                r"|HostnameVerifier\b[^\n;]*->\s*true\b",
                r"|\b(?:NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier|TrustAllStrategy|InsecureTrustManagerFactory|NonValidatingFactory)\b",
                r"|DangerousAcceptAnyServerCertificateValidator|Certificate(?:Custom)?ValidationCallback\b[^\n]*(?:=>\s*true\b|\breturn\s+true\b|\{\s*\$true\s*\})",
                r"|-SkipCertificateCheck\b|set_verify_block\s*\([^\n]*\bcomplete\w*\s*\(\s*true\s*\)",
                r"|onBadCertificate\s*:[^\n]*=>\s*true\b",
                // The options of TLS given as a map with `verify` set to
                // off (Ruby), `verify_none` of Erlang and Elixir, and the
                // option of the HTTP client under them.
                r"|\bssl(?:_options|_opts)?\s*(?:=>?|:)\s*\{[^}\n]*\bverify\s*(?:=>|:)\s*false\b",
                r"|\bverify\s*(?:=>|[:,])\s*:?verify_none\b|\bhackney\s*:\s*\[[^\]\n]*:insecure\b",
                // The mail session of Java: every host trusted, and the
                // identity of the server not checked.
                r#"|\.ssl\.trust["']?\s*[=:,]\s*["']?\*|check[-_]?server[-_]?identity["']?\s*[:=,]\s*["']?(?:false|no|off|0)\b"#,
                r"|badCertificateCallback\s*=[^\n]*=>\s*true\b",
                r"|allows?Invalid(?:SSL)?Certificates?\s*[:=]\s*(?:true|yes)\b|validatesDomainName\s*=\s*(?:false|no)\b",
                // Settings, by name: verification set to off...
                r#"|(?:\b|_)(?:(?:verify|validate)[-_]?(?:tls|ssl|certs?|certificates?|peer(?:[-_]?name)?|host(?:name)?|server[-_]?cert(?:ificate)?)|check[-_]?(?:hostname|certs?|certificates?|tls|ssl))["']?\s*[:=]>?\s*["':]?(?:false|no|off|0)\b"#,
                r#"|(?:\b|_)(?:tls|(?:open)?ssl|certs?|certificates?)[-_.]?(?:(?:server|peer|certs?|certificates?)[-_]?)?(?:verify|verification|validation)(?:[-_]?(?:peer|host(?:name)?|mode|certs?|certificates?|server[-_]?cert(?:ificate)?))?["']?\s*[:=]>?\s*["':]?(?:false|no|off|0|none)\b"#,
                r#"|(?:\b|_)verification[-_]?mode["']?\s*[:=]\s*["']?none\b|(?:\b|_)ssl_cert_reqs["']?\s*[:=]\s*["']?none\b"#,
                r#"|strict[-_]?ssl["']?(?:\s*[:=]\s*|\s+)["']?false\b|http\.sslVerify\s+["']?false\b"#,
                r#"|\bVerify-(?:Peer|Host)\s+["']?false\b|(?:\b|_)tls_reqcert\s*[=\s]\s*(?:never|allow)\b|\bOPT_X_TLS_NEVER\b"#,
                r#"|ssl\.endpoint\.identification\.algorithm["']?\s*[,:=]\s*(?:""|'')?\s*[);]*\s*$"#,
                // ...or the skipping of it set to on.
                r#"|(?:\b|_)(?:insecure[-_]?skip[-_]?(?:tls[-_]?)?verify|skip[-_]?(?:tls|ssl|cert(?:ificate)?s?)[-_]?(?:verify|verification|validation|check)|(?:tls|ssl)[-_]?(?:skip[-_]?verify|no[-_]?verify|insecure(?:[-_]?skip[-_]?verify)?)|no[-_]?verify[-_]?ssl|(?:disable|no)[-_]?(?:tls|ssl|cert(?:ificate)?s?)[-_]?(?:verify|verification|validation|check)|allow[-_]?self[-_]?signed)["']?\s*[:=]>?\s*["']?(?:true|yes|on|1)\b"#,
                r#"|(?:tls|ssl)AllowInvalid(?:Certificates|Hostnames)\s*[:=]\s*["']?true\b|TrustServerCertificate["']?\s*[:=]\s*["']?(?:true|yes)\b"#,
                r"|[?&]tls=skip-verify\b|trust_chain_verification\s*:\s*ACCEPT_UNTRUSTED\b|\bDONT_VERIFY_(?:PEER|DOMAIN)\b",
                // Command-line flags and environment variables.
                r#"|--no-check-certificate\b|--no-verify-ssl\b|--insecure-skip-tls-verify(?:=true)?(?:[\s"']|$)|--skip-(?:ssl|tls)-(?:validation|verify|verification)\b"#,
                r"|--(?:skip|disable)-ssl-verify-server-cert\b|--kubelet-insecure-tls\b",
                r"|PYTHONHTTPSVERIFY[^\n]{0,4}0|GIT_SSL_NO_VERIFY",
                // A proxy that does not verify the server behind it: nginx,
                // Apache httpd and HAProxy (on a `bind` line, `verify none`
                // is about client certificates, which are optional).
                r"|^\s*(?:proxy|grpc|uwsgi)_ssl_verify\s+off\s*;",
                r#"|proxy-ssl-verify["']?\s*:\s*["']?off\b|^\s*tls_insecure_skip_verify\s*$"#,
                r"|^\s*SSLProxy(?:Verify\s+none|CheckPeer(?:Name|CN|Expire)\s+off)\b",
                r"|^\s*(?:server|default-server|server-template)\s[^\n#]*\bverify\s+none\b",
                r"|^\s*ssl-server-verify\s+none\b)",
            )),
            // A line that only imports one of the names above (the line
            // that uses it is the one to report), and a setting that
            // skips verification set to off: `skip_tls_verify = false`.
            unless: Some(re(concat!(
                r"^\s*(?:import|from|using|use)\s[^(={]*$",
                r#"|(?i:(?:\b|_)(?:skip|disable|insecure|no|dont)[-_][\w-]*["']?\s*[:=]>?\s*["':]?(?:false|no|off|0|none)\b)"#,
                // What the runtime can do, not what the program asks for.
                r"|(?i:(?:\b|_)(?:can|has|have|supports?)_(?:verify|validate|check)\w*\s*=)",
            ))),
            scope: Scope::Any,
            redact: false,
            names_algorithm: false,
            classify_usage: false,
            accept: None,
            // Every alternative above has one of these words.
            gate: Some(re(
                r"(?i)verif|valid|cert|insecure|unauthorized|trust|strict|identi|signed|check|tls_never",
            )),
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
            gate: None,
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
            gate: None,
        },
        LineRule {
            id: "tls-legacy-version",
            re: re(concat!(
                r"(?:\bSSLv[23]\b|\bTLSv1(?:\.[01])?\b(?:[^.\d]|$)|\bPROTOCOL_TLSv1(?:_1)?\b",
                r"|(?:Min|Max)Version\s*[:=]\s*tls\.Version(?:TLS1[01]|SSL30)\b|set_(?:min|max)_proto_version\s*\([^\n]*\b(?:TLS1|TLS1_1|SSL3)_VERSION\b",
                r"|\bTLSVersion\.TLSv1(?:_1)?\b",
                // The methods of OpenSSL that fix an old version, in C and
                // by their names in Node.js, and the versions of libcurl.
                r"|\b(?:TLSv1(?:_1)?|SSLv[23])_(?:client_|server_)?method\b",
                r"|\bCURL_SSLVERSION_(?:SSLv[23]|TLSv1_[01]|MAX_TLSv1_[01])\b",
                // .NET and PowerShell, where `Tls` alone is TLS 1.0.
                r"|\bSslProtocols\.(?:Ssl[23]|Tls|Tls11)\b|\bSecurityProtocolType(?:\]::|\.)(?:Ssl3|Tls|Tls11)\b",
                r"|-SslProtocol\s+(?:Ssl3|Tls|Tls11)\b",
                // OkHttp and Boost.Asio.
                r"|\bTlsVersion\.(?:TLS_1_[01]|SSL_3_0)\b|\bcontext(?:_base)?::(?:sslv[23]|tlsv11?)(?:_client|_server)?\b",
                // Swift: the lowest version of a session and of a connection.
                r"|ProtocolVersion\s*=\s*\.(?:TLSv1[01]|SSLv3)\b|_tls_protocol_version\s*\([^\n]*\.TLSv1[01]\b",
                r"|SupportedProtocol\s*=\s*\.(?:sslProtocol[23]|tlsProtocol11?)\b",
                // Ruby.
                r"|\bSSL::(?:SSL[23]|TLS1(?:_1)?)_VERSION\b|\b(?:min|max)_version\s*(?:=>?|:)\s*:(?:TLS1(?:_1)?|SSL[23])\b",
                // Erlang and Elixir: a list of versions with an old one.
                r#"|\bversions\s*[:,]\s*\[[^\]\n]*(?:\btlsv1\s*[,\]]|["']tlsv1(?:\.1)?["']|\bsslv3\b)"#,
                // Command lines: curl and Node.js.
                r"|(?:^|\s)--(?:tlsv1\.[01]|sslv[23])\b|--tls-max\s+1\.[01]\b|--tls-min-v1\.[01]\b)",
            )),
            // A line that takes the old versions out, and the declaration
            // of a method in the library that has it.
            unless: Some(re(&format!(
                r"{LEGACY_VERSION_REMOVED}|(?-i:\bSSL_METHOD\s*\*\s*\w+_method\b)"
            ))),
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: Some(not_compared),
            // Every alternative above has one of these words.
            gate: Some(re("(?i)tls|ssl")),
        },
        // In a configuration file, the lowest version by the name of the
        // setting (`min_tls_version = "1.0"`,
        // `minimum_protocol_version = "TLSv1_2016"`) and a policy named for
        // the oldest version it accepts.
        LineRule {
            id: "tls-legacy-version",
            re: re(&concat!(
                r#"(?i)(?:{min}["']?\s*[:=]\s*["']?(?:TLS|SSL)?[_\-]?v?1(?:[._][01])?(?:_\d\d\d\d)?{end}"#,
                r"|policy-tls(?:13)?-?1-[01]\b)",
            )
            .replace("{min}", &version_setting("min"))
            .replace("{end}", END_OF_VALUE)),
            unless: Some(re(LEGACY_VERSION_REMOVED)),
            scope: Scope::Config,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: None,
            gate: Some(re(r"(?i)tls|ssl|protocol")),
        },
        LineRule {
            id: "pqc-blocked-by-config",
            re: re(concat!(
                r"(?:\bssl_ecdh_curve\s+\S|SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+\S",
                r"|\bssl-default-(?:bind|server)-curves\s+\S|(?i:^\s*KexAlgorithms\s+[^\s+\-^])",
                r"|\bCurvePreferences\s*:\s*\[\]tls\.CurveID\{|jdk\.tls\.namedGroups\s*=|\becdhCurve\s*:\s*\S|\bset_ecdh_curve\s*\(",
                // The highest version below TLS 1.3, which has the hybrid groups.
                r"|\bMaxVersion\s*[:=]\s*tls\.VersionTLS1[012]\b|\b(?:ssl_)?maximum_version\s*=\s*(?:ssl\.)?TLSVersion\.TLSv1(?:_[12])?\b",
                r#"|\bmaxVersion\s*:\s*["']TLSv1(?:\.[012])?["']|set_max_proto_version\s*\([^\n]*\bTLS1(?:_[12])?_VERSION\b)"#,
            )),
            // `auto` leaves the choice of the groups to the library.
            unless: Some(re(&format!(
                r#"{PQ_CONTEXT}|\becdhCurve\s*:\s*["']auto["']"#
            ))),
            scope: Scope::Any,
            redact: false,
            names_algorithm: false,
            classify_usage: false,
            accept: None,
            gate: None,
        },
        // The same as other runtimes, libraries and command lines write it:
        // the groups pinned, TLS 1.3 left out, the hybrid group turned off.
        // One entry, so that one gate is looked for on each line.
        LineRule {
            id: "pqc-blocked-by-config",
            re: re(concat!(
                // --- The groups. A call counts when the list is written in
                // it: a variable says nothing about what the list holds.
                // The rest of the line is captured, for the hybrid group
                // that the list may have.
                // Java, Node, OpenSSL and libcurl in C, Ruby.
                r#"(?:(?:\.setNamedGroups\s*\([^\n"]*"|\btls\.DEFAULT_ECDH_CURVE\s*=\s*["']"#,
                r#"|\bSSL(?:_CTX)?_set1_(?:groups|curves)_list\s*\([^\n"]*"|\bCURLOPT_SSL_EC_CURVES\b[^\n"']*["']"#,
                r#"|\.ecdh_curves\s*=\s*["']"#,
                // Go: the groups of a `tls.Config` by assignment, and the
                // key exchange methods of `ssh`.
                r"|\bCurvePreferences\s*=\s*\[\]tls\.CurveID\{|\bKeyExchanges\s*[:=]\s*\[\]string\{",
                // A list of SSH methods given to a name that says key
                // exchange: `kex_algs=["curve25519-sha256"]`.
                r#"|(?i:\bkex(?:_?alg\w*)?["']?\s*[:=]\s*[\[(]\s*["'](?:curve25519-|ecdh-sha2-|diffie-hellman-))"#,
                // Command lines.
                r"|\bopenssl\s+s_(?:server|client)\b[^\n]*\s-(?:groups|curves)\s+\S|\bcurl\b[^\n]*\s--curves\s+\S",
                r"|-o\s*KexAlgorithms=[^\s+\-^])(?P<groups>[^\n]*)",
                // --- The versions.
                // Java: the protocols of a socket, of an engine, of the
                // clients of the process.
                r"|\.set(?:Enabled)?Protocols\s*\((?P<p1>[^\n]*)",
                r#"|(?:\b|-D)(?:jdk\.tls\.(?:client|server)\.protocols|https\.protocols)\s*=\s*(?P<p2>[^\s"']+)"#,
                r#"|\bsetProperty\s*\(\s*"(?:jdk\.tls\.(?:client|server)\.protocols|https\.protocols)"\s*,\s*"(?P<p5>[^"\n]*)""#,
                // A context of one version, which leaves TLS 1.3 out for
                // the clients made from it, and the versions of OkHttp.
                r#"|\bSSLContext\.getInstance\(\s*"(?:TLSv1(?:\.[012])?|SSLv[23])""#,
                r"|\.tlsVersions\s*\((?P<p6>[^\n]*)",
                // .NET and PowerShell.
                r"|\b(?:Enabled)?SslProtocols\s*=\s*(?P<p3>[^;\n]+)|\bSecurityProtocol\s*=\s*(?P<p4>[^;\n]+)",
                r"|-SslProtocol\s+(?P<p7>[\w,]+)",
                // The methods of OpenSSL that fix a version, in C, and the
                // contexts of Boost.Asio.
                r"|\b(?:TLSv1(?:_[12])?|SSLv[23])_(?:client_|server_)?method\s*\(",
                r"|\bcontext(?:_base)?::(?:sslv[23]|tlsv1[12]?)(?:_client|_server)?\b",
                // Erlang and Elixir, Perl, wget.
                r"|\bversions\s*[:,]\s*\[(?P<p8>[^\]\n]*)\]",
                r#"|\bSSL_version\s*=>\s*["'](?P<p9>[^"'\n]*)|--secure-protocol=(?:TLSv1(?:_[12])?|SSLv[23])\b"#,
                // Node.
                r#"|\btls\.DEFAULT_MAX_VERSION\s*=\s*["']TLSv1(?:\.[012])?["']"#,
                r#"|\bsecureProtocol\s*:\s*["'](?:TLSv1(?:_[12])?|SSLv[23])_(?:server_|client_)?method["']|--tls-max-v1\.[012]\b"#,
                // The option of OpenSSL, set in C, Node, Python or Ruby.
                r"|[Oo]ptions\s*(?:\(|[:=|])[^\n]*?(?:\b|_)OP_NO_TLSv1_3\b",
                // Python: a context of one version.
                r"|\b(?:SSLContext\s*\(|ssl_version\s*=|protocol\s*=)\s*(?:ssl\.)?PROTOCOL_(?:TLSv1(?:_[12])?|SSLv[23])\b",
                // Ruby.
                r"|\.max_version\s*=\s*(?:OpenSSL::SSL::TLS1(?:_[12])?_VERSION|:TLS1(?:_[12])?\b)|\.ssl_version\s*=\s*:(?:TLSv1(?:_[12])?|SSLv[23])\b",
                // libcurl and command lines.
                r"|\bCURL_SSLVERSION_MAX_TLSv1_[012]\b|\bcurl\b[^\n]*\s--tls-max\s+1\.[012]\b",
                r"|\bopenssl\s+s_(?:server|client)\b[^\n]*\s-no_tls1_3\b",
                // The Go runtime: the hybrid group turned off for the process.
                r"|\bGODEBUG\b[^\n]*\btls(?:mlkem|kyber)=0\b)",
            )),
            // The definition of a constant, and an option that is cleared.
            unless: Some(re(concat!(
                r"(?:#\s*define|\bconst)\s+\w*(?:OP_NO_TLSv1_3|SSLVERSION_MAX_TLSv1_[012])\b",
                r"|clear_options\b|\bCURL_SSLVERSION_MAX_TLSv1_[012]\s*[=:]|\bSSL_METHOD\s*\*\s*\w+_method\b",
            ))),
            scope: Scope::Any,
            redact: false,
            names_algorithm: false,
            classify_usage: false,
            accept: Some(|c, _| blocks_the_hybrid_in_code(c)),
            gate: Some(re(concat!(
                r"NamedGroups|ECDH_CURVE|set1_|EC_CURVES|ecdh_curves|CurvePreferences|KeyExchanges|kex|Kex|KEX",
                r"|openssl|curl|Protocols|protocols|MAX_VERSION|max_version|ssl_version|secureProtocol|tls-max",
                r"|NO_TLSv1_3|PROTOCOL_|SecurityProtocol|SslProtocol|SSLVERSION_MAX|GODEBUG",
                r"|getInstance|tlsVersions|_method|context|versions|SSL_version|secure-protocol|setProperty",
            ))),
        },
        // In a configuration file, the same by the name of the setting: the
        // groups (`ssl-ecdh-curve: "prime256v1"`), the highest version
        // (`max_tls_version = "1.2"`), and a list of protocols with no
        // TLS 1.3 (`ssl-protocols: "TLSv1.2"`,
        // `server.ssl.enabled-protocols=TLSv1.1,TLSv1.2`).
        LineRule {
            id: "pqc-blocked-by-config",
            re: re(&concat!(
                r#"(?i)(?:\bssl[-_]ecdh[-_]curve["']?\s*[:=]\s*["']?[a-z0-9]"#,
                // The groups by the names other servers give the setting,
                // when the value starts with a classical one. The list can
                // be a block of YAML, read with the line.
                r#"|(?:\bssl_curve_list|\bssl_groups|\becdh_curves|\bcurve_?preferences|^\s*curves)["']?\s*[:=]\s*["'\[]?\s*(?:-\s+)?{group}"#,
                r#"|{max}["']?\s*[:=]\s*["']?(?:TLS|SSL)?[_\-]?v?1(?:[._][012])?(?:_\d\d\d\d)?{end}"#,
                // `maxVersion: VersionTLS12`: the name says no protocol, so
                // the value has to.
                r#"|\bmax[-_]?version["']?\s*[:=]\s*["']?(?:Version)?TLS[_\-]?v?1(?:[._]?[012])?{end}"#,
                // A list of protocols: by a name with `ssl` or `tls` in it,
                // `tls_version = TLSv1.2`, `tls-protocols "TLSv1.2"`, and
                // `<SSLHostConfig protocols="TLSv1.2">`.
                r#"|(?P<key>(?:[\w.\-]*(?:ssl|tls)[\w.\-]*protocols?|\btls[-_]versions?)["']?\s*[:=]"#,
                r#"|\btls-protocols\s|<SSLHostConfig\b[^>\n]*?\bprotocols\s*=|^\s*(?:enabled[-_]protocols|algorithm)["']?\s*:)\s*(?P<protocols>[^\n#]+))"#,
            )
            .replace("{max}", &version_setting("max"))
            .replace("{group}", CLASSICAL_GROUP)
            .replace("{end}", END_OF_VALUE)),
            // `auto` leaves the choice of the groups to the library.
            unless: Some(re(&format!(
                r#"{PQ_CONTEXT}|ecdh[-_]curve["']?\s*[:=]\s*["']?auto\b"#
            ))),
            scope: Scope::Config,
            redact: false,
            names_algorithm: false,
            classify_usage: false,
            accept: Some(|c, _| leaves_tls13_out(c)),
            gate: Some(re(r"(?i)max|ecdh|protocol|curve|groups|tls[-_]version|tlsv1")),
        },
        // ------------------------------------------------------------ randomness
        LineRule {
            id: "weak-randomness",
            re: re(&format!(
                r"(?i)(?P<word>key|token|secret|passw|pwd|nonce|salt|seed|otp|senha|chave|\biv\b)\w*[^\n]{{0,60}}{}",
                non_crypto_rng()
            )),
            unless: None,
            scope: Scope::Any,
            redact: false,
            names_algorithm: false,
            classify_usage: false,
            accept: Some(drawn_for_a_secret),
            gate: Some(re(NON_CRYPTO_RNG_GATE)),
        },
        // ------------------------------------------------------------ signals
        LineRule {
            id: "pqc-adoption",
            re: re(concat!(
                r"(?:\bX25519MLKEM768\b|\bSecP256r1MLKEM768\b|\bSecP384r1MLKEM1024\b|\bmlkem768x25519-sha256\b",
                r"|\bsntrup761x25519-sha512\b|(?i:\bml[_-]?kem[_-]?(?:512|768|1024)\b)|(?i:\bml[_-]?dsa[_-]?(?:44|65|87)\b)",
                r"|(?i:\bslh[_-]?dsa[_-]?(?:sha2|shake))|(?i:\b(?:fn[_-]?dsa|falcon)[_-]?(?:512|1024)\b)",
                r"|(?i:\bhqc[_-]?(?:128|192|256)\b)",
                // The family alone, as the name a provider is asked for:
                // `KEM.getInstance("ML-KEM")`.
                r#"|getInstance\(\s*"(?:ML-KEM|ML-DSA|SLH-DSA)")"#,
            )),
            unless: None,
            scope: Scope::Any,
            redact: false,
            names_algorithm: true,
            classify_usage: false,
            accept: None,
            gate: None,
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

    /// The text of every file under `dir` that is text.
    fn texts_under(dir: &std::path::Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).expect("a directory of fixtures") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                texts_under(&path, out);
            } else if let Ok(text) = std::fs::read_to_string(&path) {
                out.push(text);
            }
        }
    }

    /// The one pattern made of the gates says, for every line of the
    /// fixtures of the rules and for each kind of file, what the gates say
    /// one by one.
    #[test]
    fn the_gates_as_one_pattern_say_what_each_gate_says() {
        let fixtures =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rules");
        let mut texts = Vec::new();
        texts_under(&fixtures, &mut texts);
        let (mut lines, mut passed) = (0, 0);
        for kind in [FileKind::Code, FileKind::Config, FileKind::Keys] {
            for line in texts.iter().flat_map(|t| t.lines()) {
                let one_by_one = LINE_RULES
                    .iter()
                    .filter(|r| r.scope.applies(kind))
                    .filter_map(|r| r.gate.as_ref())
                    .any(|g| g.is_match(line));
                assert_eq!(passes_some_gate(line, kind), one_by_one, "{kind:?}: {line}");
                lines += 1;
                passed += usize::from(one_by_one);
            }
        }
        // The sample has lines of both kinds, or it would show nothing.
        assert!(passed > 100 && lines - passed > 100, "{passed} of {lines}");
    }

    /// A gate has no word boundary: the gates of all the rules are searched
    /// as one pattern on every line, and a boundary makes that search
    /// several times slower on a line that is not ASCII.
    #[test]
    fn no_gate_has_a_word_boundary() {
        for rule in LINE_RULES.iter() {
            if let Some(gate) = &rule.gate {
                for slow in [r"\b", r"\B"] {
                    assert!(
                        !gate.as_str().contains(slow),
                        "the gate of {} has `{slow}`: {}",
                        rule.id,
                        gate.as_str()
                    );
                }
            }
        }
    }

    /// The digest of a file in PHP is a call of its own.
    #[test]
    fn the_digest_of_a_file_in_php() {
        assert!(fires("weak-hash", "return md5_file($path);"));
        assert!(fires(
            "weak-hash",
            "return sha1_file($left) === sha1_file($right);"
        ));
        assert!(!fires("weak-hash", "with open(name) as md5_file:"));
        assert!(!fires("weak-hash", "MD5_FILE = 'sums'"));
        assert!(!fires("weak-hash", "'md5_file',"));
    }

    /// Key material written where a call takes it, and a key as a text.
    #[test]
    fn key_material_in_the_call_and_as_text() {
        const B64: &str = "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=";
        const TEXT: &str = "Tq4Wm8Zx2Lc6Vb0Nr5Kj9Hd3Gf7Sp1Ya";
        let fill = |line: &str| line.replace("{B64}", B64).replace("{TEXT}", TEXT);
        for line in [
            // A text where the call takes the key.
            r#"SecretKeySpec key = new SecretKeySpec("{TEXT}".getBytes(StandardCharsets.UTF_8), "AES");"#,
            r#"val key = SecretKeySpec(Base64.getDecoder().decode("{B64}"), "AES")"#,
            r#"mac.init(new SecretKeySpec("{TEXT}".getBytes(StandardCharsets.US_ASCII), "HmacSHA256"));"#,
            r#"block, err := aes.NewCipher([]byte("{TEXT}"))"#,
            r#"let cipher = Aes256Gcm::new_from_slice(b"{TEXT}").expect("a key of 32 bytes");"#,
            r#"return Fernet(b"{B64}").encrypt(note)"#,
            r#"aead = AESGCM(b"{TEXT}")"#,
            r#"const cipher = createCipheriv("aes-256-gcm", "{TEXT}", iv);"#,
            r#"using var aes = new AesGcm(Convert.FromBase64String("{B64}"));"#,
            r#"using var mac = new HMACSHA256(Encoding.ASCII.GetBytes("{TEXT}"));"#,
            r#"EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, (const unsigned char *)"{TEXT}", nonce);"#,
            r#"return hash_hmac('sha256', $body, '{TEXT}');"#,
            r#"OpenSSL::HMAC.hexdigest("SHA256", "{TEXT}", body)"#,
            r#"let key = SymmetricKey(data: Data("{TEXT}".utf8))"#,
            r#"private static let notesKey = SymmetricKey(data: Data(base64Encoded: "{B64}")!)"#,
            r#"final key = Key.fromUtf8('{TEXT}');"#,
            // A text that a decoder is given, and one that reads as
            // generated, under a name that says key.
            r#"byte[] importKey = Base64.getDecoder().decode("{B64}");"#,
            r#"importKey, err := base64.StdEncoding.DecodeString("{B64}")"#,
            r#"let import_key = STANDARD.decode("{B64}").expect("base64");"#,
            r#"EXPORT_KEY = base64.b64decode("{B64}")"#,
            r#"$importKey = base64_decode('{B64}');"#,
            r#"cipher.key = Base64.strict_decode64("{B64}")"#,
            r#"private static final String NOTES_KEY = "{TEXT}";"#,
            r#"static const std::string kExportKey = "{TEXT}";"#,
            r#"private const NOTES_KEY = '{TEXT}';"#,
            r#"ENCRYPTION_KEY = "{TEXT}""#,
            r#"aes-key: "{TEXT}""#,
            // Zeros, or a text, where the call takes the IV or the nonce.
            "cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, new byte[12]));",
            "cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(new byte[16]));",
            "cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, ByteArray(12)))",
            "cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, new Array[Byte](12)))",
            "cipher.NewCBCEncrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(out, padded)",
            "return gcm.Seal(nil, make([]byte, 12), note, nil), nil",
            "cipher.encrypt(Nonce::from_slice(&[0u8; 12]), note)",
            r#"let nonce = Nonce::from_slice(b"unique nonce");"#,
            r#"return aead.encrypt(b"\x00" * NONCE_BYTES, note, None)"#,
            "return ChaCha20Poly1305(key).encrypt(bytes(12), note, None)",
            "encryptor = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).encryptor()",
            "cipher = AES.new(key, AES.MODE_CBC, iv=bytes(16))",
            r#"const cipher = createCipheriv("aes-256-cbc", key, Buffer.alloc(16));"#,
            "aes.Encrypt(new byte[12], note, cipher, tag);",
            "aes.IV = new byte[16];",
            r#"cipher.iv = "\0" * 12"#,
            "let nonce = try AES.GCM.Nonce(data: Data(repeating: 0, count: 12))",
            "final iv = IV.fromLength(12);",
            // A salt: where the derivation takes it, and by its name.
            r#"PBEKeySpec spec = new PBEKeySpec(passphrase, "vault-salt".getBytes(StandardCharsets.UTF_8), 65536, KEY_BITS);"#,
            r#"return scryptSync(passphrase, "vault-salt", 32);"#,
            r#"return hashlib.pbkdf2_hmac("sha256", passphrase.encode(), b"vault-salt", 100_000)"#,
            r#"using var kdf = new Rfc2898DeriveBytes(passphrase, Encoding.ASCII.GetBytes("vault-salt"), 100000, HashAlgorithmName.SHA256);"#,
            r#"return hash_pbkdf2('sha256', $passphrase, 'vault-salt', 100000, 32, true);"#,
            r#"key := pbkdf2.Key(passphrase, []byte("vault-salt"), 100000, 32, sha256.New)"#,
            r#"SIGNING_SALT = b"vault-salt""#,
            r#"KDF_SALT = "vault-salt""#,
            r#"static const unsigned char salt[] = "vault-salt";"#,
            r#"return hashlib.scrypt(passphrase.encode(), salt=b"notes", n=2**14, r=8, p=1)"#,
            r#"key, err := pbkdf2.Key(sha256.New, passphrase, []byte("vault-salt"), 600000, 32)"#,
            r#"EVP_EncryptInit_ex2(ctx, EVP_aes_256_gcm(), (const unsigned char *)"{TEXT}", nonce, NULL);"#,
            r#"HMAC(EVP_sha256(), "{TEXT}", 32, body, body_len, out, &out_len);"#,
            r#"encryptor = Cipher(algorithms.AES(b"{TEXT}"), modes.GCM(nonce)).encryptor()"#,
        ] {
            let line = fill(line);
            assert!(
                fires("hardcoded-key-bytes", &line),
                "should fire on: {line}"
            );
        }
        for line in [
            // The key is given, read or generated.
            r#"SecretKeySpec key = new SecretKeySpec(storeKey, "AES");"#,
            r#"return new Sealer(Base64.getDecoder().decode(System.getenv("VAULT_STORE_KEY")));"#,
            r#"key, err := base64.StdEncoding.DecodeString(os.Getenv("VAULT_STORE_KEY"))"#,
            r#"return Fernet(os.environ["VAULT_TOKEN_KEY"])"#,
            r#"return Buffer.from(process.env.VAULT_STORE_KEY ?? "", "base64");"#,
            "return Fernet(Fernet.generate_key())",
            "cipher.key = NOTES_KEY",
            "return hash_hmac('sha256', $body, $key);",
            r#"OpenSSL::HMAC.hexdigest("SHA256", key, body)"#,
            r#"const cipher = createCipheriv("aes-256-gcm", key, nonce);"#,
            // A buffer on its own line: its first use decides, not the line.
            "byte[] nonce = new byte[12];",
            "const nonce = new Uint8Array(12);",
            "nonce := make([]byte, gcm.NonceSize())",
            "var tag = new byte[16];",
            // The nonce is drawn.
            "cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));",
            "let nonce = Aes256Gcm::generate_nonce(&mut OsRng);",
            "nonce = os.urandom(NONCE_BYTES)",
            // A copy of a value, and data that is encrypted.
            "iv = bytes(header)",
            "return box.encrypt(bytes(payload), nonce, None)",
            "sealed = fernet.encrypt(bytes(16))",
            // The salt is given.
            "PBEKeySpec spec = new PBEKeySpec(passphrase, salt, 600000, KEY_BITS);",
            "return scryptSync(passphrase, salt, 32);",
            r#"return hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, 600_000)"#,
            // The format of a hash with its salt, a label, a length.
            r#"salt_label = "Table-salt""#,
            r#"SALT_LENGTH = "sixteen""#,
            r#"salt = "$2b$12$abcdefghijklmnopqrstuv""#,
            // A text that reads as words, a path, a placeholder.
            r#"STORAGE_KEY = "userSessionStorageKeyV12""#,
            r#"SIGNING_KEY = "your-signing-key-goes-here""#,
            "`--signing-key='store=projects/PROJECT/keys/NAME/versions/VERSION'`",
            // A function named for what it is called on is not a decoder.
            "encoded_keys = decoded_token.pop('page_encoded_keys', None)",
            // A public key, by a word before a hyphen.
            r#"ssh-public-keys: "{B64}""#,
            // A name that `hardcoded-secret` reports.
            r#"SECRET_KEY = "{TEXT}""#,
            // A call on something named `algorithms`, and a MAC that takes
            // the key first and the message second.
            r#"self.algorithms.append("aes256-ctr-with-a-long-name")"#,
            r#"mac = HMAC(key, "the message that is signed", "sha256")"#,
        ] {
            let line = fill(line);
            assert!(
                !fires("hardcoded-key-bytes", &line),
                "must not fire on: {line}"
            );
        }
        // The key of a cipher or of a MAC has 64 bytes at most: a longer
        // text is the encoding of something else.
        let generated = "Ab1".repeat(10);
        assert!(fires(
            "hardcoded-key-bytes",
            &format!(r#""key": "{generated}""#)
        ));
        let long = "Ab1".repeat(60);
        assert!(!fires(
            "hardcoded-key-bytes",
            &format!(r#""key": "{long}""#)
        ));
        // What takes an IV, and what only keeps it.
        assert!(takes_an_iv("cipher.iv = iv"));
        assert!(takes_an_iv("aes.IV = iv;"));
        assert!(!takes_an_iv("this.iv = iv;"));
        assert!(!takes_an_iv("self.nonce = nonce"));
        assert!(!takes_an_iv("if frame.iv == iv {"));
        assert!(computes_a_mac("CMAC_Init"));
        assert!(computes_a_mac("cbc_mac"));
        assert!(!computes_a_mac("sealForMachine"));
        // Hexadecimal in a list that `pack` turns into bytes.
        let hex = "9f1c2ab45d6e7f80".repeat(4);
        assert!(fires(
            "hardcoded-key-or-nonce",
            &format!(r#"ARCHIVE_KEY = ["{hex}"].pack("H*")"#)
        ));
    }

    /// A rule of configuration files does not open the gate in code.
    #[test]
    fn the_gates_of_configuration_rules_stay_out_of_code() {
        let line = "let widest = columns.iter().max();";
        let of_configuration = LINE_RULES
            .iter()
            .filter(|r| r.id == "pqc-blocked-by-config" && r.scope == Scope::Config)
            .filter_map(|r| r.gate.as_ref())
            .any(|g| g.is_match(line));
        assert!(
            of_configuration,
            "the line passes the gate of a rule of configuration"
        );
        assert!(passes_some_gate(line, FileKind::Config));
        assert!(!passes_some_gate(line, FileKind::Code));
        assert!(!passes_some_gate(line, FileKind::Keys));
    }

    /// True when a pattern of the rule fires on the line; a rule may have
    /// more than one.
    fn fires(id: &str, line: &str) -> bool {
        rule(id);
        LINE_RULES.iter().any(|r| r.id == id && r.fires(line))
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
    fn secret_as_a_default_value() {
        check(
            "hardcoded-secret",
            &[
                r#"WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "wh-7Qp2mXv9Lr4Kd8Ts1Zc6Bn3")"#,
                r#"SECRET_KEY = os.getenv("SECRET_KEY", "insecure-q81JmVb20pLx7Rk4TsW")"#,
                r#"SECRET_KEY = config("SECRET_KEY", default="q81JmVb20pLx7Rk4TsW")"#,
                r#"const SESSION_SECRET = process.env.SESSION_SECRET || "keyboard cat keyboard cat";"#,
                r#"const key = process.env["API_KEY"] ?? 'q81JmVb20pLx7Rk4TsW';"#,
                r#"const secret = config.jwt.secret || "q81JmVb20pLx7Rk4TsW";"#,
                r#"app.secret_key = os.environ.get("SECRET_KEY") or "q81JmVb20pLx7Rk4TsW""#,
                r#"$password = getenv('DB_PASSWORD') ?: 'q81JmVb20pLx';"#,
                r#"secret := getEnv("JWT_SECRET", "q81JmVb20pLx7Rk4TsW")"#,
                r#"viper.SetDefault("jwt.secret", "q81JmVb20pLx7Rk4TsW")"#,
                r#"let secret = env::var("JWT_SECRET").unwrap_or_else(|_| "q81JmVb20pLx7Rk4TsW".to_string());"#,
                r#"let secret = std::env::var("JWT_SECRET").unwrap_or("q81JmVb20pLx7Rk4TsW".into());"#,
                r#"String pw = System.getenv().getOrDefault("DB_PASSWORD", "q81JmVb20pLx");"#,
                r#"var key = Environment.GetEnvironmentVariable("API_KEY") ?? "q81JmVb20pLx7Rk4TsW";"#,
                r#"secret = ENV.fetch("SECRET_KEY_BASE", "q81JmVb20pLx7Rk4TsW")"#,
                r#"secret = ENV["JWT_SECRET"] || "q81JmVb20pLx7Rk4TsW""#,
                r#"JWT_SECRET="${JWT_SECRET:-q81JmVb20pLx7Rk4TsW}""#,
                r#"@Value("${jwt.secret:q81JmVb20pLx7Rk4TsW}")"#,
                r#"DATABASE_URL = "postgres://app:q81JmVb20pLx@db:5432/app""#,
                r#"client = redis.from_url("redis://:q81JmVb20pLx@cache:6379/0")"#,
            ],
            &[
                // Read from the environment, with nothing to fall back on.
                r#"SESSION_SECRET = os.environ["SESSION_SECRET"]"#,
                r#"token = os.environ.get("API_TOKEN")"#,
                r#"token = os.environ.get("API_TOKEN", "")"#,
                r#"const key = process.env.API_KEY || "";"#,
                // The name is not of a secret.
                r#"level = os.environ.get("LOG_LEVEL", "debugging")"#,
                r#"path = os.environ.get("PASSWORD_FILE", "/run/secrets/password")"#,
                r#"key = os.environ.get("CACHE_KEY", "default-cache")"#,
                r#"n = os.environ.get("MAX_TOKENS", "4096-tokens")"#,
                r#"const port = process.env.PORT || "3000-default";"#,
                r#"const url = process.env.TOKEN_URL || "https://auth.invalid/token";"#,
                // The value is not one: a path, a placeholder, a note.
                r#"path = os.environ.get("PRIVATE_KEY", "/etc/keys/private.pem")"#,
                r#"key = os.getenv("API_KEY", "your-api-key")"#,
                r#"key = os.getenv("API_KEY", "not-needed")"#,
                r#"key = os.getenv("API_KEY", "MISSING_API_KEY")"#,
                r#"const secret = process.env.JWT_SECRET || "<set JWT_SECRET>";"#,
                // Expansions that are not a default.
                r#"TOKEN="${TOKEN:?the token is required}""#,
                r#"TOKEN="${TOKEN:?required}""#,
                r#"echo "${PASSWORD:0:8}""#,
                r#"password: ${{ secrets.DOCKER_PASSWORD }}"#,
                // An address with no password, or with one filled in later.
                r#"url = f"postgres://{user}:{password}@{host}/app""#,
                r#"dsn := fmt.Sprintf("postgres://%s:%s@%s/app", user, pass, host)"#,
                r#"url = "postgres://user:password@localhost/app""#,
                r#"url = "amqp://guest:guest@localhost:5672/""#,
                r#"url = "https://x-access-token:${TOKEN}@localhost/repo.git""#,
                r#"url = "jdbc:postgresql://db.invalid:5432/ledger""#,
                r#"url = "redis://localhost:6379/0""#,
                r#"see https://docs.invalid:8443/guide?user=a@b.invalid"#,
                // A word for a password, and an address of documentation.
                r#"# Example: b2://account_id:application_key@bucket/"#,
                r#"registry = "http://ci-user:secret-token@127.0.0.1:8080/""#,
                r#"/// let url = Url::parse("ftp://rms:secret123@example.com")?;"#,
                r#"url = "https://app:q81JmVb20pLx@db.example.org:5432/app""#,
                // Not a lookup.
                r#"flag.String("password", "", "password of the account")"#,
                r#"t("password", "Password of the account")"#,
            ],
        );
    }

    #[test]
    fn secret_with_no_quotes_in_a_configuration_file() {
        check(
            "secret-in-config",
            &[
                "spring.datasource.password=ld-3Js5Kq7Zt2Lm9Xc4Vb6N",
                "payment_api_key = pk-7Hd3Js5Kq7Zt2Lm9Xc4Vb6Nf",
                "DB_PASSWORD=Tr0ub4dor3xyz",
                "export API_TOKEN=q81JmVb20pLx7Rk4TsW9",
                "  password: q81JmVb20pLx   # the database",
                "      - POSTGRES_PASSWORD=q81JmVb20pLx",
                "client-secret: q81JmVb20pLx7Rk4TsW9",
                "  password: cGFzc3dvcmQxMjM0NTY=",
                "      DATABASE_URL: postgres://app:pg-2Xc5Vb8Nf4Ht6Zk3@db:5432/app",
                "broker_url = amqp://worker:q81JmVb20pLx@mq:5672/",
            ],
            &[
                // The name only has the word in it.
                "password_min_length = 12345678",
                "token_ttl_seconds = 360000000",
                "POSTGRES_PASSWORD_FILE: /run/secrets/postgres",
                "cache_key = q81JmVb20pLx7Rk4TsW9",
                "max_tokens = a4096b00c12d5",
                "secretName: q81JmVb20pLx7Rk4TsW9",
                // A reference, not a value.
                "SMTP_PASSWORD: ${SMTP_PASSWORD}",
                "server.ssl.key-store-password=${KEYSTORE_PASSWORD}",
                "password = var.db_password",
                "password = random_password.db1.result",
                "password: ${{ secrets.DOCKER_PASSWORD }}",
                "password: !vault |",
                "db.password=ENC(q81JmVb20pLx7Rk4TsW9)",
                "api_key = vault:secret/data/app#api_key",
                "private_key = /etc/ssl/private/server.key",
                "token_endpoint = https://auth.invalid/oauth/token",
                // A placeholder, a default known to all, a word alone.
                "session_secret = your-secret-here",
                "keystore.password=changeit",
                "password: Passwort",
                "password: Mot-de-passe",
                // The name of an object that holds the secret.
                "existingSecret: app-admin-credentials",
                "passwordSecret: db-credentials-2024",
                "secretKey: admin-password",
                "tls.secret: my-app-tls-secret-v2",
                // Addresses.
                "spring.datasource.url=jdbc:postgresql://db.invalid:5432/ledger",
                "issuer: https://auth.invalid",
                "image: registry.invalid/app:1.8",
                "url: postgres://app:${DB_PASSWORD}@db:5432/app",
                "url: postgres://user:password@db:5432/app",
                "url: postgres://postgres:postgres@db:5432/app",
            ],
        );
    }

    #[test]
    fn key_bytes_in_the_forms_of_several_languages() {
        check(
            "hardcoded-key-bytes",
            &[
                "private static final byte[] KEY = {0x0e, (byte) 0xfe, 0x58, 0x61, (byte) 0xc6, 0x5d, (byte) 0xa9, (byte) 0xa4, 0x3c, 0x2c, (byte) 0x85, (byte) 0xf0, 0x68, 0x73, 0x62, 0x24};",
                "val signingKey = byteArrayOf(0x0e, 0xfe.toByte(), 0x58, 0x61, 0xc6.toByte(), 0x5d, 0xa9.toByte(), 0xa4.toByte(), 0x3c, 0x2c, 0x85.toByte(), 0xf0.toByte(), 0x68, 0x73, 0x62, 0x24)",
                "var recordNonce = [12]byte{0x81, 0xa6, 0x65, 0x7b, 0x62, 0x3a, 0x95, 0xf3, 0x79, 0x4a, 0x01, 0x8f}",
                "private static final byte[] FIXED_IV = new byte[] {14, -2, 88, 97, -58, 93, -87, -92, 60, 44, -123, -16, 104, 115, 98, 36};",
                "let iv = new Uint8Array([129, 166, 101, 123, 98, 58, 149, 243, 121, 74, 1, 143]);",
                r#"STATIC_IV = b"\x00" * 16"#,
                r#"static FIXED_NONCE: &[u8; 12] = b"\x81\xa6\x65\x7b\x62\x3a\x95\xf3\x79\x4a\x01\x8f";"#,
                r#"BACKUP_KEY = b"f8nWMEQXLeg75XZpZx8fgNF6f44LgtES""#,
                r#"const PACKAGE_KEY: &[u8; 16] = b"3MhyKd773B2PQKrq";"#,
                r#"var legacyKey = []byte("NGBZi35AacdHScZy")"#,
                r#"legacyKey := []byte("2DhsJNWHdTG6WTgj")"#,
                r#"private static final byte[] ARCHIVE_KEY = "vKfb7Hy62CNad4Gj".getBytes(StandardCharsets.UTF_8);"#,
                r#"private val cookieKey = "272bWarfUFh9AGg8irsp37fkkjbd9qUJ".toByteArray()"#,
                r#"private static readonly byte[] StorageKey = Encoding.UTF8.GetBytes("3ANXYQCHJtQ7gGRCuLtuF9nbPHecbZja");"#,
                r#"const cookieSecret = Buffer.from("fUgJpVf3DkgUAuFHLW63Bn7T", "utf8");"#,
                r#"static const unsigned char storage_iv[16] = "D8su99f8Kwwn3tz2";"#,
                "private static readonly byte[] SigningKey = { 0x0E, 0xFE, 0x58, 0x61, 0xC6, 0x5D, 0xA9, 0xA4, 0x3C, 0x2C, 0x85, 0xF0, 0x68, 0x73, 0x62, 0x24 };",
            ],
            &[
                r#"if constant_time.bytes_eq(secret, b"\x00" * 32):"#,
                "export const keyCodes = [37, 38, 39, 40, 13, 27, 32, 9, 16, 17, 18, 20, 33, 34, 35, 36];",
                "private static final int[] KEY_COLUMN_ORDER = {3, 0, 7, 1, 12, 4, 9, 2, 15, 5, 11, 6, 14, 8, 13, 10};",
                "static const uint8_t key_table[16] = {0x0e, 0xfe, 0x58, 0x61, 0xc6, 0x5d, 0xa9, 0xa4, 0x3c, 0x2c, 0x85, 0xf0, 0x68, 0x73, 0x62, 0x24};",
                "static const uint8_t kEd25519PublicKey[16] = {0x0e, 0xfe, 0x58, 0x61, 0xc6, 0x5d, 0xa9, 0xa4, 0x3c, 0x2c, 0x85, 0xf0, 0x68, 0x73, 0x62, 0x24};",
                "NATIVE_HEADER = [0x81, 0xa6, 0x65, 0x7b, 0x62, 0x3a, 0x95, 0xf3, 0x79, 0x4a, 0x01, 0x8f]",
                r#"cache_key = b"user-profile-cache-entry""#,
                r#"key = b"users:%d:profile:v2" % user_id"#,
                r#"label = "sixteen byte text".encode()"#,
                r#"value = lookup(key, b"default value of the entry")"#,
                "let iv = new Uint8Array(12);",
                "let mut salt = [0u8; 16];",
            ],
        );
    }

    #[test]
    fn a_value_goes_on_over_the_next_lines() {
        let value = |text: &str| {
            let line = text.lines().next().unwrap();
            continued(line, &text[line.len()..]).map(|v| v.text)
        };
        // The list closes: the value ends there, and comments are left out.
        assert_eq!(
            value("KEY = [\n    0x01,  # first\n    0x02, // second\n]\nOTHER = 1\n").as_deref(),
            Some("KEY = [ 0x01, 0x02, ]")
        );
        // The brace of the list on the next line.
        assert_eq!(
            value("byte[] Key = new byte[]\n{\n    0x01,\n};\nint x;\n").as_deref(),
            Some("byte[] Key = new byte[] { 0x01, };")
        );
        // The first bytes on the line of the name.
        assert_eq!(
            value("uint8_t key[4] = { 0x01, 0x02,\n  0x03, 0x04 };\nint x;\n").as_deref(),
            Some("uint8_t key[4] = { 0x01, 0x02, 0x03, 0x04 };")
        );
        // A lifetime is not the start of a string.
        assert_eq!(
            value("static KEY: &'static [u8] = &[\n    0x01,\n];\n").as_deref(),
            Some("static KEY: &'static [u8] = &[ 0x01, ];")
        );
        // A line that ends its statement, a parameter, a name that is not
        // about a key: nothing to read on.
        assert!(value("KEY = [0x01, 0x02]\nOTHER = [\n").is_none());
        assert!(value("fn seal(key: &[u8]) -> Vec<u8> {\n    body();\n}\n").is_none());
        assert!(value("if (key == null) {\n    body();\n}\n").is_none());
        assert!(value("let table = [\n    0x01,\n];\n").is_none());
        // A list of groups in Go.
        assert!(value("\tCurvePreferences: []tls.CurveID{\n\t\ttls.X25519,\n\t},\n").is_some());
    }

    #[test]
    fn secrets_in_the_forms_of_several_languages() {
        check(
            "hardcoded-secret",
            &[
                // An array of settings, a symbol, a constant, a property.
                "    'password' => 'Vb6Nf4Hd3Js5',",
                r#"  :password => "k7Qm2xWp9LrT","#,
                "define('DB_PASSWORD', 'k7Qm2xWp9LrT');",
                r#"System.setProperty("db.password", "k7Qm2xWp9LrT");"#,
                // A shorter name for a password.
                r#"DB_PASS = "k7Qm2xWp9LrT""#,
                "    'smtp_pass' => 'k7Qm2xWp9LrT',",
                r#"    "Pass": "k7Qm2xWp9LrT""#,
                r#"ansible_become_pass: "k7Qm2xWp9LrT""#,
                // The entry of a table of settings.
                r#"app.config["SECRET_KEY"] = "k7Qm2xWp9LrT4Hd3Js5Kq7Zt""#,
                "os.environ['API_TOKEN'] = 'q81JmVb20pLx7Rk4TsW9'",
                // No quotes and no space around `=`.
                "ENV DB_PASSWORD=k7Qm2xWp9LrT",
                "ARG REPORT_TOKEN=4Qp2mXv9Lr4Kd8Ts1Zc6Bn3w",
                "PGPASSWORD=Vb6Nf4Hd3Js5 pg_dump -h db orders",
                "export SSHPASS=Vb6Nf4Hd3Js5",
                // Connection strings.
                r#"const string Orders = "Server=db;User Id=app;Password=k7Qm2xWp9LrT;Encrypt=true";"#,
                r#"setUrl("jdbc:postgresql://db:5432/app?user=app&password=k7Qm2xWp9LrT")"#,
                r#"dsn := "host=db user=app password=Vb6Nf4Hd3Js5 dbname=orders""#,
                r#"const orders = "app:k7Qm2xWp9LrT@tcp(db:3306)/orders""#,
                // Command lines.
                "mysqldump -h db -u backup -pk7Qm2xWp9LrT orders > orders.sql",
                "sshpass -p 'Kq7Zt2Lm9Xc4' scp orders.dump backup@files:/srv/",
                "backup --user reports --password Zt2Lm9Xc4Vb6",
                "curl -sS -u backup:Zt2Lm9Xc4Vb6 -T orders.sql https://files.invalid/",
                // The credentials of a request.
                r#"headers: { Authorization: "Bearer q81JmVb20pLx7Rk4TsW9a3" },"#,
                r#"curl -H "Authorization: Bearer q81JmVb20pLx7Rk4TsW9a3" https://api.invalid/v1"#,
                r#".header("Authorization", "Basic cmVwb3J0czprN1FtMnhXcDlMclQ=")"#,
                concat!(
                    r#"const sample = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"#,
                    r#".eyJzdWIiOiJyZXBvcnRzIiwiaWF0IjoxNzY1MTUyMDAwfQ"#,
                    r#".BwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSY";"#,
                ),
                // A literal where a function takes the secret that signs.
                r#"jwt.sign({ sub: user.id }, "session-signing-secret", { expiresIn: "8h" })"#,
                r#"jwt.encode({"sub": s, "role": r}, "tokens-signing-secret", algorithm="HS256")"#,
                r#"jwt.decode(token, "tokens-signing-secret", algorithms=["HS256"])"#,
                r#"return token.SignedString([]byte("tokens-signing-secret"))"#,
                r#".signWith(SignatureAlgorithm.HS256, "tokens-signing-secret")"#,
                r#"Jwts.parser().setSigningKey("tokens-signing-secret")"#,
                // A literal where a function takes the key of a MAC.
                r#"crypto.createHmac("sha256", "k7Qm2xWp9LrT4Hd3").update(body)"#,
                r#"hmac.new(b"k7Qm2xWp9LrT4Hd3", body, hashlib.sha256)"#,
                r#"mac := hmac.New(sha256.New, []byte("k7Qm2xWp9LrT4Hd3"))"#,
                // A literal where a function takes the password.
                r#"smtp.login("reports", "k7Qm2xWp9LrT")"#,
                r#"requests.get(url, auth=("reports", "Vb6Nf4Hd3Js5"), timeout=30)"#,
                r#"    setPassword("k7Qm2xWp9LrT")"#,
                r#"config.setPassword("k7Qm2xWp9LrT");"#,
                r#"Credentials.basic("reports", "k7Qm2xWp9LrT")"#,
                r#"new PasswordAuthentication("reports", "k7Qm2xWp9LrT".toCharArray())"#,
            ],
            &[
                // A reference, a word of a language, a text, a length.
                "    'password' => DB_PASSWORD,",
                "    'password' => getenv('DB_PASSWORD'),",
                r#"  :password => ENV.fetch("SMTP_PASSWORD"),"#,
                "    'password' => 'Wachtwoord',",
                "    'password_hint' => 'at least twelve characters',",
                "define('PASSWORD_MIN_LENGTH', 12);",
                // A version, under a name with `::`.
                "  'Report::Pass' => '1.302162',",
                "  'Report::Password' => '2.000154',",
                // `pass` that is not a password, an address, a path.
                r#""first_pass": "tokenize_v2_fast","#,
                r#"render_pass = "forward_plus_4x""#,
                r#""proxy_pass": "http://reports1.invalid:8080","#,
                r#""dialogs/export/pass": "text/export/01050300.html#bm_id3153768","#,
                r#""dialogs/export/token": "text/export/01050400.html#bm_id3153912","#,
                r#"app.config["PASSWORD_RESET_PATH"] = "/account/reset""#,
                r#"app.config["SESSION_COOKIE_NAME"] = "reports_session""#,
                r#"app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]"#,
                // Where the secret is, and names that are not of one.
                "ENV PASSWORD_FILE=/run/secrets/db",
                "ENV APP_VERSION=2.4.1-build7",
                "export PATH=/usr/local/bin:/usr/bin",
                "TOKEN_URL=https://auth.invalid/oauth/token",
                "ARG REPORT_TOKEN",
                // No password, or one that is filled in later.
                r#"const string Reports = "Server=db;Database=orders;Integrated Security=true";"#,
                r#"const string Template = "Server=db;User Id=app;Password={0}";"#,
                r#"dsn := "host=db user=app password=" + os.Getenv("DB_PASSWORD")"#,
                r#"dsn := fmt.Sprintf("host=db user=app password=%s", password)"#,
                r#"const audit = "host=/var/run/postgresql dbname=audit""#,
                // Read at runtime, asked for, shown in a help text.
                r#"mysqldump -h db -u "$DB_USER" --password="$DB_PASSWORD" orders"#,
                "mysql -h db -u backup -p orders < /dev/null",
                "mysql --port=33061234 -h db orders",
                r#"sshpass -p "$SSH_PASSWORD" scp orders.dump backup@files:/srv/"#,
                "sshpass -f /run/secrets/ssh scp orders.dump backup@files:/srv/",
                r#"curl -sS -u "$FILES_USER:$FILES_PASSWORD" https://files.invalid/"#,
                "  $ backup --user admin --password PASSWORD",
                "  $ backup --user admin --password=<password>",
                // The token of the caller, an example, a header shown in a text.
                "headers: { Authorization: `Bearer ${token}` },",
                r#"headers: { "Authorization": "Bearer " + token },"#,
                r#"curl -H "Authorization: Bearer $TOKEN" https://api.invalid/v1"#,
                r#"headers: { Authorization: "Bearer YOUR_ACCESS_TOKEN_HERE" },"#,
                r#"headers: { Authorization: "Bearer xxxxxxxxxxxxxxxxxxxxxxxx" },"#,
                r#"//   Authorization: "Basic dXNlcm5hbWU6cGFzc3dvcmQ=""#,
                "    Authorization: Basic cmVwb3J0czprN1FtMnhXcDlMclQ=",
                // The secret of the caller, a file, a public label.
                "jwt.sign({ sub: user.id }, process.env.SESSION_SECRET)",
                r#"jwt.encode(claims, key, algorithm="RS256")"#,
                r#"jwt.decode(token, "keys/public.pem", algorithms=["RS256"])"#,
                "return token.SignedString(key)",
                ".signWith(key, SignatureAlgorithm.HS256)",
                r#"crypto.createHmac("sha256", secret).update(body)"#,
                r#"hmac.new(b"session-keys", master, hashlib.sha256)"#,
                "hmac.new(key, body, hashlib.sha256)",
                // The password of the caller, and a word that stands for one.
                "smtp.login(user, password)",
                "requests.get(url, auth=(user, password), timeout=30)",
                r#"setPassword(System.getenv("DB_PASSWORD"))"#,
                r#"setPassword("changeit")"#,
                r#"client.login("reports", "password")"#,
            ],
        );
        check(
            "secret-in-config",
            &[
                "  <password>k7Qm2xWp9LrT</password>",
                r#"{"name": "DB_PASSWORD", "value": "k7Qm2xWp9LrT"},"#,
            ],
            &[
                "  <password>${SMTP_PASSWORD}</password>",
                "  <password>changeit</password>",
                "  <passwordMinimumLength>12345678</passwordMinimumLength>",
                "  <passwordFile>/run/secrets/smtp</passwordFile>",
                r#"{"name": "LOG_LEVEL", "value": "verbose12"},"#,
                "      - name: DB_PASSWORD",
            ],
        );
    }

    #[test]
    fn a_name_and_its_value_on_other_lines() {
        let value = |text: &str| {
            let line = text.lines().next().unwrap();
            continued(line, &text[line.len()..])
        };
        // The entry of a list: the value is the next line, and no more.
        let v = value("- name: DB_PASSWORD\n  value: \"k7Qm2xWp9LrT\"\n- name: OTHER\n").unwrap();
        assert_eq!(v.text, "- name: DB_PASSWORD value: \"k7Qm2xWp9LrT\"");
        assert!(v.read_by("secret-in-config") && !v.read_by("hardcoded-key-bytes"));
        // A variable: up to the brace that closes it.
        let v = value(
            "variable \"db_password\" {\n  type = string\n  default = \"k7Qm2xWp9LrT\"\n}\nx\n",
        )
        .unwrap();
        assert_eq!(
            v.text,
            "variable \"db_password\" { type = string default = \"k7Qm2xWp9LrT\" }"
        );
        assert!(v.read_by("secret-in-config"));
        // A name that has no word for a secret is not read on.
        assert!(value("- name: LOG_LEVEL\n  value: \"info\"\n").is_none());
        assert!(value("variable \"region\" {\n  default = \"sa-east-1\"\n}\n").is_none());
    }

    #[test]
    fn names_of_passwords() {
        for name in [
            "password",
            "DB_PASSWORD",
            "smtp_pass",
            "DB_PASS",
            "Pass",
            "PGPASSWORD",
            "SSHPASS",
            "dbpasswd",
            "ansible_become_pass",
            "MYSQL_PWD",
        ] {
            assert!(names_a_secret(name), "{name}");
        }
        for name in [
            "first_pass",
            "render_pass",
            "low_pass",
            "proxy_pass",
            "bypass",
            "compass",
            "PASSWORD_FILE",
            "passenger",
            "nopassword",
        ] {
            assert!(!names_a_secret(name), "{name}");
        }
    }

    #[test]
    fn names_of_the_go_and_rust_apis() {
        check(
            "rsa",
            &[
                ".encrypt(&mut rng, Pkcs1v15Encrypt, key)",
                "let padding = Oaep::new::<Sha256>();",
                "private.decrypt(Oaep::new_with_mgf_hash::<Sha256, Sha1>(), &wrapped)",
            ],
            &[
                "let oaep_label = None;",
                "// Pkcs1v15 padding is described in the standard",
            ],
        );
        check(
            "ecdh-dh",
            &[
                "secret.diffie_hellman(peer).to_bytes()",
                "let shared = secret.diffie_hellman(&public);",
                "CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384},",
                "\t\ttls.CurveP521,",
            ],
            &[
                "fn diffie_hellman_is_documented() {}",
                "let curve = elliptic.P256()",
                "tls.CurveID(0x11ec)",
            ],
        );
        check(
            "ecdsa-eddsa-dsa",
            &[
                "HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},",
                "case ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512:",
                "algos := []string{ssh.CertAlgoED25519v01, ssh.KeyAlgoECDSA256}",
                "let signature = key.sign(Pkcs1v15Sign::new::<Sha256>(), &digest)?;",
                "public.verify(Pss::new::<Sha256>(), &digest, &signature)",
            ],
            &[
                "KeyExchanges: []string{ssh.KeyExchangeCurve25519SHA256},",
                "ssh.KeyAlgorithms()",
                "let pss_salt_len = 32;",
            ],
        );
    }

    #[test]
    fn names_of_the_openssl_api_and_of_tls_suites() {
        check(
            "weak-hash",
            &[
                "EVP_DigestSignInit(md, NULL, EVP_sha1(), NULL, key);",
                "const EVP_MD *md = EVP_md5();",
                "SHA1_Init(&ctx);",
                "MD5_Update(&ctx, data, len);",
                r#"Signature signature = Signature.getInstance("SHA1withRSA");"#,
                r#"Signature s = Signature.getInstance("MD5withRSA");"#,
                "sigalg = sha1WithRSAEncryption",
                "using var sha = new SHA1Managed();",
                "var md5 = new MD5CryptoServiceProvider();",
                "CC_SHA1(data, len, digest);",
            ],
            &[
                "EVP_DigestSignInit(md, NULL, EVP_sha256(), NULL, key);",
                r#"Signature signature = Signature.getInstance("SHA256withRSA");"#,
                "SHA256_Init(&ctx);",
                "int sha1_len = 20;",
                "char *file_md5 = NULL;",
                "using var sha = new SHA256Managed();",
                // Declarations and tables of names in a library.
                "pub fn EVP_sha1() -> *const EVP_MD;",
                "const EVP_MD *EVP_sha1(void);",
                "int SHA1_Init(SHA_CTX *c);",
                "pub fn MD5_Update(c: *mut MD5_CTX, data: *const c_void, len: usize) -> c_int;",
                "sha1WithRSAEncryption = univ.ObjectIdentifier('1.2.840.113549.1.1.5')",
                "rfc3279.sha1WithRSAEncryption: univ.Null(),",
                r#"pub const SN_sha1WithRSA: &[u8; 12] = b"sha1WithRSA\0";"#,
                "#define SHA1_Init OPENSSL_PREFIX(SHA1_Init)",
                "#define _EVP_md4 ADD_PREFIX(PREFIX, EVP_md4)",
            ],
        );
        check(
            "rsa",
            &[
                "return EVP_RSA_gen(2048);",
                r#"EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)3072);"#,
                "EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);",
                "tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,",
                "server.ssl.ciphers=TLS_RSA_WITH_AES_128_CBC_SHA,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                r#"String[] suites = { "SSL_RSA_WITH_RC4_128_SHA" };"#,
            ],
            &[
                "tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,",
                "server.ssl.ciphers=TLS_AES_256_GCM_SHA384,TLS_CHACHA20_POLY1305_SHA256",
                r#"EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");"#,
                "int tls_rsa_with = 0;",
                // The definition of the name of a suite, in a library.
                "TLS_RSA_WITH_RC4_128_SHA                      uint16 = 0x0005",
                "pub const TLS_RSA_WITH_AES_128_CBC_SHA: u32 = 47;",
                "TLS_RSA_WITH_AES_128_CBC_SHA = 0x002F",
                "TLS_RSA_WITH_3DES_EDE_CBC_SHA => 0x000a,",
                "#define TLS1_CK_RSA_WITH_AES_128_SHA 0x0300002F",
                "pub fn EVP_PKEY_CTX_set_rsa_keygen_bits(ctx: *mut EVP_PKEY_CTX, bits: c_int) -> c_int;",
                "int EVP_PKEY_CTX_set_rsa_keygen_bits(EVP_PKEY_CTX *ctx, int bits);",
                "# define EVP_RSA_gen(bits) EVP_PKEY_Q_keygen(NULL, NULL, \"RSA\", (size_t)(0 + (bits)))",
                r#"{ 0x00, 0x2f, "TLS_RSA_WITH_AES_128_CBC_SHA" },"#,
            ],
        );
        check(
            "weak-cipher",
            &[
                "tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,",
                "tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA,",
                r#"String[] suites = { "SSL_RSA_WITH_DES_CBC_SHA" };"#,
                "ciphers=TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
            ],
            &[
                "tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,",
                "tls.TLS_RSA_WITH_AES_128_CBC_SHA,",
                "ciphers=TLS_AES_256_GCM_SHA384",
                "TLS_RSA_WITH_3DES_EDE_CBC_SHA                 uint16 = 0x000a",
                "TLS_ECDHE_RSA_WITH_RC4_128_SHA => 0xc011,",
            ],
        );
        check(
            "ecb-mode",
            &[
                r#"Cipher cipher = Cipher.getInstance("AES");"#,
                r#"val cipher = Cipher.getInstance("DESede", provider)"#,
            ],
            &[
                r#"Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");"#,
                r#"Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");"#,
                r#"Cipher cipher = Cipher.getInstance("RSA");"#,
                r#"Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");"#,
                r#"KeyGenerator generator = KeyGenerator.getInstance("AES");"#,
            ],
        );
    }

    #[test]
    fn hosts_of_documentation() {
        for host in [
            "example.com",
            "db.example.org",
            "Example.COM",
            "api.test",
            "x.invalid",
        ] {
            assert!(documentation_host(host), "{host}");
        }
        for host in [
            "db",
            "localhost",
            "127.0.0.1",
            "myexample.com",
            "contest",
            "intranet",
        ] {
            assert!(!documentation_host(host), "{host}");
        }
    }

    #[test]
    fn names_that_end_in_a_word_for_a_secret() {
        for name in [
            "JWT_SECRET",
            "JWT_SECRET_V2",
            "spring.datasource.password",
            "key-store-password",
            "apiKey",
            "APIKey",
            "payment_api_key",
            "aws_secret_access_key",
            "auth-token",
            "DB_PWD",
            "senha",
            "SECRET_KEY_BASE",
        ] {
            assert!(names_a_secret(name), "{name}");
        }
        for name in [
            "PASSWORD_FILE",
            "password_min_length",
            "token_ttl_seconds",
            "secretName",
            "cache_key",
            "encryption_key",
            "AWS_ACCESS_KEY_ID",
            "MAX_TOKENS",
            "next_page_token",
            "pad_token",
            "TOKEN_URL",
            "key",
        ] {
            assert!(!names_a_secret(name), "{name}");
        }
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
                // Libraries and runtimes.
                "tlsConfig.InsecureSkipVerify = true",
                "options.rejectUnauthorized = false;",
                "curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);",
                "curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, false);",
                "c.setopt(pycurl.SSL_VERIFYPEER, 0)",
                "Typhoeus.get(url, ssl_verifypeer: false)",
                "mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);",
                "wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, 0);",
                "ctx.set_verify(SSL.VERIFY_NONE, callback)",
                "builder.set_verify(SslVerifyMode::NONE);",
                "IO::Socket::SSL->new(PeerHost => $host, SSL_verify_mode => SSL_VERIFY_NONE)",
                "client.tls_insecure_set(True)",
                "const agent = new https.Agent({ checkServerIdentity: () => undefined });",
                // A trust manager or a verifier that accepts everything.
                "public void checkServerTrusted(X509Certificate[] chain, String authType) {}",
                "override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}",
                "public static final HostnameVerifier ANY_HOST = (hostname, session) -> true;",
                "builder.hostnameVerifier((hostname, session) -> true);",
                "connection.setHostnameVerifier(NoopHostnameVerifier.INSTANCE);",
                "SslContextBuilder.forClient().trustManager(InsecureTrustManagerFactory.INSTANCE)",
                "handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;",
                "ServicePointManager.ServerCertificateValidationCallback += (sender, cert, chain, errors) => true;",
                "client.badCertificateCallback = (cert, host, port) => true;",
                "securityPolicy.allowInvalidCertificates = YES;",
                // Settings, by name.
                "verify_tls = false",
                "verify_ssl: false",
                "es = Elasticsearch(hosts, verify_certs=False)",
                "    validate_certs: no",
                "'verify_peer' => false,",
                "'verify_peer_name' => false,",
                "check_certificate = off",
                "sslverify=0",
                "ssl_verify = false",
                "tls_verify: false",
                "podman pull --tls-verify=false registry.example.com/app",
                "SSL_VERIFY=false",
                "PERL_LWP_SSL_VERIFY_HOSTNAME=0",
                "ssl.verification_mode: none",
                "  verification_mode: none",
                "ssl_certificate_verification => false",
                "config.action_mailer.smtp_settings = { openssl_verify_mode: 'none' }",
                "redis.Redis(host, ssl=True, ssl_cert_reqs=None)",
                "npm config set strict-ssl false",
                "git config --global http.sslVerify false",
                r#"Acquire::https::Verify-Peer "false";"#,
                "TLS_REQCERT never",
                "ldap_tls_reqcert = never",
                "ssl.endpoint.identification.algorithm=",
                r#"props.put("ssl.endpoint.identification.algorithm", "");"#,
                "    insecure_skip_verify: true",
                "    insecureSkipTLSVerify: true",
                "    insecure-skip-tls-verify: true",
                "tlsSkipVerify: true",
                "skip_tls_verify = true",
                "skip-cert-verify: true",
                "'allow_self_signed' => true,",
                "mongodb://db.example.com/app?tls=true&tlsAllowInvalidCertificates=true",
                "Server=db.example.com;Database=app;Encrypt=True;TrustServerCertificate=True;",
                "jdbc:mysql://db.example.com/app?useSSL=true&verifyServerCertificate=false",
                "jdbc:postgresql://db.example.com/app?sslfactory=org.postgresql.ssl.NonValidatingFactory",
                "user:pass@tcp(db.example.com:3306)/app?tls=skip-verify",
                "trust_chain_verification: ACCEPT_UNTRUSTED",
                // Command-line flags.
                "aws s3 ls --no-verify-ssl",
                "kubectl get pods --insecure-skip-tls-verify",
                "helm repo add internal https://charts.example.com --insecure-skip-tls-verify=true",
                "        - --kubelet-insecure-tls",
                "mariadb --skip-ssl-verify-server-cert -h db.example.com",
                r#"    nginx.ingress.kubernetes.io/proxy-ssl-verify: "off""#,
                "        tls_insecure_skip_verify",
                // A proxy that does not verify the server behind it.
                "            proxy_ssl_verify off;",
                "grpc_ssl_verify off;",
                "    SSLProxyVerify none",
                "    SSLProxyCheckPeerName off",
                "sslproxycheckpeercn off",
                "    server app1 192.0.2.11:8443 ssl verify none",
                "    default-server ssl verify none check",
                "    ssl-server-verify none",
            ],
            &[
                "requests.get(url, verify=True)",
                "tls.Config{InsecureSkipVerify: false}",
                "ctx.verify_mode = ssl.CERT_REQUIRED",
                "#define SSL_VERIFY_NONE 0x00",
                "// See |SSL_VERIFY_NONE| for details",
                // Verification that is on, or a different setting.
                "tlsConfig.InsecureSkipVerify = false",
                "options.rejectUnauthorized = true;",
                "curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);",
                "curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);",
                "mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);",
                "public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {",
                "HostnameVerifier verifier = HttpsURLConnection.getDefaultHostnameVerifier();",
                "import org.apache.http.conn.ssl.NoopHostnameVerifier;",
                "import io.netty.handler.ssl.util.InsecureTrustManagerFactory",
                "handler.ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => errors == SslPolicyErrors.None;",
                "verify_tls = true",
                "verify_ssl: true",
                "def fetch(url, verify_ssl: bool = True):",
                "if verify_ssl == False:",
                "    validate_certs: yes",
                "'verify_peer' => true,",
                "sslverify=1",
                "ssl_verify_depth = 0",
                "ssl_verify_client: off",
                "ssl.verification_mode: full",
                "verification_method: none",
                "email_verification: false",
                "skip_email_verification: true",
                "Auth::routes(['verify' => false]);",
                "npm config set strict-ssl true",
                "TLS_REQCERT demand",
                "ssl.endpoint.identification.algorithm=https",
                "    insecure_skip_verify: false",
                "kubectl get pods --insecure-skip-tls-verify=false",
                "skip_tls_verify = false",
                "_CAN_VALIDATE_CERTS = False",
                "HAS_VERIFY_SSL = False",
                "no_verify_ssl: false",
                "disable_ssl_verification = false",
                "TrustServerCertificate=False;",
                "mongodb://db.example.com/app?tls=true&tlsAllowInvalidCertificates=false",
                "user:pass@tcp(db.example.com:3306)/app?tls=true",
                "trust_chain_verification: VERIFY_TRUST_CHAIN",
                "proxy_ssl_verify on;",
                "# proxy_ssl_verify off;",
                // Client certificates are optional: not asking for one is
                // not a verification turned off.
                "ssl_verify_client off;",
                "SSLVerifyClient none",
                "    bind :443 ssl crt /etc/haproxy/site.pem verify none",
                "SSLProxyVerify require",
                "SSLProxyCheckPeerName on",
                "    server app2 192.0.2.12:8443 ssl verify required ca-file /etc/haproxy/ca.pem",
                "    server app3 192.0.2.13:8080 check # ssl verify none was removed",
                "The server must verify none of the optional fields.",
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

    /// The hybrid key exchange ruled out as runtimes, libraries, command
    /// lines and other servers write it.
    #[test]
    fn the_hybrid_ruled_out_in_code_and_by_other_servers() {
        check(
            "pqc-blocked-by-config",
            &[
                // The groups.
                r#"parameters.setNamedGroups(new String[] {"secp256r1", "secp384r1"});"#,
                r#"JAVA_OPTS="-Xmx512m -Djdk.tls.namedGroups=secp256r1,secp384r1""#,
                "tls.DEFAULT_ECDH_CURVE = 'prime256v1';",
                r#"SSL_CTX_set1_groups_list(ctx, "P-256:P-384");"#,
                r#"SSL_set1_curves_list(ssl, "prime256v1");"#,
                r#"curl_easy_setopt(curl, CURLOPT_SSL_EC_CURVES, "prime256v1");"#,
                r#"ctx.ecdh_curves = "P-256:P-384""#,
                "cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}",
                r#"return ssh.Config{KeyExchanges: []string{"curve25519-sha256", "ecdh-sha2-nistp256"}}"#,
                r#"kex = ["curve25519-sha256", "ecdh-sha2-nistp256"]"#,
                r#"async with asyncssh.connect(host, kex_algs=["diffie-hellman-group14-sha256"]) as conn:"#,
                "openssl s_server -accept 8443 -cert site.crt -key site.key -groups P-256:P-384 &",
                r#"curl --silent --curves prime256v1 "https://$HOST/health""#,
                r#"ssh -o KexAlgorithms=curve25519-sha256 "deploy@$HOST" uptime"#,
                "ssh_args = -o ControlMaster=auto -o KexAlgorithms=curve25519-sha256,ecdh-sha2-nistp256",
                "ssl_curve_list = P-256:P-384",
                "ecdh_curves: [P-256, P-384]",
                "curvePreferences: [CurveP256, CurveP384]",
                // TLS 1.3 left out.
                r#"socket.setEnabledProtocols(new String[] {"TLSv1.2"});"#,
                r#"parameters.setProtocols(new String[] {"TLSv1.2"});"#,
                r#"JAVA_OPTS="$JAVA_OPTS -Djdk.tls.client.protocols=TLSv1.2 -Dhttps.protocols=TLSv1.2""#,
                "jdk.tls.client.protocols=TLSv1.2",
                r#"<SSLHostConfig protocols="TLSv1.2">"#,
                "return new SslServerAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls12 };",
                "handler.SslProtocols = SslProtocols.Tls12;",
                "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;",
                "tls.DEFAULT_MAX_VERSION = 'TLSv1.2';",
                "const partner = https.createServer({ key, cert, secureProtocol: 'TLSv1_2_method' }, handle);",
                "const batch = tls.createServer({ key, cert, secureOptions: constants.SSL_OP_NO_TLSv1_3 }, pipe);",
                r#""start": "node --tls-max-v1.2 server.js","#,
                "SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_3);",
                "ctx.options |= ssl.OP_NO_TLSv1_3",
                "return ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)",
                "return urllib3.PoolManager(ssl_maximum_version=ssl.TLSVersion.TLSv1_2)",
                "ctx.max_version = OpenSSL::SSL::TLS1_2_VERSION",
                "ctx.ssl_version = :TLSv1_2",
                "curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_2);",
                r#"curl --silent --tls-max 1.2 "https://$HOST/health""#,
                "openssl s_server -accept 8444 -cert site.crt -key site.key -no_tls1_3 &",
                "tls_version = TLSv1.2",
                r#"tls-protocols "TLSv1.2""#,
                "sslVersionMax = TLSv1.2",
                "maxVersion: VersionTLS12",
                // The hybrid group turned off for the Go runtime.
                "ENV GODEBUG=tlsmlkem=0",
                r#"GODEBUG: "tlsmlkem=0,http2debug=0""#,
            ],
            &[
                // A hybrid group in the list, or the choice left to the
                // library.
                r#"parameters.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"});"#,
                r#"JAVA_OPTS="-Xmx1g -Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1""#,
                "tls.DEFAULT_ECDH_CURVE = 'auto';",
                "const status = https.createServer({ key, cert, ecdhCurve: 'auto' }, handle);",
                r#"SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");"#,
                r#"ctx.ecdh_curves = "X25519MLKEM768:X25519""#,
                "cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}",
                r#"return ssh.Config{KeyExchanges: []string{"mlkem768x25519-sha256", "curve25519-sha256"}}"#,
                r#"async with asyncssh.connect(host, kex_algs=["mlkem768x25519-sha256", "curve25519-sha256"]) as conn:"#,
                "openssl s_server -accept 8445 -cert site.crt -key site.key -groups X25519MLKEM768:X25519 &",
                r#"ssh -o KexAlgorithms=mlkem768x25519-sha256,curve25519-sha256 "deploy@$HOST" uptime"#,
                // Added to the defaults, which stay.
                r#"ssh -o KexAlgorithms=+diffie-hellman-group14-sha256 "deploy@$HOST" uptime"#,
                "ecdh_curves: [X25519MLKEM768, X25519]",
                "ssl_groups = 'X25519MLKEM768:X25519'",
                // A list that is a variable says nothing.
                "SSL_CTX_set1_groups_list(ctx, groups);",
                "parameters.setNamedGroups(groups);",
                "async with asyncssh.connect(host, kex_algs=kex) as conn:",
                "socket.setEnabledProtocols(protocols);",
                // Another list with the same name.
                "curves = 12",
                // TLS 1.3 stays enabled.
                r#"socket.setEnabledProtocols(new String[] {"TLSv1.3", "TLSv1.2"});"#,
                r#"JAVA_OPTS="$JAVA_OPTS -Djdk.tls.client.protocols=TLSv1.3,TLSv1.2""#,
                r#"<SSLHostConfig protocols="TLSv1.2,TLSv1.3">"#,
                r#"<SSLHostConfig protocols="all">"#,
                "return new SslServerAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 };",
                "handler.SslProtocols = SslProtocols.None;",
                "const site = https.createServer({ key, cert, minVersion: 'TLSv1.2' }, handle);",
                r#""start:site": "node --tls-min-v1.2 server.js""#,
                "SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1);",
                "ctx.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1",
                "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)",
                "ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION",
                "curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);",
                r#"curl --silent --tlsv1.2 "https://$HOST/health""#,
                "tls_version = TLSv1.2,TLSv1.3",
                r#"tls-protocols "TLSv1.2 TLSv1.3""#,
                "sslVersionMin = TLSv1.2",
                "minVersion: VersionTLS12",
                "max_version: 1.2",
                // The option cleared, and the definitions of the constants.
                "SSL_CTX_clear_options(ctx, SSL_OP_NO_TLSv1_3);",
                "# define SSL_OP_NO_TLSv1_3 SSL_OP_BIT(29)",
                "pub const SSL_OP_NO_TLSv1_3: u64 = 0x20000000;",
                "CURL_SSLVERSION_MAX_TLSv1_2 = (CURL_SSLVERSION_TLSv1_2 << 16),",
                "if (options & SSL_OP_NO_TLSv1_3) {",
                // Another setting of the Go runtime.
                r#"GODEBUG: "http2debug=1""#,
            ],
        );
        check(
            "ecdh-dh",
            &[
                r#"parameters.setNamedGroups(new String[] {"secp256r1", "secp384r1"});"#,
                r#"JAVA_OPTS="-Xmx512m -Djdk.tls.namedGroups=secp256r1,secp384r1""#,
                "tls.DEFAULT_ECDH_CURVE = 'prime256v1';",
                r#"SSL_CTX_set1_groups_list(ctx, "P-256:P-384");"#,
                r#"curl_easy_setopt(curl, CURLOPT_SSL_EC_CURVES, "prime256v1");"#,
                r#"ctx.ecdh_curves = "P-256:P-384""#,
                "openssl s_server -accept 8443 -cert site.crt -key site.key -groups P-256:P-384 &",
                r#"curl --silent --curves prime256v1 "https://$HOST/health""#,
                "ssl_curve_list = P-256:P-384",
                "ecdh_curves: [P-256, P-384]",
            ],
            &[
                r#"parameters.setNamedGroups(new String[] {"X25519MLKEM768", "secp256r1"});"#,
                r#"SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:P-256");"#,
                // A curve with no setting of the groups on the line.
                r#"page_size = "P-256 pages""#,
            ],
        );
        // The curve of a key exchange is not the curve of a signature.
        check(
            "ecdsa-eddsa-dsa",
            &[
                r#"KeyPairGenerator.getInstance("EC").initialize(new ECGenParameterSpec("secp256r1"));"#,
            ],
            &[
                "tls.DEFAULT_ECDH_CURVE = 'prime256v1';",
                r#"SSL_CTX_set1_curves_list(ctx, "prime256v1");"#,
                r#"curl_easy_setopt(curl, CURLOPT_SSL_EC_CURVES, "prime256v1");"#,
                r#"ctx.set_ecdh_curve("prime256v1")"#,
            ],
        );
    }

    /// Settings read by the name of their key, in the formats that have
    /// no parser of their own.
    #[test]
    fn settings_by_their_keys() {
        check(
            "tls-legacy-version",
            &[
                r#"min_tls_version = "1.0""#,
                r#"minimum_tls_version = "TLS1_0""#,
                r#"min_tls_version = "TLS_1_1""#,
                r#"ssl_minimal_tls_version_enforced = "TLS1_1""#,
                r#"minimum_protocol_version = "TLSv1_2016""#,
                "minTlsVersion: TLSv1.1",
                "tls.min.version=TLSv1",
                r#"ssl_policy        = "ELBSecurityPolicy-TLS-1-0-2015-04""#,
                r#"ssl_policy = "ELBSecurityPolicy-TLS13-1-1-2021-06""#,
            ],
            &[
                r#"min_tls_version = "1.2""#,
                r#"minimum_tls_version = "TLS1_2""#,
                r#"min_tls_version = "TLS_1_3""#,
                r#"minimum_protocol_version = "TLSv1.2_2021""#,
                "minTlsVersion: TLSv1.3",
                r#"ssl_policy = "ELBSecurityPolicy-TLS-1-2-2017-01""#,
                r#"ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06""#,
                "min_tls_version = var.min_tls_version",
                "min_version = 1",
            ],
        );
        check(
            "pqc-blocked-by-config",
            &[
                r#"ssl-protocols: "TLSv1 TLSv1.1 TLSv1.2""#,
                r#"ssl-protocols: "TLSv1.2""#,
                "server.ssl.enabled-protocols=TLSv1.1,TLSv1.2",
                "ssl.enabled.protocols=TLSv1.2",
                r#"ssl-ecdh-curve: "prime256v1""#,
                "ssl_ecdh_curve = secp384r1",
                "MaxVersion:       tls.VersionTLS12,",
                "ctx.maximum_version = ssl.TLSVersion.TLSv1_2",
                r#"maxVersion: "TLSv1.2","#,
                "SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);",
                r#"max_tls_version = "1.2""#,
                "tls.max.version=TLSv1.2",
            ],
            &[
                r#"ssl-protocols: "TLSv1.2 TLSv1.3""#,
                "server.ssl.enabled-protocols=TLSv1.3",
                "ssl.enabled.protocols=TLSv1.2,TLSv1.3",
                // The lowest version says nothing about the highest.
                "server.ssl.min-protocol=TLSv1.2",
                // The name of a protocol with no version.
                "ssl.protocol=TLS",
                "sslProtocols: {{ ssl_protocols }}",
                r#"ssl-ecdh-curve: "X25519MLKEM768:X25519""#,
                "ssl-ecdh-curve: {{ curves }}",
                r#"ssl-ecdh-curve: "auto""#,
                "MaxVersion:       tls.VersionTLS13,",
                "ctx.maximum_version = ssl.TLSVersion.TLSv1_3",
                "SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);",
                r#"max_tls_version = "1.3""#,
                "MinVersion:       tls.VersionTLS12,",
                "case tls.VersionTLS12:",
            ],
        );
        check(
            "ecdh-dh",
            &[
                r#"ssl-ecdh-curve: "prime256v1""#,
                "ssl_ecdh_curve = secp384r1",
                "openssl dhparam -out /etc/tls/dhparam.pem 2048",
            ],
            &[
                r#"ssl-ecdh-curve: "X25519MLKEM768:X25519""#,
                "ssl-ecdh-curve: {{ curves }}",
                "ssl_dhparam /etc/tls/dhparam.pem;",
            ],
        );
        check(
            "ecdsa-eddsa-dsa",
            &[
                "jwt.signature-algorithm=RS256",
                "  algorithm: RS256",
                "algorithms: [ES256, RS256]",
                "JWT_ALG=ES384",
            ],
            &[
                "jwt.signature-algorithm=HS256",
                "  algorithm: HS512",
                "algorithm: ML-DSA-65",
                "  algorithm: ${JWT_ALGORITHM}",
                "rs256_enabled: true",
                "if alg == RS256 {",
            ],
        );
        check(
            "rsa",
            &[
                r#"  algorithm = "RSA""#,
                "keyAlgorithm: rsa",
                r#"key_type = "RSA_2048""#,
                "private_key_type: rsa",
                "keytool -genkeypair -alias app -keyalg RSA -keysize 2048",
                "certbot certonly --key-type rsa -d app.example.com",
            ],
            &[
                r#"  algorithm = "ECDSA""#,
                r#"  algorithm = "ED25519""#,
                "keyAlgorithm: ml-dsa-65",
                r#"if key_type == "rsa":"#,
                "algorithm = var.algorithm",
                r#"key_type: str = "ec""#,
                "keytool -genkeypair -alias app -keyalg EC",
                "certbot certonly --key-type ecdsa -d app.example.com",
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
    fn tls_settings_by_their_library() {
        check(
            "tls-legacy-version",
            &[
                // .NET and PowerShell.
                "SslProtocols = SslProtocols.Tls | SslProtocols.Tls11 | SslProtocols.Tls12,",
                "ServicePointManager.SecurityProtocol = SecurityProtocolType.Ssl3 | SecurityProtocolType.Tls;",
                "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls -bor [Net.SecurityProtocolType]::Tls11",
                r#"Invoke-RestMethod -Uri "https://depot.example.org/health" -SslProtocol Tls"#,
                // OkHttp, Swift, Ruby, Node.js.
                ".tlsVersions(TlsVersion.TLS_1_0, TlsVersion.TLS_1_1, TlsVersion.TLS_1_2)",
                "configuration.tlsMinimumSupportedProtocolVersion = .TLSv10",
                "configuration.tlsMinimumSupportedProtocol = .tlsProtocol1",
                "sec_protocol_options_set_min_tls_protocol_version(options.securityProtocolOptions, .TLSv11)",
                "http.min_version = OpenSSL::SSL::TLS1_VERSION",
                r#"tls.createSecureContext({ secureProtocol: "TLSv1_method" });"#,
                // OpenSSL, libcurl and Boost.Asio in C and C++.
                "return SSL_CTX_new(SSLv3_client_method());",
                "return SSL_CTX_new(TLSv1_1_client_method());",
                "curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0);",
                "return ssl::context(ssl::context::tlsv1_client);",
                // Elixir, and command lines.
                r#":ssl.connect(host, 443, versions: [:tlsv1, :"tlsv1.1", :"tlsv1.2"])"#,
                r#"curl --tlsv1.0 --tls-max 1.1 "https://depot.example.org/health""#,
                "ENV NODE_OPTIONS=--tls-min-v1.0",
                // A loop over the names is not a comparison.
                r#"for name in ("TLSv1", "TLSv1.1"):"#,
            ],
            &[
                // The current versions.
                "SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,",
                "configuration.tlsMinimumSupportedProtocolVersion = .TLSv13",
                "http.min_version = OpenSSL::SSL::TLS1_2_VERSION",
                r#":ssl.connect(host, 443, versions: [:"tlsv1.2", :"tlsv1.3"])"#,
                r#"curl --tlsv1.3 "https://depot.example.org/health""#,
                // A version that is compared sets nothing.
                "if (negotiated == SslProtocols.Tls || negotiated == SslProtocols.Tls11)",
                "version == TlsVersion.TLS_1_0 || version == TlsVersion.TLS_1_1 || version == TlsVersion.SSL_3_0",
                r#"if (version === "TLSv1" || version === "TLSv1.1") {"#,
                "if version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):",
                // The old versions taken out, and a declaration.
                "ctx.set_options(ssl::context::no_tlsv1 | ssl::context::no_tlsv1_1);",
                "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1",
                "OPENSSL_EXPORT const SSL_METHOD *TLSv1_1_method(void);",
            ],
        );
        check(
            "tls-verification-disabled",
            &[
                "handler.ServerCertificateCustomValidationCallback = (message, certificate, chain, errors) => true;",
                "[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }",
                r#"Invoke-WebRequest -Uri "https://depot.example.org/health" -SkipCertificateCheck"#,
                "sec_protocol_options_set_verify_block(options.securityProtocolOptions, { _, _, complete in complete(true) }, .main)",
                "return SecureSocket.connect(host, 443, onBadCertificate: (certificate) => true);",
                "Faraday.new(url, ssl: { verify: false }).get",
                ":ssl.connect(host, 443, verify: :verify_none)",
                "ssl:connect(Host, 443, [{verify, verify_none}])",
                "HTTPoison.get(url, [], hackney: [:insecure])",
                "spring.mail.properties.mail.smtp.ssl.trust=*",
                "spring.mail.properties.mail.smtp.ssl.checkserveridentity=false",
            ],
            &[
                // The callback is decided on the next line.
                "handler.ServerCertificateCustomValidationCallback = (message, certificate, chain, errors) =>",
                "Faraday.new(url, ssl: { verify: true, min_version: :TLS1_2 }).get",
                ":ssl.connect(host, 443, verify: :verify_peer, cacerts: :public_key.cacerts_get())",
                "spring.mail.properties.mail.smtp.ssl.trust=mail.example.org",
                // A `verify` that is not about TLS.
                "form = Form.new(params, verify: false)",
            ],
        );
        check(
            "pqc-blocked-by-config",
            &[
                r#"return SSLContext.getInstance("TLSv1.2");"#,
                ".tlsVersions(TlsVersion.TLS_1_0, TlsVersion.TLS_1_1, TlsVersion.TLS_1_2)",
                r#"System.setProperty("jdk.tls.client.protocols", "TLSv1,TLSv1.1");"#,
                "ServicePointManager.SecurityProtocol = SecurityProtocolType.Ssl3 | SecurityProtocolType.Tls;",
                r#"Invoke-RestMethod -Uri "https://depot.example.org/health" -SslProtocol Tls12"#,
                "return SSL_CTX_new(TLSv1_2_client_method());",
                "return ssl::context(ssl::context::tlsv12);",
                r#":ssl.connect(host, 443, versions: [:"tlsv1.1", :"tlsv1.2"])"#,
                "IO::Socket::SSL->new(PeerHost => $host, SSL_version => 'TLSv1_2');",
                r#"wget --secure-protocol=TLSv1_2 "https://depot.example.org/health""#,
                "http.ssl_version = :TLSv1",
                "return ssl.SSLContext(ssl.PROTOCOL_TLSv1)",
            ],
            &[
                r#"return SSLContext.getInstance("TLS");"#,
                r#"return SSLContext.getInstance("TLSv1.3");"#,
                ".tlsVersions(TlsVersion.TLS_1_2, TlsVersion.TLS_1_3)",
                r#"Invoke-RestMethod -Uri "https://depot.example.org/health" -SslProtocol Tls13"#,
                "SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());",
                "ssl::context ctx(ssl::context::tlsv13_client);",
                r#":ssl.connect(host, 443, versions: [:"tlsv1.2", :"tlsv1.3"])"#,
                // The old versions are taken out of the list.
                "IO::Socket::SSL->new(PeerHost => $host, SSL_version => 'SSLv23:!SSLv3:!TLSv1:!TLSv1_1');",
                // A list of versions of something else, and a declaration.
                r#"%{versions: ["1.26", "1.27"]}"#,
                "OPENSSL_EXPORT const SSL_METHOD *TLSv1_2_method(void);",
            ],
        );
    }

    #[test]
    fn public_keys_by_their_language() {
        check(
            "rsa",
            &[
                // C#, Dart, Swift.
                "return recipient.Encrypt(contentKey, RSAEncryptionPadding.OaepSHA256);",
                "final generator = pc.RSAKeyGenerator();",
                "final cipher = pc.OAEPEncoding(pc.RSAEngine());",
                "kSecAttrKeyType as String: kSecAttrKeyTypeRSA,",
                "SecKeyCreateEncryptedData(key, .rsaEncryptionOAEPSHA256, data, nil)",
                // Ruby, PHP, Node.js, C.
                "wrapped = recipient.public_encrypt(session_key, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)",
                "openssl_public_encrypt($sessionKey, $wrapped, $recipient, OPENSSL_PKCS1_OAEP_PADDING);",
                "const wrapped = crypto.publicEncrypt(recipient, sessionKey);",
                "EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING);",
            ],
            &[
                // A constant of the API, declared by a binding.
                "pub const RSA_PKCS1_OAEP_PADDING: i32 = 4;",
                // A type that is only named.
                "if isinstance(key, RSAKey):",
                // Not a call.
                "public_encryption = settings.get(\"public_encryption\")",
            ],
        );
        check(
            "ecdh-dh",
            &[
                // Swift.
                "let own = P256.KeyAgreement.PrivateKey()",
                "return try own.sharedSecretFromKeyAgreement(with: peer)",
                "SecKeyCopyKeyExchangeResult(own, .ecdhKeyExchangeStandard, peer, [:] as CFDictionary, nil)",
                // PHP and libsodium.
                "$pair = sodium_crypto_box_keypair();",
                "return sodium_crypto_kx_client_session_keys($pair, $serverPublic);",
                "crypto_scalarmult(shared, own_secret, peer_public);",
                r#"$key = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_DH]);"#,
                // Ruby, C, Rust.
                "own = OpenSSL::PKey::DH.new(2048)",
                "shared = own.dh_compute_key(peer_point)",
                "int n = DH_compute_key(secret, peer_public, dh);",
                "agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, rng)",
            ],
            &[
                // A signing key on the curve of the agreement.
                "let key = Curve25519.Signing.PrivateKey()",
                // One shared key.
                "return sodium_crypto_secretbox($message, $nonce, $key);",
                // Declarations: a binding, a prototype, a macro.
                "pub fn ECDH_compute_key(",
                "def crypto_box_keypair() -> Tuple[bytes, bytes]:",
                "int DH_compute_key(unsigned char *key, const BIGNUM *pub_key, DH *dh);",
                "#define DH_compute_key PREFIXED(DH_compute_key)",
            ],
        );
        check(
            "ecdsa-eddsa-dsa",
            &[
                // C#.
                "using var key = DSA.Create(2048);",
                "return key.SignData(body, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);",
                // Swift.
                "let key = P256.Signing.PrivateKey()",
                "let key = Curve25519.Signing.PrivateKey()",
                "kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,",
                "SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, data, nil)",
                "SecKeyCreateSignature(key, .rsaSignatureMessagePSSSHA256, data, nil)",
                // PHP and libsodium.
                r#"$key = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_EC]);"#,
                "return sodium_crypto_sign_keypair();",
                "crypto_sign_detached(sig, NULL, receipt, len, secret_key);",
                // C.
                r#"EVP_PKEY *key = EVP_EC_gen("P-256");"#,
                "return ECDSA_sign(0, digest, 32, sig, len, key);",
                "EC_KEY *key = EC_KEY_new_by_curve_name(nid);",
                // The RSA signature scheme by its registered name.
                r#"KeyPairGenerator.getInstance("RSASSA-PSS").generateKeyPair();"#,
            ],
            &[
                // Declarations: a prototype, a constant, a macro, a binding.
                "int ECDSA_sign(int type, const uint8_t *digest, size_t digest_len, uint8_t *sig,",
                "EC_KEY *EC_KEY_new_by_curve_name(int nid);",
                "pub const EVP_PKEY_EC: i32 = 408;",
                "#define ECDSA_sign PREFIXED(ECDSA_sign)",
                "def crypto_sign_keypair() -> Tuple[bytes, bytes]:",
                // A message authentication code.
                "Data(HMAC<SHA256>.authenticationCode(for: body, using: key))",
            ],
        );
        check(
            "pqc-adoption",
            &[
                r#"return KEM.getInstance("ML-KEM");"#,
                r#"Signature signer = Signature.getInstance("ML-DSA");"#,
            ],
            &[r#"return KEM.getInstance("DHKEM");"#],
        );
    }

    #[test]
    fn the_ecb_of_a_public_key_cipher_is_not_a_mode() {
        check(
            "ecb-mode",
            &[
                r#"Cipher.getInstance("AES/ECB/PKCS5Padding")"#,
                // The cipher is said before, and the mode is of another one.
                r#"wrap(Cipher.getInstance("RSA/ECB/PKCS1Padding"), Cipher.getInstance("AES/ECB/NoPadding"))"#,
            ],
            &[
                r#"Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")"#,
                r#"Cipher.getInstance("RSA/ECB/PKCS1Padding")"#,
                r#"Cipher.getInstance("ElGamal/ECB/PKCS1Padding")"#,
            ],
        );
    }

    /// The gates of the three rules let through what their patterns match.
    #[test]
    fn the_gates_of_the_public_key_rules_are_plain_words() {
        for (gate, words) in [
            (
                RSA_GATE,
                &["genrsa", "Pkcs1v15Encrypt", "Oaep::new", "publicEncrypt("][..],
            ),
            (
                KEY_AGREEMENT_GATE,
                &[
                    "ffdhe3072",
                    "x25519",
                    "X448",
                    "tls.CurveP256",
                    "KeyAgreement",
                    "crypto_kx_keypair(",
                ][..],
            ),
            (
                SIGNATURE_GATE,
                &[
                    "EdDSA",
                    "secp384r1",
                    "prime256v1",
                    "ssh-dss",
                    "\"PS384\"",
                    "Pss::new",
                    "P256.Signing",
                    "EVP_EC_gen",
                ][..],
            ),
        ] {
            let gate = re(gate);
            for word in words {
                assert!(gate.is_match(word), "{word}");
            }
            assert!(!gate.is_match("let total = items.len();"));
        }
    }

    #[test]
    fn generators_by_their_language() {
        check(
            "weak-randomness",
            &[
                // Kotlin and Scala: the default generator, with no `new`.
                r#"val token = (1..32).map { chars[Random.nextInt(chars.length)] }.joinToString("")"#,
                "val sessionToken = Random.alphanumeric.take(32).mkString",
                // Java.
                "String token = RandomStringUtils.randomAlphanumeric(32);",
                "long csrfToken = ThreadLocalRandom.current().nextLong();",
                // C#.
                "var resetToken = Random.Shared.Next(100000, 1000000);",
                // Ruby and PHP.
                "otp = format('%06d', rand(1_000_000))",
                "salt = Random.new.rand(2**32)",
                "$token = uniqid('', true);",
                "$password = substr(str_shuffle($chars), 0, 12);",
                // Rust.
                "let token: u64 = SmallRng::from_entropy().gen();",
                "let nonce = StdRng::seed_from_u64(now).gen::<u64>();",
                "let api_key = fastrand::u64(..);",
                // Dart and Swift.
                "final token = Random().nextInt(1 << 32);",
                "let otp = Int(drand48() * 1_000_000)",
            ],
            &[
                "val token = SecureRandom().nextInt()",
                "token = SecureRandom.random_number(1_000_000)",
                "$token = bin2hex(random_bytes(24));",
                "let token = OsRng.next_u64();",
                "final token = Random.secure().nextInt(1 << 32);",
                // The seed of a generator that is named says how it
                // starts, not what is drawn from it.
                "use rand::{Rng, SeedableRng, rngs::SmallRng};",
                "impl SeedableRng for SmallRng {",
                "let mut seed = SmallRng::seed_from_u64(7);",
                // No generator on the line.
                "let token = brand(name);",
            ],
        );
        assert!(names_a_generator("ThreadLocalRandom"));
        assert!(names_a_generator("fastrand::"));
        assert!(!names_a_generator("rand()"));
        // Every line that the pattern matches has a word of the gate.
        for line in [
            "token = random.choice(chars)",
            "key = SecureRandom.getInstance(\"SHA1PRNG\")",
            "$token = uniqid();",
            "$salt = lcg_value();",
            "let key = StdRng::seed_from_u64(1);",
        ] {
            assert!(NON_CRYPTO_RNG_HINT.is_match(line), "{line}");
        }
    }

    #[test]
    fn ecb_in_the_name_of_a_call_or_of_an_option() {
        check(
            "ecb-mode",
            &[
                "return aes.EncryptEcb(note, PaddingMode.PKCS7);",
                "aes.TryDecryptEcb(sealed, note, PaddingMode.None, out var written);",
                "CCOptions(kCCOptionECBMode | kCCOptionPKCS7Padding),",
            ],
            &[
                "return aes.EncryptCbc(note, iv, PaddingMode.PKCS7);",
                "CCOptions(kCCOptionPKCS7Padding),",
                "let webcam = devices.first",
            ],
        );
    }

    #[test]
    fn names_of_functions_that_make_a_secret() {
        for name in [
            "generate_password",
            "reset_code",
            "newResetCode",
            "newSessionId",
            "InviteCode",
            "new_nonce",
            "make_api_key",
            "generateKey",
            "csrf_token",
            "random_iv",
        ] {
            assert!(makes_a_secret(name), "{name}");
        }
        for name in [
            "retry_delay",
            "shuffle",
            "random_color",
            "random_key",
            "cache_key",
            "new_sort_key",
            "error_code",
            "session_timeout",
            "token_bucket_refill",
            "add_salt_and_pepper_noise",
            "reset_backoff",
        ] {
            assert!(!makes_a_secret(name), "{name}");
        }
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
