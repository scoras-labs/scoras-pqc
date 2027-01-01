# Changelog

All notable changes to Scoras PQC are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may
change command-line flags; the JSON `schema_version` changes only when a field
is removed or its meaning changes.

## [Unreleased]

### Added

- The crate is on [crates.io](https://crates.io/crates/scoras-pqc), from 0.4.0
  on: `cargo install --locked scoras-pqc` compiles it, and
  `cargo binstall scoras-pqc` installs the prebuilt release. The next versions
  are published by the `publish.yml` workflow when the GitHub release is
  published, with crates.io trusted publishing, so no token is stored.

## [0.4.0] - 2026-12-31

### Added

- CBOM: every component carries the confidence, detection and context of its
  findings as `scoras-pqc:confidence`, `scoras-pqc:detection` and
  `scoras-pqc:context` properties, and as CycloneDX `evidence.identity`
  (technique per detection; confidence from a fixed ordinal mapping, high 0.9,
  medium 0.6, low 0.3, which is not a calibrated probability). A component
  with several findings takes the highest confidence and lists each detection
  and context once, `production` first. `docs/CBOM.md` documents the mapping
  and the aggregation rule.
- `scoras-pqc report --in DIR` merges the JSON that `scan`, `tls` and `cert`
  wrote into one directory into a single CycloneDX CBOM (1.6 or 1.7,
  `consolidated.cdx.json`), a Markdown report and a JSON report
  (`consolidated.json`, with a new schema, `schemas/report.schema.json`).
  The CBOM adds a `dependencies` graph that links each reachable TLS endpoint's
  protocol to its certificate and key exchange group, and each certificate to
  the algorithm of its key and of its signature (`signatureAlgorithmRef`).
  `report` only reads the files the earlier runs wrote, opens no connection and
  gives the same bytes for the same directory. `schema_version` stays 1.
  Every `scan` and `cert` file counts, and the report names the files that
  record the same `root`; for an endpoint measured more than once, the latest
  measurement counts and the report says how many were replaced.
- Canonical identifiers in the algorithm catalog. Each entry names the
  families of the CycloneDX cryptography registry (`cryptography-defs.json`)
  that describe it, or says why it has none, and carries its object identifier
  where one identifier covers it (per parameter set for ML-KEM, ML-DSA, SLH-DSA
  and EdDSA). Where an algorithm has no single identifier, such as AES, whose
  identifiers depend on the mode, the field is left out. For a public-key
  algorithm the identifier is the type of the key, not the scheme:
  `id-ecPublicKey` for ECDH and ECDSA, `rsaEncryption` for RSA. The CBOM emits
  `cryptoProperties.oid` for algorithm components, and takes
  `algorithmProperties.algorithmFamily` from the catalog. The JSON
  `schema_version` stays 1: the change is additive. `tests/registry.rs` fails
  when an entry has no registry match and no justification;
  `scripts/fetch-schemas.sh` now also downloads the registry (checksum pinned).
- `scoras-pqc ssh HOST[:PORT]...`: reads the identification string and the
  `SSH_MSG_KEXINIT` name-lists (RFC 4253, sections 4.2 and 7.1) of SSH servers
  and closes the connection, with no key exchange and no authentication. The
  key exchange, host key and cipher algorithms offered are classified with
  the algorithm catalog. New rules `ssh-hybrid-kex` (`mlkem768x25519-sha256`,
  `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384`, RFC 10042;
  `sntrup761x25519-sha512`, RFC 9941, also under its earlier
  `@openssh.com` name), `ssh-no-hybrid-kex` and `ssh-unreachable`. Output:
  `ssh-report.md`, `ssh.json` (new `schemas/ssh.schema.json`),
  `ssh-endpoints.csv` and `ssh.cdx.json` (CBOM, protocol type `ssh`).
- `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384`, the other hybrid
  SSH key exchange methods of RFC 10042, are in the algorithm catalog, and
  `pqc-adoption` reports them in code as well as in OpenSSH configuration.
- Policy profiles: `scan` and `cert` take `--policy nist-ir-8547|cnsa-2.0`
  (several, comma-separated) and `--policy-date YYYY-MM-DD`. A finding that
  names an algorithm a profile has dates for gets `policy: [{ profile,
  status, date, source }]` (`allowed`, `deprecated` or `disallowed`), the JSON
  summary gets `summary.policy` with counts per profile, and the Markdown
  report a section that says "does not meet profile X as of DATE according to
  SOURCE". The dates are data in `catalog/policy.toml`, each with its official
  source and the day it was read, evaluated by a built-in date comparison (no
  new dependency). `cnsa-2.0` covers every algorithm and parameter set outside
  the suite, so ML-KEM-768 is evaluated and ML-KEM-1024 is not; a finding that
  does not say the parameter set is counted as not evaluated. Results never
  claim certification or conformance and do not change severity, the exit code
  or `--fail-on`. JSON changes are additive (`schema_version` stays 1);
  `docs/POLICY.md` and `docs/pt-BR/POLITICAS.md` are generated from the policy
  file.

## [0.3.1] - 2026-12-31

### Changed

- The help text and the documentation no longer say that the `tls` probe
  connects like a browser. It offers `X25519MLKEM768`, the hybrid key exchange
  that current browsers offer, and reports what the server negotiates; it does
  not reproduce the full ClientHello of a browser, so a server may answer a
  real browser differently. The probe itself did not change.
- The documentation and the crate description say that the binary is static on
  Linux (the musl builds) only. On macOS and Windows it is one binary that
  links the libraries of the system.
- The opening lines of both READMEs say which commands are offline: `scan` and
  `cert`. `tls` connects to the hosts it is given.
- Both READMEs say near the top that the project is new, that flags may change
  between minor versions before 1.0, and that no cryptographer has reviewed it
  independently yet.
- Both READMEs and `CONTRIBUTING.md` state that the project is developed with
  the help of AI coding agents, and that the person who signs off a change is
  its author and is responsible for it.
- The limitations in both READMEs give the precision and recall measured on the
  holdout set of the corpus, with the size of the sample and the rule with the
  most false positives. A test fails when these numbers differ from
  `docs/ACCURACY.md`.

### Security

- A secret that no rule recognizes could appear in a report when its line had
  another finding, for example a password passed as a plain argument next to an
  RSA call: the evidence of that finding was the whole line. Quoted values that
  look like a password or a generated key are now hidden in every evidence. A
  secret that looks like neither can still appear, and the documentation says
  so. The findings do not change; a finding whose evidence changes gets a new
  fingerprint, so a baseline that accepted it has to be written again.

### Fixed

- The "How it works" diagram in both READMEs shows the syntax-tree step (Python,
  JavaScript, TypeScript and Go) and the right number of line rules, 19.
- The remediation of `tls-unreachable` said that a browser would fail the same
  way. A browser may still connect: it can fetch missing intermediate
  certificates and accept cipher suites the probe does not offer.

## [0.3.0] - 2026-12-12

### Added

- A labelled corpus in `corpus/`: six synthetic projects (Python, JavaScript
  and TypeScript, Go, Java, C, Rust, shell, server and application
  configuration, key files) with a hand-written label for every line that
  `scan` reports or should report: a problem, an inventory entry, nothing, or
  a matter of convention. `tests/corpus.rs` keeps the labels sound and
  requires a label for every finding; `cargo test --test corpus -- --nocapture`
  prints precision and recall by rule, language and project, and every
  disagreement between the labels and the scanner.
- `docs/ACCURACY.md`, generated from the corpus: precision and recall of
  `scan` by rule and by language, with the version and the date, every line
  on which the scanner and the labels disagree, and the limits of the
  measurement. A test fails when the document and the corpus differ, so a
  change in detection that moves a number shows in the same pull request.
- `corpus/baseline.toml` records the precision and recall of the calibration
  set of the corpus. The tests, and so the CI, fail when either falls more
  than two percentage points below the recorded number. Regenerating the
  accuracy document raises the baseline when detection improves and never
  lowers it.
- A second set in the corpus, `corpus/holdout/`: six more synthetic projects
  (TypeScript, PHP, Python, Kotlin and Java, Go with C and Rust,
  infrastructure), written and labelled without running the scanner and
  without reading its source. No rule is corrected against it, so its score
  says more about code the rules have not seen than the score of the
  `calibration` set does. `docs/ACCURACY.md` reports the two sets side by
  side. A label written after the first run, for a line the scanner
  reported and nobody had labelled, has `late = true`, and the document
  counts them and gives the recall without them.
- In the labels of the corpus, the four rules for a credential or a key
  written in a file (`secret-in-config`, `hardcoded-secret`,
  `hardcoded-key-or-nonce`, `hardcoded-key-bytes`) count as one fact on a
  line: a label names the rule that fits the file, and the scanner agrees
  when it reports any of them. A label no longer has to know which name the
  scanner uses.
- nginx, Apache httpd and HAProxy configuration is read by a parser for each
  format (blocks, containers, sections, quoting, comments, continuations).
  The directives that set protocol versions, key-exchange groups and cipher
  strings say what they leave enabled: `tls-legacy-version` when SSL 3.0,
  TLS 1.0 or TLS 1.1 stays on, `ecdh-dh` and `pqc-blocked-by-config` when
  only classical groups are allowed, `pqc-adoption` for a hybrid group, and
  `weak-cipher` for RC4, DES, 3DES or RC2. These findings have confidence
  `high`, detection `parsed`, and a new `config` object (software,
  directive, scope such as `server example.com`, and the protocols or groups
  left enabled) in JSON and SARIF; the JSON Schemas define it.
- Files in `sites-available` and `sites-enabled` directories are scanned as
  configuration, with or without an extension, and so are templates of
  configuration files (`nginx.conf.j2`, `haproxy.cfg.tmpl`).
- A server or client configuration that leaves TLS 1.3 disabled is reported
  as `pqc-blocked-by-config`: the hybrid post-quantum groups exist only in
  TLS 1.3. This covers a version list without it (`ssl_protocols TLSv1.2`,
  `SSLProtocol -all +TLSv1.2`), a maximum below it (`ssl-max-ver TLSv1.2`,
  `MaxProtocol = TLSv1.2`) and `no-tlsv13`. The `config` object has the
  versions left enabled and `hybrid: false`. The title of the rule is now
  "Configuration rules out the hybrid post-quantum key exchange".
- The OpenSSL configuration file (`openssl.cnf`) is read by a parser:
  `MinProtocol`, `Protocol`, `Groups`, `Curves` and `CipherString` in a
  section give the same findings as the server directives, with `software`
  `openssl` and the section as `scope` in the `config` object.
- OpenSSH configuration (`sshd_config`, `ssh_config`) is read by a parser:
  `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` (and the
  older and related names) and `Ciphers`, in `Host` and `Match` blocks. A
  list that replaces the defaults is judged as a whole; `+` and `^` lists
  report what they add and keep the defaults; a `-` list is reported only
  when it removes every hybrid key exchange (`pqc-blocked-by-config`).
  Findings have `software` `openssh` and the block as `scope`.
- New rule `ssh-host-key-verification-disabled` (high, CWE-322): an SSH
  client that accepts any host key. It reports `StrictHostKeyChecking` set
  to `no` or `off` (on a command line, in `ssh_config`, or in a library that
  takes the same option), a known-hosts file set to `/dev/null`,
  `host_key_checking = False` and `ANSIBLE_HOST_KEY_CHECKING=False`, and the
  calls of SSH libraries that say the same (`AutoAddPolicy` and
  `WarningPolicy`, `InsecureIgnoreHostKey()`, `PromiscuousVerifier`,
  `known_hosts=None`, `verify_host_key: :never`). `accept-new` and `ask`
  are not reported: they still refuse a key that changed.
- GitHub Action (`action.yml` at the repository root): installs the prebuilt
  release that matches the action's ref, checks the archive against the
  release's `SHA256SUMS` (and, on request, its build provenance), runs `scan`,
  uploads `findings.sarif` to code scanning and adds the report to the job
  summary. Inputs and outputs are in `docs/USAGE.md`.

### Changed

- `scan` takes about a tenth less processor time on large trees. A rule
  whose pattern is large has a gate: a small pattern that every line the
  rule fires on matches. The gates were searched one by one on every line.
  One pattern made of all the gates of the rules that apply to the kind of
  file is now searched first, and a line it does not match, which is most
  lines, goes to no gated rule. The findings are the same.
- The map of Brazilian rules (`docs/pt-BR/BRASIL-LGPD.md`) lists
  `ssh-host-key-verification-disabled` in its table by category of
  finding.
- The crate can be published to crates.io (`publish = false` removed), and
  only files at the crate root are packaged. `cargo binstall` metadata points
  to the release archives, so `cargo binstall scoras-pqc` installs the prebuilt
  binary once the crate is published.

### Fixed

- `fake-pqc` missed facades whose post-quantum name is in an identifier
  (`MlKemEnvelope`, `KyberEncapsulate`, `Falcon512Signer`), in a string or
  header, or next to a function defined in the same file (`encapsulate`,
  `ml_kem_keygen`, `mlkem768_encaps`), or whose classical implementation calls
  `sign()`, `GenerateKey()` or `generateKeyPair()`. A new project of the
  `calibration` set, `strongbox`, tests these claims alongside real
  post-quantum code, refusals, `TODO` notes and algorithm tables across
  thirteen languages; 15 of its 18 facades were missed and 2 negative files
  were false alarms. Now:
  - `fake-pqc` checks post-quantum algorithm names across identifiers (camelCase
    and parameter suffixes) and strings as well as comments, while ignoring
    refusals (`NotImplementedError`, `UnsupportedOperationException`,
    comparison-and-throw checks, `"not supported"` notes) and `TODO`/`FIXME`
    migration comments;
  - post-quantum operations require a known post-quantum library, provider or
    hybrid group, or a post-quantum call not defined in the same file, outside
    comments; generic classical verbs (`sign`, `keygen`, `generateKeyPair`) no
    longer hide a facade, and prose such as `"to encrypt (also ...)"` no longer
    counts as a cryptographic call;
  - when `fake-pqc` fires on a file, `pqc-adoption` findings in the same file
    are dropped so the claim is not listed as adoption.
- `tls-legacy-version`, `tls-verification-disabled` and
  `pqc-blocked-by-config` missed the settings of TLS where a library names
  them in its own way. A new project of the `calibration` set, `uplink`,
  has TLS clients that keep the old versions of the protocol or turn the
  verification of the server off, with the libraries of fifteen languages
  and in the settings of a runtime and of a container, next to the same
  clients with the current versions and the verification on, and to the
  old versions in texts, comments and refusals; 52 of its 127 problems were
  missed, and there were 2 false alarms. Now:
  - `tls-legacy-version` knows the versions of .NET and PowerShell
    (`SslProtocols.Tls`, `SecurityProtocolType.Ssl3`, `-SslProtocol Tls`),
    of OkHttp (`TlsVersion.TLS_1_0`), of Swift
    (`tlsMinimumSupportedProtocolVersion = .TLSv10`), of Ruby
    (`OpenSSL::SSL::TLS1_VERSION`), of Erlang and Elixir
    (`versions: [:tlsv1]`), the methods of OpenSSL that fix a version
    (`TLSv1_1_client_method()`, `secureProtocol: "TLSv1_method"`), the
    versions of libcurl and of Boost.Asio, and the options of curl and of
    Node.js on a command line (`--tlsv1.0`, `--tls-max 1.1`,
    `--tls-min-v1.0`);
  - `tls-verification-disabled` knows a callback of .NET or PowerShell
    that accepts every certificate
    (`ServerCertificateCustomValidationCallback = (...) => true`,
    `{ $true }`), `-SkipCertificateCheck`, a verify block of Swift that
    completes with `true`, `onBadCertificate` of Dart, `ssl: { verify:
    false }` of Ruby, `verify_none` and `hackney: [:insecure]` of Erlang
    and Elixir, and the mail session of Java (`mail.smtp.ssl.trust=*`,
    `checkserveridentity=false`);
  - in Swift and Objective-C, the trust of a server that is accepted
    (`URLCredential(trust:)`) is reported when nothing in the file
    evaluates it or reads its certificates;
  - `pqc-blocked-by-config` reports a context or a method of one version
    below TLS 1.3 in Java, C, C++, Perl and on a command line
    (`SSLContext.getInstance("TLSv1.2")`, `TLSv1_2_client_method()`,
    `ssl::context::tlsv12`, `SSL_version => 'TLSv1_2'`,
    `wget --secure-protocol=TLSv1_2`), and a list of versions with no
    TLS 1.3 in OkHttp, Erlang and Elixir, PowerShell and a system property
    of Java set in code; a version that a list takes out
    (`'SSLv23:!SSLv3:!TLSv1'`) no longer counts as enabled;
  - a version that a line compares with another value
    (`if (negotiated == SslProtocols.Tls)`, `version === "TLSv1"`,
    `if version in (...)`) is no longer reported by `tls-legacy-version`:
    a comparison sets nothing;
  - `curl --tlsv1.0` is no longer taken for an option that removes the
    version.

  `tls-legacy-version` now has a gate of plain words. `uplink`: 127 of 127
  found, no false alarm. On the `holdout` set, which no correction was
  written against, `tls-legacy-version` went from 13 to 14 of 17.
- `rsa`, `ecdh-dh` and `ecdsa-eddsa-dsa` missed the classic public-key
  algorithms where a library names them in its own way. A new project of
  the `calibration` set, `courier`, makes key pairs, agrees on keys, signs
  and encrypts to a public key with the libraries of thirteen languages,
  next to the post-quantum algorithms, to HMACs and symmetric boxes, and to
  the names of the algorithms in texts, comments and refusals; 32 of its 85
  problems were missed, and there were 4 false alarms. Now:
  - the three rules know the names of .NET (`RSAEncryptionPadding`,
    `DSA.Create`, `RSASignaturePadding`), of CryptoKit and the Security
    framework (`P256.Signing`, `P256.KeyAgreement`, `kSecAttrKeyTypeRSA`,
    `.ecdsaSignatureMessageX962SHA256`), of Ruby, PHP and Node.js
    (`public_encrypt(`, `openssl_public_encrypt(`, `OpenSSL::PKey::DH`,
    `OPENSSL_KEYTYPE_EC`), of libsodium in any binding (`crypto_box...(`,
    `crypto_kx...(`, `crypto_sign...(`), of OpenSSL (`EVP_EC_gen`,
    `ECDSA_sign`, `EC_KEY_new_by_curve_name`, `DH_compute_key(`,
    `RSA_PKCS1_OAEP_PADDING`), of Dart and Java (`RSAKeyGenerator`,
    `RSAEngine`, `"RSASSA-PSS"`) and the agreement constants of Rust
    (`ECDH_P256`); the table is in the usage guide;
  - the syntax trees resolve the boxes and the signatures of NaCl in Python
    and Go (`nacl.public`, `nacl.signing`, `nacl/box`, `nacl/sign`) and the
    key generation of Paramiko;
  - in Rust, a key made from a type that is imported from a crate of one
    algorithm (`use ed25519_dalek::SigningKey;` ...
    `SigningKey::generate(&mut OsRng)`) is reported on the line that makes
    it, besides the import;
  - `ecb-mode` no longer reports the `ECB` in the transformation of a
    public-key cipher (`"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"`), which has
    no mode of operation; `rsa` reports the line;
  - a registered name kept under a name that says it is refused
    (`REFUSED = new Set(["RSA-OAEP"])`) is inventory at `info` in the
    languages with a syntax tree, no longer a problem;
  - `pqc-adoption` lists a provider asked for a family alone
    (`KEM.getInstance("ML-KEM")`);
  - the declaration of a function or of a constant of a C API, in the
    library or in a binding (`pub fn ECDH_compute_key(`,
    `pub const EVP_PKEY_RSA: i32 = 6;`, a C prototype), is no longer
    reported by these rules.

  The three rules now have a gate of plain words, like the other rules, so
  their patterns run only on the lines that can name their algorithm.
  `courier`: 85 of 85 found, no false alarm. On the `holdout` set, which
  no correction was written against, `rsa` went from 8 to 9 of 9 and
  `ecb-mode` lost its one false alarm.
- `weak-randomness` and `ecb-mode` missed outside the languages they were
  written for. A new project of the `calibration` set, `help-desk`, draws
  session tokens, reset codes and invitation codes from the general-purpose
  generator of each language, next to the same values from the secure one
  and to the general-purpose generator where nothing is secret, and
  encrypts the notes of a ticket block by block, next to an authenticated
  mode, in twelve languages; 20 of its 41 problems were missed (14 of 24 of
  `weak-randomness`, 6 of 17 of `ecb-mode`). Now:
  - `weak-randomness` knows the general-purpose generators of Kotlin,
    Scala, C#, Dart, Ruby, PHP, Rust and Swift (`ThreadLocalRandom`,
    `Random.nextInt`, `Random.Shared`, `Random()`, `rand(n)`,
    `str_shuffle`, `uniqid`, `SmallRng`, `StdRng::seed_from_u64`,
    `drand48`); the table is in the usage guide;
  - a function that is one expression on the line of its header is read by
    its name (`fun inviteCode(): String = ...`,
    `string ResetCode() => ...;`);
  - `ecb-mode` reads the mode in the name of a call or of an option
    (`EncryptEcb`, `kCCOptionECBMode`), and ECB written by hand in Rust (a
    loop that gives each block to `encrypt_block`, or `encrypt_blocks`) and
    in Go (`block.Encrypt(dst[i:], src[i:])`, or two slices that move on
    after each block). One block outside a loop and a call with an XOR in
    the lines of its block (a chained mode, a counter mode, a MAC) are not
    reported;
  - the seed of a generator that is named (`SeedableRng`,
    `let mut seed = SmallRng::seed_from_u64(7)`) is not a secret drawn
    from it.
  `weak-randomness` now has a gate of plain words, so its pattern is
  searched only on the lines that can have a generator.
- `weak-hash` reported as a problem where MD5 or SHA-1 protects nothing. A
  new project of the `calibration` set, `media-library`, writes the two
  hashes as checksums, ETags, keys of a cache, names of stored objects,
  shards and identifiers, next to the same hashes over passwords, tokens,
  codes and signatures, in eleven languages; 19 of its 48 lines that are
  not a problem (39 non-security uses, 9 texts) were reported as one. Now:
  - the name of the file says what a hash is for when the line and the
    function do not (`cache.py`, `Checksums.java`, `etag.go`), where the
    name of the function says nothing of its own (`get`, `md5Hex`);
  - `verify` no longer makes a use a security one when the line or the
    function also says checksum (`verify_checksum`);
  - more words say a non-security use: the digest of a file (`md5_file`,
    `FileMd5`, `Digest::SHA1.file`), a change (`has_changed`, `revision`),
    a place among several (`shard`, `bucket`, `partition`, `slot`), a name
    (`avatar`, `filename`, `tempname`, `lock_name`, `memo`), and the digest
    or the hash of something a store keeps (`asset_digest`);
  - `md5_file(...)` and `sha1_file(...)` of PHP are read, as non-security
    uses;
  - in the languages with no syntax tree here (Java, C, C++, C#, Rust,
    Kotlin, Swift, PHP, Ruby and the like), a string on one line that reads
    as a sentence is text, for every rule that reads the name of an
    algorithm: the message of an error or of a notice is no longer a
    finding. Neither is a name that the code compares with a value and
    refuses on the next line.

  One reading became stricter: a digest cut short is still `non-security`,
  except in a function that makes a credential (`reset_code()`,
  `session_token()`, `invite_code()`), where it stays `unknown` and is
  reported.
- `hardcoded-key-bytes` where a cipher, a MAC or a derivation is given the
  value. A new project of the `calibration` set, `vault`, writes keys, IVs,
  nonces and salts in twelve languages, each next to the same call with a
  key that is given and a nonce that is drawn; 60 of its 75 problems were
  not reported. Now read:
  - a key written in the call that takes it, as a text or as a text for a
    decoder (`new SecretKeySpec("...".getBytes(), "AES")`,
    `aes.NewCipher([]byte("..."))`, `new_from_slice(b"...")`,
    `Fernet(b"...")`, `createCipheriv(alg, "...", iv)`,
    `new AesGcm(Convert.FromBase64String("..."))`,
    `EVP_EncryptInit_ex(ctx, cipher, NULL, "...", iv)`,
    `hash_hmac(alg, $body, '...')`, `SymmetricKey(data: ...)`,
    `Key.fromUtf8('...')`);
  - a key in base64 that a decoder is given, and a text of 16 to 128
    characters that reads as generated, under a name that says key
    (`EXPORT_KEY = base64.b64decode("...")`, `NOTES_KEY = "..."`);
  - an IV or a nonce of zeros where the call takes it
    (`new GCMParameterSpec(128, new byte[12])`,
    `gcm.Seal(nil, make([]byte, 12), note, nil)`,
    `Nonce::from_slice(&[0u8; 12])`, `.encrypt(bytes(12), note, None)`,
    `createCipheriv(alg, key, Buffer.alloc(16))`, `aes.IV = new byte[16];`);
  - a buffer of zeros named for an IV or a nonce that a cipher takes
    before anything fills it. The first later line that names the buffer
    decides: a call of a cipher reports the line of the declaration, and a
    generator, a counter or a copy does not;
  - a salt written in the source, under its name or where the derivation
    takes it (`KDF_SALT = b"..."`, `scryptSync(passphrase, "...", 32)`,
    `pbkdf2_hmac("sha256", passphrase, b"...", n)`);
  - `hardcoded-key-or-nonce`: hexadecimal in a list that `pack("H*")`
    turns into bytes.

  Not reported: the same calls with a key, a nonce or a salt that is given
  or drawn, an IV of zeros inside a function that computes a MAC with a
  block cipher, a text longer than 128 characters, a name in camelCase or
  a sentence as the text, and a public key by a word before a hyphen in
  the name.
- `pqc-blocked-by-config` in code, on command lines and in the
  configuration of more servers. A new project of the `calibration` set,
  `transport`, writes the two facts of the rule (the groups pinned to
  classical ones, TLS 1.3 left out) in thirty files; 54 of its 71 problems
  were not reported. Now read:
  - the groups as a list written in a call or a property
    (`setNamedGroups`, `tls.DEFAULT_ECDH_CURVE`,
    `SSL_CTX_set1_groups_list`, `CURLOPT_SSL_EC_CURVES`, `ecdh_curves =`,
    Go's `CurvePreferences =` and `KeyExchanges`, `kex_algs=[...]`), and
    on command lines (`openssl s_server -groups`, `curl --curves`,
    `ssh -o KexAlgorithms=`);
  - TLS 1.3 left out (`setEnabledProtocols`, `jdk.tls.client.protocols`,
    `SslProtocols = SslProtocols.Tls12`, `tls.DEFAULT_MAX_VERSION`,
    `secureProtocol`, `node --tls-max-v1.2`, `SSL_OP_NO_TLSv1_3`,
    `ssl.PROTOCOL_TLSv1_2`, `max_version =`,
    `CURL_SSLVERSION_MAX_TLSv1_2`, `curl --tls-max`, `-no_tls1_3`), and
    the hybrid group turned off for the Go runtime
    (`GODEBUG=tlsmlkem=0`);
  - in configuration: `ssl_curve_list`, `ecdh_curves`, `curvePreferences`
    (also as a block list of YAML), `tls_version`, `tls-protocols`,
    `sslVersionMax`, `maxVersion: VersionTLS12` and
    `<SSLHostConfig protocols="...">`.

  A list that is a variable is not reported, and neither is
  `ecdhCurve: 'auto'`, which was. `ecdh-dh` reports a classical curve as
  the value of these settings, and `ecdsa-eddsa-dsa` no longer reports the
  curve of a key exchange.
- `fake-pqc`: a comment that makes the claim no longer hides it. A word for
  a post-quantum operation counted as the call wherever it was written, so
  `# Post-quantum key encapsulation of the data key` above an RSA-OAEP call
  was not reported. In a comment that itself says post-quantum or names a
  post-quantum algorithm, the word is now part of the claim. The
  cryptographic operation of the file has to be code: a page of
  documentation written as comments is not reported.
- Text that names an algorithm, in two places where it was reported. The
  `calibration` set of the corpus now has no false alarm.
  - `weak-cipher`: where the pattern needs a word for a cipher and the
    name of one, the string that holds the name decides. A sentence in an
    error message under a key named `weak_cipher` is text.
  - A configuration or data file under a directory of translations
    (`locales/`, `locale/`, `_locales/`, `i18n/`, `l10n/`, `translations/`)
    holds the texts of an interface: a name in a value or in a key
    (`"checkout.card.md5": "Card fingerprint (MD5)"`) is not reported.
    Secrets, keys and certificates are still looked for there.
- `weak-hash`: MD5 or SHA-1 that gives a stored object its name is a
  non-security use, reported at info: a hash computed in `blob_name()`,
  `ObjectName()` or `chunk_id()`, or assigned to `object_name`. It takes
  the two words, what is kept (`object`, `blob`, `chunk`, `content`,
  `asset`, `artifact`) and what it is found by (`name`, `id`, `path`,
  `address`, and `object_key`). A security word on the line still decides
  first. Three false alarms of the `calibration` set were of this kind.
- Secrets are found in the forms that code, scripts and deployment files
  give them. A new project of the `calibration` set, `back-office`, has
  them in PHP, Ruby, C#, Kotlin, Go, JavaScript, Python, Java, XML, shell,
  a container file, a Kubernetes manifest and Terraform; the scanner found
  2 of its 38. See "Secrets" in `docs/USAGE.md`.
  - `hardcoded-secret`: an array of settings and a constant
    (`'password' => '...'`, `:password => "..."`, `define('DB_PASSWORD',
    '...')`), the entry of a table (`app.config["SECRET_KEY"] = "..."`), a
    variable with no quotes in a shell or a container file
    (`ENV DB_PASSWORD=...`, `PGPASSWORD=... pg_dump`), a password in a
    connection string (`;Password=...`, `&password=...`,
    `"host=db user=app password=..."`, `app:...@tcp(db)/orders`) and on a
    command line (`mysqldump -p...`, `sshpass -p`, `--password`,
    `curl -u`), the credentials of a request (`Bearer`, `Basic`, a JSON Web
    Token), and a literal where a function takes the secret (`jwt.sign`,
    `jwt.encode`, `SignedString`, `signWith`, `createHmac`, `hmac.new`) or
    the password (`setPassword`, `login`, `auth=(...)`).
  - A password under a shorter name: `smtp_pass`, `DB_PASS`, `"Pass"`,
    `PGPASSWORD`, `SSHPASS`. `first_pass` and `render_pass` are not one.
  - `secret-in-config`: the text of an element
    (`<password>...</password>`), and a name on one line with its value on
    another, reported at the name: `- name: DB_PASSWORD` followed by
    `value: ...`, and `variable "db_password" {` with a `default` inside.
  - Fewer false alarms: a name that is the last part of a path
    (`"dialogs/export/token": "text/export.html#id"`) is not the name of a
    secret.
  - The exception of a rule (a placeholder, a sentinel) is looked for
    after its pattern matched, not before on every line, and the new forms
    are behind filters that cost little. The scan takes 11% to 17% less
    processor time on the trees measured, with the same findings.
- Test code that was taken for production code: a file whose name ends
  with `_tests` before the extension (`public_key_tests.rs`), and in Rust
  the item after `#[cfg(all(test, ...))]`. Keys and secrets there are
  reported at low severity, as in other test code.
- Keys written in the source are found in the shapes that code has them.
  A new project of the `calibration` set, `key-tools`, has them in eight
  languages; the scanner found 2 of its 22. See "Keys written in the
  source" in `docs/USAGE.md`.
  - A value that goes on over the next lines is read whole and reported
    where it starts: the bytes of a key in a list that a formatter wraps,
    hexadecimal text on the line after the call that decodes it, a list
    whose brace is on its own line. The evidence stops at the name.
  - `hardcoded-key-bytes`: a byte with a cast, a conversion or a suffix
    (`(byte) 0x9c`, `0x9c.toByte()`, `0x9cu8`); numbers in decimal inside
    what opens a list of bytes (`new byte[] {12, -87, ...}`); a text turned
    into bytes (`b"..."`, `[]byte("...")`, `"...".getBytes()`,
    `Encoding.UTF8.GetBytes("...")`, `Buffer.from("...")`, an array of
    characters in C); `b"\x00" * 16`. Twelve bytes are enough, the length
    of the nonce of AES-GCM (it was sixteen).
  - Names in PascalCase are names of keys too (`SigningKey`, `MasterKey`).
    A public key named after its algorithm (`kEd25519PublicKey`) and a
    table (`key_table`) are not.
  - `pqc-blocked-by-config`: a list of groups of Go's `crypto/tls` that
    opens at the end of a line is read with the lines after it, so a
    hybrid group on one of them counts.
  - The two rules about keys run their pattern only on a line that has one
    of the words of a key name. The scan is 2% to 3% faster on the trees
    measured.
- Names of the Go and Rust APIs that the patterns did not know. On the
  `calibration` set of the corpus four problems were missed for this reason.
  - `rsa`: the encryption paddings of the Rust `rsa` crate
    (`Pkcs1v15Encrypt`, `Oaep::new`).
  - `ecdh-dh`: the agreement call of the Rust crates
    (`secret.diffie_hellman(&peer)`), and the classical groups of Go's
    `crypto/tls` by their constants (`tls.CurveP256`).
  - `ecdsa-eddsa-dsa`: the algorithm constants of Go's `ssh` package
    (`ssh.KeyAlgoED25519`, `ssh.CertAlgoRSAv01`), and the signature paddings
    of the Rust `rsa` crate (`Pkcs1v15Sign`, `Pss::new`).
- Settings are read by the name of their key in configuration files that
  have no parser of their own (`.properties`, `.ini`, `.env`, HCL, XML) and
  in JSON, YAML and TOML. On the labelled corpus eleven problems were missed
  for this reason. See "Settings by their key" in `docs/USAGE.md`.
  - `tls-legacy-version`: the lowest version of TLS
    (`min_tls_version = "1.0"`, `minimum_protocol_version = "TLSv1_2016"`)
    and a load-balancer policy named for TLS 1.0 or 1.1.
  - `pqc-blocked-by-config`: a list of protocols with no TLS 1.3
    (`ssl-protocols: "TLSv1.2"`,
    `server.ssl.enabled-protocols=TLSv1.1,TLSv1.2`), the highest version
    below TLS 1.3 (`max_tls_version = "1.2"`, and in code
    `MaxVersion: tls.VersionTLS12`,
    `ctx.maximum_version = ssl.TLSVersion.TLSv1_2`,
    `SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION)`), and the groups
    pinned to a classical curve (`ssl-ecdh-curve: "prime256v1"`). It is now
    reported next to `tls-legacy-version` when a line has both.
  - `ecdh-dh`: a classical curve as the value of `ssl-ecdh-curve`, and
    `openssl dhparam`.
  - `ecdsa-eddsa-dsa`: the signature algorithm of a token with no quotes
    (`jwt.signature-algorithm=RS256`, `algorithm: ES256`).
  - `rsa`: the kind of key to create (`algorithm = "RSA"`,
    `keyAlgorithm: rsa`), and `keytool -keyalg RSA` and `--key-type rsa`.

- Names that the APIs and the registries give to weak or
  quantum-vulnerable algorithms are found. On the labelled corpus seven
  problems were missed for this reason.
  - `weak-hash`: OpenSSL in C (`EVP_sha1()`, `EVP_md5()`, `SHA1_Init`,
    `MD5_Update`), signature names as a value (`"SHA1withRSA"`,
    `"MD5withRSA"`, `sha1WithRSAEncryption`), and the classes
    `SHA1Managed` and `MD5CryptoServiceProvider`. Before, `sha1` had to
    stand as a word of its own.
  - `rsa`: key generation in OpenSSL 3 (`EVP_RSA_gen`,
    `EVP_PKEY_Q_keygen(..., "RSA", ...)`) and the TLS suites with RSA key
    transport, by their registered names (`TLS_RSA_WITH_AES_128_CBC_SHA`),
    in code and in configuration.
  - `weak-cipher`: the cipher inside the name of a TLS suite
    (`TLS_RSA_WITH_3DES_EDE_CBC_SHA`, `TLS_ECDHE_RSA_WITH_RC4_128_SHA`).
  - `ecb-mode`: a Java transformation with the cipher alone
    (`Cipher.getInstance("AES")`), which the provider runs in ECB.
  - The definition of a name is not a use: the declaration of a function
    of the API (`const EVP_MD *EVP_sha1(void);`, `int SHA1_Init(SHA_CTX *c);`,
    `pub fn EVP_sha1() -> ...`), the number of a suite
    (`TLS_RSA_WITH_RC4_128_SHA uint16 = 0x0005`) and a table of object
    identifiers are not reported. Declarations with a parameter named
    `md5` were reported before and no longer are.

- `cbc-ctr-without-mac` looks at the function that uses the mode. Before,
  a MAC or an AEAD anywhere in the file kept the rule quiet, so a file
  with `seal()` on AES-GCM and `export()` on Triple DES in CBC mode was
  not reported, and neither was one with an HMAC of a request next to the
  encryption. On the labelled corpus the rule goes from 1 of 5 to 5 of 5,
  with no false alarm.
  - In a file that has a MAC or an AEAD, the function that uses CBC or CTR
    is reported, by name, when the MAC or the AEAD is in neither that
    function, a function that calls it nor a function it calls. A use
    outside any function is judged by the whole file, as before.
  - CBC and CTR of other ciphers and APIs are recognized:
    `DESede/CBC/PKCS5Padding`, `des-ede3-cbc`, `camellia-256-cbc`,
    `EVP_aes_256_cbc()`, `cipher.NewCBCEncrypter`, `cipher.NewCTR`,
    `CipherMode.CBC`, `"AES-CBC"`. Before, only AES was.
  - A key derivation is not a MAC: `pbkdf2_hmac`, `PBKDF2WithHmacSHA256`
    and HKDF no longer keep the rule quiet. CMAC and GMAC calls do.
  - A comment that names a mode is not a use.

- Secrets written in three more places are found. On the labelled corpus
  `hardcoded-secret` and `secret-in-config` missed 5 of 23; now none, with
  no false alarm.
  - As a default value, which is the secret wherever the variable is not
    set: `os.environ.get("JWT_SECRET", "...")`,
    `process.env.JWT_SECRET || "..."`, `getenv('DB_PASSWORD') ?: '...'`,
    `env::var("JWT_SECRET").unwrap_or_else(|_| "...".into())`,
    `getOrDefault("DB_PASSWORD", "...")`, `${JWT_SECRET:-...}`,
    `@Value("${jwt.secret:...}")`.
  - With no quotes in a configuration file:
    `spring.datasource.password=...`, `api_key = ...`, `DB_PASSWORD: ...`,
    `- POSTGRES_PASSWORD=...`.
  - As the password of a URL: `postgres://app:...@db:5432/app`.
  - The name must end in a word for a secret: `PASSWORD_FILE`,
    `token_ttl_seconds`, `MAX_TOKENS`, `cache_key` and `secretName` are not
    such names.
  - Not reported: a reference (`${DB_PASSWORD}`, `var.db_password`,
    `ENC(...)`, a path), a placeholder (`your-api-key`, `not-needed`),
    `user:password@` and `guest:guest@` in a URL, and a URL on a host
    reserved for documentation (`example.com`, `.invalid`).
  - With no quotes, a password must have a digit in it and a token or a
    key must look generated; a password in a URL must have a digit. A
    secret made only of letters is missed in these places.
- The evidence of a secret found after other text on its line (a default
  value, a password in a URL) is cut at the start of the value, so a `=` or
  a `:` inside the value cannot leave part of it in the report.

- `weak-randomness` finds a secret made with a generator that is not
  cryptographic when the function says what is being made and the line does
  not. Before, the line of the call had to have a word such as `token` or
  `password`, so the usual shape was missed:
  `def generate_password(n): return "".join(random.choice(alphabet) ...)`.
  - The call is reported when the function it is in is named for a secret:
    `generate_password`, `reset_code`, `newSessionId`, `InviteCode`,
    `new_nonce`, `make_api_key`. The function comes from the layout of the
    code, in every language.
  - Not reported: the same call in `retry_delay()`, `random_color()` or
    `shuffle()`; the name of the generator in a comment or a sentence; a
    draw compared with a probability (`random.random() < 0.01`); names
    that only look alike (`token_bucket_refill`, `random_key`, `cache_key`,
    `error_code`).

  On the labelled corpus the rule goes from 5 of 10 to 10 of 10, with no
  false alarm.

- `weak-hash`: fewer checksums reported as a problem. When the line of a
  weak hash does not say what the hash is for, the name of the function
  around it can; that was so only in Python, JavaScript, TypeScript and
  Go, for the calls the syntax tree resolves.
  - It is now so in every language: Rust, Java, C, C++, C#, Kotlin,
    Swift, PHP, Ruby, Perl and shell, and the lines a tree does not
    resolve. The function is found from the layout of the code: the
    nearest line above that is indented less and reads as the header of
    a function. `MessageDigest.getInstance("SHA-1")` in `fileChecksum()`
    and `MD5(...)` in `cache_tag()` are `non-security` uses, at info.
  - In an INI file the section plays the part of the function:
    `algorithm = md5` under `[checksums]`.
  - The checksum commands (`md5sum`, `sha1sum`, `shasum`, `cksum`) and the
    words `duplicate` and `duplicates` say a non-security use.
  - As before, a name never makes a use a security one, and a security
    word on the line or in the name of the function leaves the finding
    as it was.

  On the labelled corpus the rule goes from 8 false alarms to 3, and the
  precision of the calibration set from 93% to 97%.

- A comment that names an algorithm is no longer reported in the languages
  that have no syntax tree in the scanner. Before, `// SHA-1 is not
  supported` in Rust, Java, C, C++, C#, Kotlin, Swift or PHP, and
  `# RC4 was removed` in a shell script or a configuration file, were
  findings like the code next to them; only Python, JavaScript,
  TypeScript, Go, JSON, YAML and TOML knew a comment.
  - The comment markers of each language say what a comment is: `//` and
    `/* */`, `#`, `--`, `<!-- -->`, `;` first on the line of an INI file,
    and the documentation blocks of Perl and Ruby.
  - It applies to what a comment cannot carry: algorithms, modes,
    randomness, TLS settings and post-quantum names. A secret in a comment
    is still reported.
  - Where code and comment can be confused, the line stays code: a marker
    inside a string, a `#` in the middle of a word (`$#` in a shell
    script), a block comment that never closes.
  - The labelled corpus had no such comment in these languages. Ten were
    added, in seven files; the scanner before this change reported seven
    of them, two at high severity.

- `tls-verification-disabled` finds verification turned off in many more
  places. Before, it knew a short list of calls in client libraries.
  - A proxy that does not verify the server behind it: nginx
    `proxy_ssl_verify off`, Apache httpd `SSLProxyVerify none` and
    `SSLProxyCheckPeerName off`, HAProxy `server ... verify none` and
    `ssl-server-verify none`. Client certificates are optional, so
    `ssl_verify_client off` and `verify none` on a `bind` line are not
    reported.
  - A setting that says it by name, in any configuration format:
    `verify_ssl: false`, `validate_certs: no`, `ssl_verify = false`,
    `ssl.verification_mode: none`, `insecure_skip_verify: true`,
    `insecureSkipTLSVerify: true`, `tlsSkipVerify: true`,
    `TLS_REQCERT never`, and the options of database connections
    (`TrustServerCertificate=True`, `tlsAllowInvalidCertificates=true`,
    `verifyServerCertificate=false`, `tls=skip-verify`, an empty
    `ssl.endpoint.identification.algorithm`). The opposite is not
    reported: `skip_tls_verify = false`, `ssl_verify_depth`,
    `email_verification: false`.
  - More libraries: `CURLOPT_SSL_VERIFYPEER` and `CURLOPT_SSL_VERIFYHOST`
    set to 0, `InsecureSkipVerify = true` as an assignment,
    `VERIFY_NONE` in Mbed TLS and wolfSSL, `SslVerifyMode::NONE`, a
    `checkServerIdentity` that returns nothing.
  - A trust manager or a verifier that accepts everything: an empty
    `checkServerTrusted`, a `HostnameVerifier` that returns `true`,
    `NoopHostnameVerifier`, `InsecureTrustManagerFactory`,
    `DangerousAcceptAnyServerCertificateValidator`, a certificate
    validation callback that returns `true`, `badCertificateCallback`.
  - Command-line flags: `--no-verify-ssl`, `--insecure-skip-tls-verify`,
    `--tls-verify=false`.

  On the labelled corpus the rule goes from 11 of 18 to 18 of 18.

- `hardcoded-key-or-nonce` and `hardcoded-key-bytes` find a key by any word
  of its name, not only the first: `master_key`, `EXPORT_KEY`, `STATIC_IV`,
  `masterKey`, `aesIv`. Before, the name had to start with `key`, `iv`,
  `nonce`, `secret`, `seed` or `salt`. A hexadecimal literal that goes
  through a decoder (`bytes.fromhex("...")`, `Buffer.from("...", "hex")`,
  `hex::decode("...")`) is also found. Names that are not key material stay
  out, and now also when they start with the word: the key of a lookup
  (`cache_key`, `sort_key`), a public key, a fact about a key (`key_id`,
  `key_hash`), the digest of a secret (`shared_secret_sha256`) and the
  credential of a service (`api_key`, `client_secret`), which
  `hardcoded-secret` reports. On the labelled corpus, 7 of the 8 key
  literals that were missed are found.

- Cipher strings that exclude algorithms are no longer reported as using
  them: `ssl_ciphers HIGH:!aNULL:!MD5` and `SSLCipherSuite ...:!RC4:!3DES`
  gave `weak-hash` and `weak-cipher` findings.
- `SSLProtocol all -SSLv3` and HAProxy's `ssl-min-ver TLSv1.0` are reported
  as enabling TLS 1.0 and 1.1; the patterns missed the first (no version
  named) and the second when the line also had `no-tls-tickets`.
- In a file with a parsed server directive, algorithm names on comment lines
  are no longer reported (secrets still are).
- In Python, JavaScript, TypeScript and Go, an algorithm name inside a string
  is no longer reported as a use when the string is text: a sentence
  (`log.info("... still negotiates X25519 ...")`), a regular expression
  (`re.compile(r"x25519|ecdh")`, `/ecdsa|ed25519/i`) or JSX text. These gave
  findings at the rule's severity, `high` for key exchange.
- A name in a string that the code around it does not use as a cryptographic
  parameter (a keyword in a list, a label) is now inventory, at `info`
  severity and `low` confidence. Parameters (`algorithms=["RS256"]`,
  `KEX_ALGORITHMS = [...]`), command lines and directives in strings are
  reported as before.
- In JSON, YAML and TOML files, an algorithm name is no longer reported as a
  use when it is text: a comment, a description, a prompt, a question, a
  regular expression. The keys above a value decide: a value under a key
  that names cryptography (`ciphers`, `tls: {min: ...}`, a `[server.tls]`
  table) is a setting and is reported as before, and so are command lines,
  directives and registered identifiers (`RS256`, `ssh-rsa`) under any key,
  including scripts and server configuration kept in blocks of text. A
  short value that no key names (a keyword in a list, a tag) is inventory,
  at `info` severity and `low` confidence. Keys, secrets and the parts of a
  file that do not parse are reported as before.
- `weak-hash` in Python, JavaScript, TypeScript and Go: `md5` and `sha1` as
  the name of an argument, a field, a variable or a constant that is not
  called (`upload(body, md5=digest)`, `row.sha1`, `MD5 = 2`) are inventory, at
  `info` severity and `low` confidence, instead of `medium`. Calls, imported
  names and members of cryptographic modules are reported as before.
- `weak-hash` usage: a digest cut to 16 characters or fewer, or reduced to a
  bucket with `%`, is a `non-security` use, and so is a hash on a line that
  says it names something (`id`, `uuid`, `slug`). When the line of a call
  says nothing, the function it is in can make it `non-security`
  (`cache_key()`, `fingerprint()`), never `security`. `cnonce`, `csrf` and
  `xsrf` are security words.
- `hardcoded-secret` no longer reports a value made of upper-case words
  joined by underscores (`token="NOT_AVAILABLE"`): it is the name of a
  constant or of a state. A value with a digit or a lower-case letter is
  reported as before.
- Dependency lockfiles with a configuration extension (`package-lock.json`,
  `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `packages.lock.json`,
  `conda-lock.yml`) are no longer read as configuration: the name of a
  package that contains an algorithm name was reported once per mention.
- OpenSSH lists that remove algorithms (`KexAlgorithms -diffie-hellman-group1-sha1`,
  `PubkeyAcceptedAlgorithms -ssh-rsa`) are no longer reported as using them,
  and commented-out settings of a parsed file are not reported.
- `pqc-blocked-by-config` no longer matches a variable named `groups` or
  `curves` in code (`groups = load_groups(user)`) or in a file about
  something else (`Groups = admins:operators`): `Groups =` and `Curves =`
  are read as OpenSSL settings only, and only when the list names a known
  key-exchange group.
- `fake-pqc` is no longer reported for a file that only writes about
  post-quantum algorithms (a prompt, research notes, a table of algorithm
  names, constants of an implementation). The file must also do
  cryptography: a call or a type of an API for encryption, key agreement,
  signatures or key generation, or a command of a cryptographic tool. The
  finding's text and fingerprint are unchanged.

## [0.2.0] - 2026-12-07

### Added

- Syntax-tree detection for Python (tree-sitter). Calls to `cryptography`,
  `pycryptodome`, `pycryptodomex` and `hashlib`, resolved through the file's
  imports and aliases, are reported with confidence `high` and the new
  `detection` value `ast`, with the key size, curve or hash name read from the
  call (`asset.parameter`, such as `RSA-2048`, `P-384` or `OAEP with
  SHA-256`); RSA padding objects passed to `encrypt` or `sign` are found even
  when the key is loaded rather than generated. Algorithm names in
  Python comments and docstrings are no longer reported; secrets still are.
  Files that do not parse keep the pattern findings. The JSON Schemas list
  `ast`.
- Syntax-tree detection for JavaScript and TypeScript (`.js`, `.mjs`, `.cjs`,
  `.jsx`, `.ts`, `.mts`, `.cts`, `.tsx`): `node:crypto`, WebCrypto
  (`crypto.subtle`), `jsonwebtoken` and `jose`, resolved through `import`,
  `require`, aliases and the forms compilers and bundlers write. Parameters
  include key size, curve, OpenSSL cipher names, RSA padding and the JOSE
  `alg`; post-quantum key types are `pqc-adoption`. Names in comments are no
  longer reported. A call split over lines gives one finding, on the line of
  the callee, in every language with a syntax detector. Minified files are
  left to the patterns.
- Syntax-tree detection for Go: `crypto/rsa`, `crypto/ecdsa`, `crypto/ecdh`,
  `crypto/elliptic`, `crypto/ed25519`, `crypto/dsa`, `crypto/md5`,
  `crypto/sha1`, `crypto/des`, `crypto/rc4`, `crypto/mlkem` and
  `golang.org/x/crypto` (`curve25519`, `ed25519`, `md4`, `blowfish`), resolved
  through imports and renamed imports, with key size, curve and OAEP hash;
  `crypto/mlkem` is `pqc-adoption`. Names in comments are no longer reported.
- Keys and certificates are parsed by format. Key and certificate files
  (`.pem`, `.crt`, `.cer`, `.der`, `.key`, `.pub`, `.csr`, `.p8`, `.jwk`,
  `.jwks`, `id_rsa` and the other OpenSSH defaults, `authorized_keys`) are now
  scanned, binary DER included, and PEM blocks, OpenSSH public key lines and
  JSON Web Keys written into code and configuration are parsed too. Two new
  rules: `classical-certificate` (a certificate or certificate request whose
  key or signature is RSA, elliptic-curve or DSA; the evidence gives its
  expiry and the NIST IR 8547 date it passes) and `classical-public-key`.
  Parsed private keys are `private-key-block` with their type in `asset`,
  never their content; post-quantum keys and certificates are `pqc-adoption`.
  These findings have confidence `high` and the new `detection` value
  `parsed`, which the JSON Schemas list. Pattern findings on the base64 lines
  of a decoded PEM block are no longer reported. The TLS probe names more
  certificate algorithms (DSA, ECDSA with SHA-1, ML-KEM).
- Certificate details: a certificate or certificate request finding has a
  `certificate` object with its subject and issuer names, serial number,
  validity dates, signature algorithm and format, in JSON (listed in the JSON
  Schemas) and in SARIF `properties`. The CBOM lists each certificate as a
  `certificate` component with its names and validity; with `--cbom-spec 1.7`
  it also gives the serial number and links the certificate to its key's
  algorithm.
- `cert` command: describes certificate and key files of any name, or
  standard input (`-`), with the parsers `scan` uses. The terminal shows each
  certificate's subject, issuer, serial number, key, signature, validity with
  the days left, and the NIST IR 8547 date it passes; of a private key, only
  its type. The reports are the same as a scan's (`md`, `json`, `csv`,
  `sarif`, `cbom`), with a report title of their own; `--fail-on` counts
  every finding. Read-only and offline, like `scan`, and checked the same
  way in CI.
- Context for every `scan` finding: `production`, `test`, `vendor`
  (`third_party/`), `generated` (header comment), `docs` or `example`. Rust
  items marked `#[cfg(test)]` are test code wherever they live, so secrets in
  them are test secrets and whole-file heuristics skip them. `fixtures/` is a
  test directory. `report.md` lists findings outside production code in their
  own section; `findings.json` adds `summary.by_context`.
- `--fail-on-all-contexts` for `scan`.
- `usage` for weak hashes (`weak-hash`): `security` next to passwords, tokens,
  signatures, verification or authentication; `non-security` for checksums,
  ETags, cache keys, fingerprints, deduplication or `usedforsecurity=False`;
  otherwise `unknown`. Non-security uses are reported at info severity, so they
  never fail `--fail-on`, instead of being dropped; HMAC, Git object ids and
  digest values written down are still not reported. JSON field and CSV
  column.
- Every finding is classified from the rule catalog, in JSON, CSV and the
  Markdown report: `family` (`domain.topic`, for example
  `pqc.key-establishment`; rule ids are unchanged), `confidence` (`high` for a
  measured handshake, `medium` for a specific pattern, `low` for a heuristic),
  `detection`, `context`, `asset` (primitive and, when
  known, algorithm; for `tls`, the negotiated group or certificate key),
  `quantum_status`, `classical_status`, `replacement` and `deadline` (NIST IR
  8547 dates for quantum-vulnerable public-key cryptography). Fields are only
  added, so `schema_version` stays 1. Confidence never changes the severity
  that `--fail-on` uses.
- Algorithm catalog (`catalog/algorithms.toml`, compiled in): 40 algorithms
  with aliases (JOSE identifiers such as `RS256`, `PS256`, `ES256`,
  `RSA-OAEP` and `ECDH-ES` included), quantum and classical status,
  replacement, NIST IR 8547 deadline and the official sources behind each,
  with the date consulted. When the text a rule matched names a catalog
  algorithm, the finding reports its canonical name and parameter (`ES256`
  becomes ECDSA with P-256 and SHA-256) and takes its classification; the
  negotiated TLS group is resolved the same way. Reference generated in
  `docs/ALGORITHMS.md` and `docs/pt-BR/ALGORITMOS.md`.
- `fingerprint` on every finding (JSON and CSV): a stable identity across runs,
  from the rule, the location, the flagged text without whitespace and its
  occurrence in the file; the line number is not used, so moving code keeps
  it.
- CycloneDX cryptography bill of materials: `scan --format cbom` writes
  `cbom.cdx.json`, CycloneDX 1.6 by default or 1.7 with `--cbom-spec 1.7`
  (`cbom_spec` in the configuration file). One `cryptographic-asset` per
  algorithm, protocol version and embedded key or fixed material, with
  every occurrence (file, line, redacted evidence); post-quantum assets are
  ordinary components. Primitive, parameter set, mode, padding, curve, NIST
  security category where a standard sets it, and (1.7) algorithm family.
  Mapping in `docs/CBOM.md`; validated against both official schemas in CI.
- SARIF 2.1.0 output for code scanning: `scan --format sarif` writes
  `findings.sarif`. Every `scan` rule is described (help with remediation and
  references, link to its documentation, `security-severity`, CWE tags);
  each result carries the fingerprint in `partialFingerprints`. Paths are
  relative to the repository root, so a scan of a subdirectory points at the
  right files. Validated against the official schema in CI
  (`scripts/fetch-schemas.sh` fetches it with a pinned checksum).
- JSON Schemas (draft 2020-12) for `findings.json`, `tls.json` and the
  baseline file, in `schemas/`. The test suite validates the sample reports,
  a scan report that uses every optional field and a TLS report with a
  failed endpoint against them, and checks that their enums match the code.
- Summary first in the terminal: `scan` prints the counts by severity and
  context, the algorithms found by quantum status and the top five
  priorities in production code before the list of findings; `--summary`
  prints only the summary.
- Baselines: `scan --write-baseline FILE` accepts every finding of the run;
  `scan --baseline FILE` (or `baseline` in `.scoras-pqc.toml`) leaves out
  the findings it accepts, so `--fail-on` counts only new ones. Matching
  uses fingerprints. The report and `summary.baseline` in JSON give the
  findings left out and the entries no longer reported. Baseline files are
  not scanned.
- Inline suppressions: `scoras-pqc: ignore[rule,...] reason="..."
  until=YYYY-MM-DD` after a comment opener silences those rules on its line
  (or on the next line when the comment stands alone). The reason is
  mandatory; a marker without one, with an unknown rule or a bad date is
  rejected and its findings stay; after `until` it expires and its findings
  come back. The run warns on stderr about both. Suppressed findings keep
  their fingerprints and are listed with the reason in a **Suppressed in
  code** section of `report.md` and a `suppressions` array in `findings.json`
  (`summary.findings_suppressed_in_code`); `--no-ignore` applies none.
- `.scoras-pqc.toml` configuration file for `scan`: policy (`fail_on`,
  `fail_on_all_contexts`), formats, output directory, language, ignore file,
  extra `exclude` entries, `.gitignore` use and path globs per context. Found
  at the scan root or, inside a Git repository, in the nearest parent up to
  the repository root; arguments take precedence; `--no-config` skips it. It
  cannot set network targets, its paths (`out`, `ignore_file`, `baseline`)
  cannot leave its directory, and
  unknown keys are errors. The report names the file in effect
  (`summary.config` in JSON).
- `.scoras-pqcignore` is accepted as a second name for `.pqcignore`; having
  both at the scan root is an error.
- `scan --no-gitignore`, to also scan files that `.gitignore` excludes; the
  report says whether `.gitignore` was applied, did not apply (no Git
  repository) or was turned off, and `summary.gitignore_applied` in JSON is
  `true` only when it was applied.
- Cryptographic inventory: `report.md` lists every algorithm the findings
  name, post-quantum and hybrid first, with quantum status, parameters,
  findings and files; `findings.json` gains `summary.inventory` and
  `summary.by_quantum_status`.
- `pqc-adoption` findings carry the algorithm, primitive, parameter and
  quantum status (`safe` or `hybrid`) from the catalog, and the rule now also
  recognizes FN-DSA (Falcon) and HQC parameter sets. The catalog adds HQC,
  FN-DSA and the twelve SLH-DSA parameter sets; FN-DSA and HQC are marked as
  selected but not yet final standards.
- Proof that `scan` is offline, in `tests/offline.rs` and a new `offline` CI
  job: the modules on the scan path reference no network API, a system-call
  trace shows no IPv4 or IPv6 socket (with a TLS probe as positive control), and
  a run inside a network namespace with no interfaces gives the same findings.
- The zero-telemetry principle is written into `AGENTS.md` and the README
  guarantees.

### Changed

- The rule `private-key-block` is titled "Private key in source,
  configuration or a key file", since it also covers key files.
- `scan --fail-on` counts only findings in production code by default;
  findings in test, vendored, generated, documentation and example code are
  reported but do not fail the run unless `--fail-on-all-contexts` is given.
  The run says on stderr how many were left out.
- `scan` respects `.gitignore` inside a Git repository, at every level and in
  parent directories up to the repository root, as Git does (global and
  per-clone excludes are not used). Files it excludes are no longer scanned;
  use `--no-gitignore` for the previous behaviour. The directory walk moves
  from `walkdir` to `ignore`.
- Report and terminal texts say "the ignore file" instead of `.pqcignore`.
- `--fail-on-all-contexts` no longer requires `--fail-on` on the same command
  line when the configuration file sets `fail_on`; without either it is still
  a usage error.
- `fake-pqc` recognizes Falcon only with a parameter set (`Falcon-512`,
  `Falcon-1024`), so a web framework of the same name no longer triggers it,
  and now also recognizes HQC parameter sets.

### Fixed

- Closing the console early (`scoras-pqc scan ... | head`) no longer makes the
  binary panic; the reports are still written and the exit code is unchanged.

### Security

- `unsafe` code is forbidden in the crate (`#![forbid(unsafe_code)]`, and
  `unsafe_code = "forbid"` for tests and examples).
- CI also runs `cargo audit --deny warnings` against the RustSec advisory
  database, alongside `cargo-deny`.
- serde_json updated to 1.0.157 for RUSTSEC-2026-0649 and RUSTSEC-2026-0650.
  Neither affected Scoras PQC: both need serde_json's `raw_value` feature,
  which is not enabled.

## 0.1.0 - not released

0.1.0 was not published on its own. A release candidate, 0.1.0-rc.1, was
built for internal testing; everything below ships in 0.2.0.

### Added

- `scoras-pqc scan`: read-only, offline inventory of source trees and
  configuration files for quantum-vulnerable and weak cryptography, with 20
  detection rules: RSA, ECDH/X25519/DH, ECDSA/EdDSA/DSA, private key blocks,
  AWS access keys, secrets in configuration (including MCP and agent
  configuration), hard-coded secrets, keys and nonces, DES/3DES/RC4/Blowfish,
  ECB, MD5/SHA-1, CBC/CTR without a MAC, unverified post-quantum claims,
  disabled certificate verification, `curl --insecure`, legacy TLS versions,
  configuration that blocks hybrid key exchange, weak randomness, and
  post-quantum adoption signals.
- `scoras-pqc tls`: handshake-only probe that offers `X25519MLKEM768` first,
  like a current browser, and reports per endpoint the negotiated group, TLS
  version, cipher suite, certificate key, signature (ML-DSA and SLH-DSA
  recognized) and expiry. Multiple rounds without session resumption; an
  endpoint is hybrid only if every successful round was. Host lists from CSV
  with categories; IPv6; `--ca` for private CAs.
- Reports: Markdown (English and Brazilian Portuguese), JSON
  (`schema_version` 1), CSV (formula-safe) and an SVG readiness chart.
- Every finding carries a migration-priority severity, CWE, remediation and
  NIST references (FIPS 203/204/205, IR 8547, SP 800-227, SP 800-56C,
  SP 800-131A and others).
- Secret values are redacted at the source in every output.
- `.pqcignore`: path globs (not read at all), `rule:<id>`, `rule:<id> <glob>`
  and `file:line` entries; suppressed counts are always reported.
- `--fail-on high|medium|low` CI gate. Exit codes: 0 success, 1 finding at or
  above `--fail-on`, 2 execution failure (including no TLS endpoint reached;
  takes precedence over 1), 3 invalid arguments.
- Prebuilt binaries for Linux (static musl, x86_64 and ARM64), macOS (Apple
  Silicon and Intel) and Windows, with SHA-256 checksums and build provenance.
- Documentation: installation per operating system, usage reference, rule
  reference generated from the catalog, NIST alignment, architecture, AI
  coding agent integration (Claude Code skill, Cursor rule, `AGENTS.md`
  snippet) and CI recipes for GitHub Actions, GitLab CI, Azure Pipelines and
  pre-commit.

[Unreleased]: https://github.com/scoras-labs/scoras-pqc/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/scoras-labs/scoras-pqc/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/scoras-labs/scoras-pqc/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/scoras-labs/scoras-pqc/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/scoras-labs/scoras-pqc/releases/tag/v0.2.0
