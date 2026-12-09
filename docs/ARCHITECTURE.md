# Architecture

How Scoras PQC is built: the pipelines, the modules, the data model and the
decisions behind them. For the principles and scope see [DESIGN.md](DESIGN.md).

- [System context](#system-context)
- [Module map](#module-map)
- [The `scan` pipeline](#the-scan-pipeline)
- [Evaluating one line](#evaluating-one-line)
- [The `tls` pipeline](#the-tls-pipeline)
- [One handshake](#one-handshake)
- [From findings to reports](#from-findings-to-reports)
- [Data model](#data-model)
- [Prioritization](#prioritization)
- [Concurrency](#concurrency)
- [Dependencies](#dependencies)
- [Design decisions](#design-decisions)
- [Adding a detection rule](#adding-a-detection-rule)

## System context

```mermaid
flowchart LR
    U([Developer, CI job<br/>or AI coding agent]) -->|"scan --root"| S[scoras-pqc]
    U -->|tls HOST...| S
    R[(Source tree)] -.->|read only| S
    S -.->|TLS handshake only<br/>no application data| E[(TLS endpoints)]
    S -->|writes| O[(Report directory<br/>md · json · csv · svg)]
    S -->|exit code 0 / 1 / 2 / 3| U
```

`scan` reads files and never touches the network; `tls` and `ssh` touch only the
endpoints they are given. The only thing any of them writes is the report
directory.

## Module map

```mermaid
flowchart TB
    main["main.rs<br/>entry point, exit codes, console"] --> cli["cli.rs<br/>clap definitions"]
    main --> scan
    main --> tls
    main --> certcmd
    main --> ignore["ignore.rs<br/>.pqcignore"]
    main --> output
    subgraph lib["library crate scoras_pqc"]
        scan["scan/<br/>mod.rs · walk.rs · rules.rs<br/>file_rules.rs · redact.rs<br/>ast/ (syntax trees) · keyfile.rs<br/>conf/ (server configuration)"]
        keys["keys/<br/>pem.rs · der.rs · jwk.rs<br/>ssh.rs · oid.rs"]
        certcmd["cert.rs<br/>the cert command"]
        tls["tls/<br/>mod.rs · targets.rs<br/>probe.rs · cert.rs"]
        output["output/<br/>md.rs · json.rs · csv.rs · svg.rs"]
        catalog["catalog.rs<br/>rule metadata, NIST refs, en/pt text"]
        algorithms["algorithms.rs<br/>catalog/algorithms.toml"]
        model["model.rs<br/>Finding, Severity, Category,<br/>Confidence, CryptoAsset"]
        i18n["i18n.rs<br/>language, message tables"]
        clock["clock.rs<br/>RFC 3339 timestamps"]
        ignore
    end
    scan --> model
    scan --> catalog
    scan --> algorithms
    scan --> keys
    certcmd --> scan
    tls --> keys
    tls --> model
    tls --> catalog
    tls --> algorithms
    tls --> clock
    output --> catalog
    output --> i18n
    output --> model
    ignore --> catalog
```

| Module | Responsibility |
|---|---|
| `cli.rs` | Command-line definition (clap derive): subcommands, flags, defaults, ranges, help text. |
| `main.rs` | Wires a command end to end: loads the ignore file, runs the scan, the probe or `cert`, writes reports, prints the console summary, maps the result to an exit code. |
| `catalog.rs` | The single source of rule metadata: id, category, severity, CWE, English and Portuguese title and remediation, NIST references. Reports, JSON and `docs/RULES.md` are all derived from it. |
| `algorithms.rs` | The algorithm catalog: loads and validates `catalog/algorithms.toml` (compiled in), resolves names, aliases and JOSE identifiers to a canonical algorithm, and applies its classification to a finding. `docs/ALGORITHMS.md` is derived from it. |
| `policy.rs` | Policy profiles: loads and validates `catalog/policy.toml` (compiled in), evaluates a finding's algorithm against a profile's deprecation and disallowance dates on a given day, and summarises per profile. Plain date arithmetic, no dependency. `docs/POLICY.md` is derived from it. |
| `model.rs` | Shared types: `Finding`, `Severity` (migration priority), `Category` (report order), `Confidence` (detection method), `CryptoAsset`, quantum and classical status, `Deadline`. |
| `scan/walk.rs` | Tree walk: skip list, file classification (code / configuration / keys and certificates), test-path detection, size limit, stable ordering. |
| `scan/rules.rs` | Line rules: one regular expression per rule, an optional `unless` pattern that suppresses known-benign contexts, a scope (any file or configuration only) and a redaction flag. |
| `scan/file_rules.rs` | Whole-file rules: `fake-pqc` and `cbc-ctr-without-mac`. |
| `scan/redact.rs` | Keeps the name, drops the value: `API_KEY = [REDACTED]`. |
| `scan/ast/mod.rs` | The `Detector` trait, the choice of detector by extension, and the merge of syntax-tree findings with the pattern findings of a file. |
| `scan/ast/python.rs` | Python: imports to module paths, calls to `cryptography`, `pycryptodome` and `hashlib` mapped to catalog rules and algorithms, literal parameters. Its tree-sitter queries are in `queries/python.scm`. |
| `scan/ast/go.rs` | Go: import paths (renamed imports included), `crypto/*` and `golang.org/x/crypto` calls mapped to catalog rules and algorithms (`SPECS`), key size, curve, OAEP hash. Queries in `queries/go.scm`. |
| `scan/ast/javascript.rs` | JavaScript and TypeScript (three grammars: JavaScript with JSX, TypeScript, TSX): `import`, `require` and aliases to module paths; `node:crypto`, WebCrypto, `jsonwebtoken` and `jose` calls; literal parameters, including JOSE `alg`. Queries in `queries/javascript.scm`, plus `queries/typescript.scm` for TypeScript. |
| `keys/` | Parsing of keys and certificates: PEM blocks wherever they sit (`pem.rs`), X.509, PKCS #10, SubjectPublicKeyInfo, PKCS #1, PKCS #8 and SEC 1 (`der.rs`, through x509-parser), JSON Web Keys (`jwk.rs`), OpenSSH keys (`ssh.rs`) and OID names (`oid.rs`). It gives the algorithm, size or curve, signature, subject and expiry; of a private key only the type. |
| `scan/keyfile.rs` | Findings from parsed keys and certificates: key files read by the parsers only, keys written into code and configuration merged with the pattern findings of their lines. |
| `scan/ast/data.rs` | JSON, YAML and TOML: what a pattern match inside a comment or a value is, from the keys above the value. One table of node kinds per format (`JSON`, `YAML`, `TOML`); the reading of the text itself is shared with `literal.rs`. |
| `scan/comments.rs` | Comments in the languages and formats that have no syntax tree here, from their comment markers (`//`, `/* */`, `#`, `--`, `;`, `<!-- -->`, documentation blocks). A pattern match inside one is text, as in a tree. Where code and comment can be confused the line stays code. |
| `scan/enclosing.rs` | The function a line is in (the section, in an INI file), from the layout of the code, where there is no syntax tree or the tree did not resolve the line. `scan/usage.rs` uses the name when the line of a weak hash does not say what the hash is for. |
| `scan/conf/` | Parsers for the TLS directives of server configuration: nginx (`nginx.rs`), Apache httpd (`apache.rs`), HAProxy (`haproxy.rs`), the OpenSSL configuration file (`cnf.rs`) and OpenSSH algorithm lists (`ssh.rs`), with the OpenSSL syntax the first four share in `openssl.rs` (protocol names, group lists, cipher strings, `SSL_CONF` commands). Each directive says which protocol versions, groups and broken ciphers it leaves enabled, and takes over the pattern findings of the same subject on its lines. |
| `cert.rs` | The `cert` command: reads the files given (any name, or standard input), parses them through `scan/keyfile.rs` and returns each key or certificate with its finding, fingerprinted as `scan` does. |
| `scan/mod.rs` | Parallel scan, per-line evaluation, test-path downgrade, de-duplication, sorting. |
| `tls/targets.rs` | Target parsing (host, port, IPv6, URL) and the CSV loader. |
| `tls/probe.rs` | rustls client that offers `X25519MLKEM768` first, concurrent rounds with timeouts. |
| `tls/cert.rs` | Read-only description of the leaf certificate (x509-parser; OID names from `keys/oid.rs`). |
| `tls/mod.rs` | Measurements, per-endpoint summaries, category table, TLS findings. |
| `ignore.rs` | `.pqcignore` parsing and matching. |
| `output/*` | Markdown (localized), JSON (typed, `schema_version` 1), CSV (formula-safe), SVG (brand colors). |
| `i18n.rs` | Language resolution and the typed English/Portuguese message tables. |
| `clock.rs` | UTC timestamps without a date-time dependency. |
| `fingerprint.rs` | Stable finding identity (SHA-256 over rule, location, normalized text and occurrence; never the line number). |

## The `scan` pipeline

```mermaid
flowchart TD
    A(["scan --root DIR"]) --> B{root exists and<br/>is a directory?}
    B -->|no| X[exit 2]
    B -->|yes| C[Load .pqcignore<br/>explicit, default or none]
    C --> D[Walk the tree<br/>no symlinks followed]
    D --> E{directory in skip list<br/>or the report directory?}
    E -->|yes| D
    E -->|no| F{file type known?<br/>code, configuration,<br/>keys and certificates}
    F -->|no| D
    F -->|yes| G{matches a .pqcignore glob?}
    G -->|yes| G1[count as excluded<br/>never read] --> D
    G -->|no| H{larger than 2 MB?}
    H -->|yes| H1[count as skipped] --> D
    H -->|no| I[Candidate list<br/>sorted by path]
    I --> J[Worker threads<br/>one per CPU]
    J --> J1{key or certificate file?}
    J1 -->|DER| J2[Parse DER<br/>see Keys and certificates] --> P
    J1 -->|text| J3[Parse PEM, JWK, OpenSSH<br/>see Keys and certificates] --> P
    J1 -->|no| K{binary?<br/>NUL in first 8 KiB}
    K -->|yes| H1
    K -->|no| L[Decode as UTF-8, lossy]
    L --> M[Evaluate every line<br/>see next diagram]
    M --> M1{syntax detector for<br/>the language, and worth parsing?}
    M1 -->|yes| M2[Parse; merge the tree findings<br/>see Syntax trees]
    M1 -->|no| M3
    M2 --> M3{PEM block, OpenSSH key<br/>or JSON Web Key?}
    M3 -->|yes| M4[Parse; merge the key findings<br/>see Keys and certificates]
    M3 -->|no| P
    M4 --> P
    L --> N{code file and<br/>not a test path?}
    N -->|yes| O[Whole-file rules<br/>fake-pqc, cbc-ctr-without-mac]
    N -->|no| P
    P[Collect findings]
    O --> P
    P --> Q[Sort by priority]
    Q --> R[Apply rule: and file:line entries<br/>count suppressed]
    R --> S[Write reports]
    S --> T{"--fail-on met?"}
    T -->|yes| T1[exit 1]
    T -->|no| T2[exit 0]
```

## Evaluating one line

```mermaid
flowchart TD
    A[Line] --> B{longer than<br/>2,000 bytes?}
    B -->|yes| Z[skip line]
    B -->|no| C[Find the earliest match of any<br/>redacting rule: the secret span]
    C --> D[For each rule, in catalog order]
    D --> E{rule scope applies<br/>to this file type?}
    E -->|no| D
    E -->|yes| F{pattern matches?}
    F -->|no| D
    F -->|yes| G{unless pattern matches?<br/>placeholder, env reference,<br/>hybrid or PQ context}
    G -->|yes| D
    G -->|no| H{category already<br/>reported on this line?}
    H -->|yes| D
    H -->|no| I{secret span on this line?}
    I -->|yes| J[evidence = name kept,<br/>value REDACTED]
    I -->|no| K[evidence = trimmed line]
    J --> L{secret or fixed key<br/>in a test path?}
    K --> L
    L -->|yes| M[category secret-in-test,<br/>severity low]
    L -->|no| N[catalog category<br/>and severity]
    M --> O[Finding]
    N --> O
    O --> D
```

Two properties matter here. First, when a line holds a secret, **every** finding
on that line uses the redacted evidence, so a secret cannot leak through another
rule's snippet. Second, a line reports at most one finding per category, so
`ssl_ecdh_curve X25519:prime256v1;` yields one quantum-vulnerable finding and
one configuration finding, not four.

## Syntax trees

For the languages that have a detector (Python, JavaScript, TypeScript and Go),
the file is also parsed with tree-sitter after the line rules ran. A file is parsed
only when it names a library the detector maps or has a pattern finding about
code. Files that do not parse cleanly, exceed 2 MB or hold minified code (a
line the line rules skip) keep the pattern findings unchanged.

```mermaid
flowchart TD
    A[Pattern findings of the file] --> B[Parse; queries collect imports,<br/>calls, comments and docstrings]
    B --> C[Bind local names to module paths<br/>import a.b as c · from a import b as c]
    C --> D{call resolves to<br/>a mapped API?}
    D -->|yes| E[Finding: catalog rule and algorithm,<br/>literal parameters, confidence high,<br/>detection ast]
    D -->|no| F[ignored: the pattern<br/>finding, if any, stays]
    E --> G[Replaces the pattern findings of the<br/>same category on the lines of the call]
    A --> H{about code, and the match<br/>is in a comment or docstring?}
    H -->|yes| I[dropped]
    H -->|no| K{in a string?}
    K -->|no| J[kept]
    K -->|sentence, regular expression,<br/>markup text| I
    K -->|command, directive, or a value the code<br/>around it names as cryptographic| J
    K -->|any other short value| L[kept as inventory:<br/>severity info, confidence low]
```

A line that names an algorithm several times counts for the strongest of its
matches: a call next to a sentence about it is a use. What a string is to the
code around it is decided in `scan/ast/literal.rs`, from the tree and the text
of the file alone: the words of the string, whether it is a registered
identifier (`RS256`, `ssh-rsa`), then the names around it (callee, keyword,
key, assignment target, compared operand, returning function, class). The
node kinds of each grammar are in one table per language (`PYTHON`,
`JAVASCRIPT`, `GO`).

The tree findings reuse the pattern rule ids and build their evidence the same
way, so fingerprints, baselines and `.pqcignore` entries keep working when a
finding moves from `pattern` to `ast`. A tree finding sits on the line of the
callee's last name, where a pattern would match it, and takes over the pattern
findings from the start of the call to the end of its first argument, so a
chain split over lines (`crypto\n  .createHash('md5')`) gives one finding. The
map from resolved calls to rules is in each language module (`SPECS` in
`scan/ast/python.rs` and `scan/ast/go.rs`, `classify` in
`scan/ast/javascript.rs`); tests check that
the algorithms it names are in the catalog.

## Keys and certificates

Keys and certificates are parsed by format, never matched as text. Key and
certificate files (`.pem`, `.crt`, `.der`, `.jwk`, `id_rsa`, `authorized_keys`
and the like) are read by the parsers only, since the line rules would read
base64 as words. In code and configuration, the parsers run after the line
rules and the syntax tree, when the text holds a PEM marker, an OpenSSH key
type or (configuration only) a `"kty"` member.

```mermaid
flowchart TD
    A[Text or DER bytes] --> B{format}
    B -->|PEM block| C[Label decides the parser:<br/>certificate · request · public key ·<br/>private key · OpenSSH private key]
    B -->|DER| D[Try certificate, request,<br/>public key, PKCS #8]
    B -->|JSON with kty| E[JSON Web Keys,<br/>at any depth]
    B -->|key type + base64| F[OpenSSH public key line]
    C --> G[Material: form, algorithm,<br/>size or curve, signature,<br/>subject, notAfter]
    D --> G
    E --> G
    F --> G
    G --> H{form and algorithm}
    H -->|certificate with a classical<br/>key or signature| I[classical-certificate<br/>evidence gives notAfter and<br/>the NIST IR 8547 date it passes]
    H -->|classical public key| J[classical-public-key]
    H -->|private key| K[private-key-block<br/>type only]
    H -->|post-quantum| L[pqc-adoption]
    H -->|unknown algorithm| M[not reported]
```

A parsed private key in code or configuration keeps the evidence the pattern
rule gives its line, so its fingerprint does not change when the finding moves
from `pattern` to `parsed`; it takes over that finding, and the pattern
findings on the base64 lines of the block are dropped. Of a private key the
parsers read only the algorithm identifier, the curve, and the size of the
public modulus or prime; no key value is stored or printed.

Data files (JSON, YAML, TOML) go through `scan/ast/data.rs` after the line
rules, when a rule about code matched in them. The match is located in the
tree: in a comment it is text; in a key it is left alone; in a value, the
keys above it (pairs, and TOML table headers) decide, then the text of the
value, read with the same functions as a string in code. The result is the
same three roles, merged by the same function (`ast::merge`): text is
dropped, a name becomes inventory, a use is kept. A match under a node that
did not parse gets no role, so the finding stays.

Server configuration (nginx, Apache httpd, HAProxy) goes through
`scan/conf/` after the line rules. Each parser reads its format's structure
(nginx blocks, Apache containers and continuations, HAProxy sections) and
turns the TLS directives whose value the file holds into settings: the
protocol versions left enabled, the groups allowed, the broken ciphers
turned on. A setting replaces the pattern findings of the same subject on
the directive's lines and gives its own, with the line as evidence, so a
finding that moves from `pattern` to `parsed` keeps its fingerprint.

## The `tls` pipeline

```mermaid
flowchart TD
    A(["tls HOST... / --hosts CSV"]) --> B[Parse targets<br/>HOST, HOST:PORT, IPv6, URL]
    B --> C[Load CSV<br/>skip invalid lines with a warning]
    C --> D[Remove duplicates]
    D --> E{any target?}
    E -->|no| X[exit 3]
    E -->|yes| F["Build client configuration<br/>groups: X25519MLKEM768, X25519, P-256, P-384<br/>Mozilla roots + --ca, no resumption"]
    F --> G[Round 1..N]
    G --> H["Probe all targets<br/>at most --concurrency at once"]
    H --> I[Measurement per target]
    I --> J{more rounds?}
    J -->|yes| K[pause] --> G
    J -->|no| L[Summarize per endpoint]
    L --> M{every successful round<br/>negotiated a hybrid group?}
    M -->|yes| N[tls-hybrid-kex, info]
    M -->|no, some rounds hybrid| O[tls-no-hybrid-kex, high<br/>hybrid in k of n rounds]
    M -->|no successful round| P[tls-unreachable, info<br/>with the recorded error]
    M -->|never hybrid| Q[tls-no-hybrid-kex, high]
    L --> R{certificate expires<br/>within 30 days?}
    R -->|yes| S[tls-certificate-expiring, medium]
    N --> T[Readiness table per category<br/>write reports]
    O --> T
    P --> T
    Q --> T
    S --> T
    T --> U{any endpoint<br/>reached?}
    U -->|no| U2[exit 2]
    U -->|yes| V{"--fail-on met?"}
    V -->|yes| V1[exit 1]
    V -->|no| V0[exit 0]
```

## One handshake

```mermaid
sequenceDiagram
    autonumber
    participant P as scoras-pqc
    participant D as DNS
    participant S as TLS endpoint
    P->>D: resolve host (within the timeout)
    D-->>P: addresses
    P->>S: TCP connect
    P->>S: ClientHello: groups X25519MLKEM768, X25519, P-256, P-384<br/>key share for X25519MLKEM768, ALPN h2 / http/1.1
    alt server supports the hybrid group
        S-->>P: ServerHello: X25519MLKEM768
    else classic only
        S-->>P: HelloRetryRequest or ServerHello: X25519 / P-256 / P-384
    end
    S-->>P: Certificate, CertificateVerify, Finished
    P->>P: verify chain (Mozilla roots plus any extra CA) and host name
    P->>S: Finished
    Note over P,S: Handshake complete. No application data is sent.
    P->>P: record group, version, suite, certificate key, signature, expiry
    P--xS: close
```

## From findings to reports

```mermaid
flowchart LR
    F[Findings<br/>sorted] --> MD[md.rs<br/>localized, escaped]
    F --> JS[json.rs<br/>typed structs, schema v1]
    F --> CS[csv.rs<br/>RFC 4180, formula-safe]
    C[(catalog.rs)] --> MD
    C --> JS
    C --> CS
    I[(i18n.rs)] --> MD
    I --> SV
    T[Category table] --> SV[svg.rs<br/>readiness chart]
    MD --> R1[report.md / tls-report.md]
    JS --> R2[findings.json / tls.json]
    CS --> R3[findings.csv / tls-measurements.csv]
    SV --> R4[readiness.svg]
```

Every writer escapes untrusted content: Markdown cells (pipes, HTML), CSV cells
(spreadsheet formulas), SVG text (XML entities). Evidence comes from the scanned
code and endpoint names come from user input, so neither is trusted.

## Data model

```mermaid
classDiagram
    class Finding {
        rule: String
        category: Category
        severity: Severity
        file: Option~String~
        line: Option~usize~
        host: Option~String~
        port: Option~u16~
        evidence: String
        family: String
        confidence: Confidence
        detection: Detection
        context: Option~Context~
        asset: Option~CryptoAsset~
        quantum_status: Option~QuantumStatus~
        classical_status: Option~ClassicalStatus~
        replacement: Option~String~
        deadline: Option~Deadline~
        fingerprint: String
        location() String
    }
    class CryptoAsset {
        primitive: Primitive
        algorithm: Option~String~
        parameter: Option~String~
    }
    class Severity {
        <<enumeration>>
        High
        Medium
        Low
        Info
    }
    class Category {
        <<enumeration>>
        QuantumVulnerable
        Secret
        HardcodedKey
        WeakAlgorithm
        UnauthenticatedCipher
        FakePqc
        TlsConfig
        WeakRandomness
        TlsEndpoint
        SecretInTest
        PqcSignal
    }
    class RuleMeta {
        id: str
        category: Category
        severity: Severity
        cwe: Option~str~
        title: Text
        remediation: Text
        references: Reference[]
        family, confidence, detection
        primitive, algorithm
        quantum, classical
        replacement, deadline
        finding(evidence) Finding
    }
    class Measurement {
        round, host, port, category
        status, error
        tls_version, cipher_suite
        key_exchange, hybrid_pq
        cert_key, cert_signature
        cert_post_quantum, cert_days_to_expiry, cert_issuer
        latency_ms, measured_at
    }
    class HostSummary {
        host, port, category
        rounds, successful_rounds, hybrid_rounds
        hybrid: bool
        key_exchange, tls_version, cipher_suite
        cert_key, cert_signature, cert_issuer
        cert_post_quantum, cert_days_to_expiry
    }
    Finding --> Severity
    Finding --> Category
    Finding --> CryptoAsset
    RuleMeta --> Severity
    RuleMeta --> Category
    RuleMeta ..> Finding : builds
    Measurement --o HostSummary : many per endpoint
    HostSummary ..> Finding : derives
```

## Prioritization

Findings are sorted by, in order:

1. severity (`high`, `medium`, `low`, `info`);
2. key establishment first (`ecdh-dh`, `rsa`, `pqc-blocked-by-config`,
   `tls-no-hybrid-kex`), because recorded traffic protected by classic key
   exchange can be decrypted later;
3. category, in report order;
4. file and line, or host and port.

The order is fully deterministic, so two runs on the same tree produce the same
report apart from timestamps and durations.

## Concurrency

- **`scan`** uses `std::thread::scope` with one worker per CPU. Workers take the
  next file from a shared atomic index, keep findings locally, and merge them at
  the end; the final sort makes the output independent of scheduling. On a
  corpus of 205 open-source crates (7,732 files) a release build scans in about
  2 seconds on a 12-thread laptop.
- **`tls`** uses a multi-threaded Tokio runtime. Each target is a task; a
  semaphore caps concurrent handshakes at `--concurrency`; every handshake is
  wrapped in `--timeout`. Rounds run one after another, separated by `--pause`.

## Dependencies

| Crate | Why |
|---|---|
| `clap` | Command-line parsing with derive, help and validation. |
| `regex` | The rule engine. Linear-time matching, no backtracking blow-ups on hostile input. |
| `tree-sitter`, `tree-sitter-python`, `tree-sitter-javascript`, `tree-sitter-typescript`, `tree-sitter-go` | Syntax trees for language-aware detection. Error-tolerant parsing; the grammars are C compiled into the binary at build time, so nothing is needed at run time. |
| `tree-sitter-json`, `tree-sitter-yaml`, `tree-sitter-toml-ng` | The structure of data files with positions: the keys above a value, comments, blocks of text. A deserializer gives values without positions, and a template or a broken file would fail as a whole; the tree marks the part that does not parse and keeps the rest. |
| `walkdir` | Portable directory walk with pruning. |
| `rustls` (aws-lc-rs provider) | TLS client and the `X25519MLKEM768` hybrid group. Memory-safe TLS; AWS-LC is a FIPS-validated cryptographic library. |
| `tokio`, `tokio-rustls` | Concurrent handshakes with timeouts. |
| `webpki-roots` | Mozilla root store compiled into the binary, so verification does not depend on the host. |
| `x509-parser` | Read-only parsing of certificates and certificate requests, and the DER reader used for the other key containers. |
| `data-encoding` | Base64 for PEM blocks, JSON Web Keys and OpenSSH keys. Already in the tree through `x509-parser`. |
| `csv` | Correct CSV reading (host lists) and writing (reports). |
| `serde`, `serde_json` | Typed, ordered JSON output. |
| `rcgen` (tests only) | Generates throwaway certificates for the local TLS servers. |

Licenses and advisories are checked in CI with `cargo-deny` (see `deny.toml`),
and advisories again with `cargo-audit`. The crate forbids `unsafe` code
(`#![forbid(unsafe_code)]` in `src/lib.rs` and `src/main.rs`, and
`unsafe_code = "forbid"` in `Cargo.toml` for tests and examples).

## Design decisions

| Decision | Reason |
|---|---|
| Regular expressions per line, with syntax trees on top where they pay | One engine covers 60+ file types and configuration formats; precision comes from `unless` patterns and fixtures. For languages with a detector, a syntax tree resolves calls through imports, reads literal parameters and tells code from comments, while the patterns stay as the fallback. Data flow is left to dedicated tools (roadmap: optional integration with an external data-flow analyzer). |
| Severity = migration priority | Teams need an order of work. Exploitability depends on context the scanner cannot see. |
| Rule metadata in one catalog | Reports, JSON, CSV and the generated `docs/RULES.md` cannot disagree; a test fails if the docs drift. |
| Algorithms as data, not code | `catalog/algorithms.toml` holds names, aliases, statuses, replacements, deadlines and the official source behind each, with the date it was consulted. Reviewing a classification means reading one file; the loader rejects duplicate aliases, unknown sources and inconsistent statuses. |
| Secret redaction at the source | Evidence is redacted when the finding is created, before any writer sees it. |
| Test paths downgraded, not dropped | Fixtures are usually harmless, but real keys do end up in tests; low severity keeps them visible. |
| Mozilla roots bundled, `--ca` for private CAs | Same verdict on every machine; no silent trust of a host-installed root. |
| No HTTP proxy support in `tls` | A proxy would terminate TLS and report its own key exchange, not the endpoint's. |
| No session resumption | A resumed session skips the key exchange and would hide the negotiated group. |
| Hybrid only if every round is hybrid | Mixed fleets behind one name are common; a single classic answer means some clients are not protected. |
| AWS-LC always built from vendored source | `AWS_LC_SYS_USE_SYSTEM=0` prevents linking a system copy, keeping the binary free of runtime dependencies. |
| Typed message tables for i18n | A missing translation is a compile error, not a runtime surprise. |

## Adding a detection rule

1. Add the metadata to `src/catalog.rs`: id (kebab-case), category, severity,
   CWE, English and Portuguese title and remediation, NIST references.
2. Add the pattern to `src/scan/rules.rs` (line rule) or
   `src/scan/file_rules.rs` (whole-file rule), with an `unless` pattern for
   known-benign contexts, and unit tests with positive and negative lines.
3. Add `tests/fixtures/rules/<id>/positive.<ext>` and `negative.<ext>`; use file
   types the scanner reads. `tests/rule_fixtures.rs` enforces both. Then run
   the labelled corpus (`cargo test --test corpus -- --nocapture`, see
   [corpus/README.md](../corpus/README.md)) and label the findings the rule
   adds there.
4. To recognize a library API in a language with a syntax detector, map the
   resolved call in `src/scan/ast/<language>.rs` (rule id, catalog algorithm,
   parameter to read) and add a unit test with a resolved call, an unresolved
   name and a comment. `queries/<language>.scm` changes only for
   a new syntax shape.
5. Regenerate the rule reference:
   `SCORAS_PQC_BLESS=1 cargo test --test docs_sync`.
6. Run the four gates: `cargo build`, `cargo test`,
   `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`
   (or `scripts/check.sh`).
7. Scan a few real repositories and look for false positives before opening the
   pull request.
