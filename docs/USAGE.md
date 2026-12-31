# Using Scoras PQC

Complete reference for the `scoras-pqc` command line. For installation see
[INSTALL.md](INSTALL.md); for what each rule means see [RULES.md](RULES.md).

- [Commands](#commands)
- [`scan`: inventory a source tree](#scan-inventory-a-source-tree)
- [`tls`: probe TLS endpoints](#tls-probe-tls-endpoints)
- [`cert`: describe certificate and key files](#cert-describe-certificate-and-key-files)
- [`report`: merge earlier results](#report-merge-earlier-results)
- [`version`](#version)
- [Output files](#output-files)
- [Ignoring findings (.pqcignore)](#ignoring-findings-pqcignore)
- [Suppressing a finding in code](#suppressing-a-finding-in-code)
- [Baselines](#baselines)
- [Configuration file (.scoras-pqc.toml)](#configuration-file-scoras-pqctoml)
- [Severity, priority and `--fail-on`](#severity-priority-and---fail-on)
- [Language](#language)
- [Exit codes](#exit-codes)
- [Continuous integration](#continuous-integration)
- [SARIF for code scanning](#sarif-for-code-scanning)
- [Reading the JSON](#reading-the-json)
- [Troubleshooting](#troubleshooting)

## Commands

| Command | What it does | Network | Writes |
|---|---|---|---|
| `scoras-pqc scan` | Inventories a directory for quantum-vulnerable and weak cryptography, secrets and risky TLS/SSH configuration | Never | Only the report directory |
| `scoras-pqc tls` | Offers `X25519MLKEM768`, the hybrid key exchange that current browsers offer, and reports what each endpoint negotiates | Handshake only, to the hosts given | Only the report directory |
| `scoras-pqc ssh` | Reads the key exchange, host key and cipher algorithms SSH servers offer and reports whether each offers a hybrid post-quantum key exchange | Identification string and `SSH_MSG_KEXINIT` only, to the hosts given | Only the report directory |
| `scoras-pqc cert` | Describes certificate and key files: algorithm, key size or curve, signature, subject, issuer and validity | Never | Only the report directory |
| `scoras-pqc report` | Merges the JSON that `scan`, `tls` and `cert` wrote into one directory into a single CBOM, Markdown and JSON report | Never | Only the report directory |
| `scoras-pqc version` | Prints version, TLS backend and offered groups | Never | Nothing |

`scoras-pqc help <command>` or `scoras-pqc <command> --help` prints the built-in
help.

## `scan`: inventory a source tree

```text
scoras-pqc scan [--root DIR] [--out DIR] [--format LIST] [--cbom-spec 1.6|1.7]
                [--fail-on LEVEL]
                [--fail-on-all-contexts] [--ignore FILE | --no-ignore]
                [--no-gitignore] [--no-config] [--baseline FILE]
                [--write-baseline FILE] [--lang en|pt] [--summary | -q]
```

| Option | Default | Description |
|---|---|---|
| `--root DIR` | `.` | Directory to scan. Never modified. |
| `--out DIR` | `report` | Where reports are written. Created if missing. If it lies inside the root, it is skipped by the scan. |
| `--format LIST` | `md,json` | Comma-separated: `md`, `json`, `csv`, `sarif`, `cbom`. (`svg` is only for `tls`.) |
| `--cbom-spec VERSION` | `1.6` | CycloneDX version of the CBOM: `1.6` or `1.7` (see [CBOM.md](CBOM.md)). |
| `--fail-on LEVEL` | none | `high`, `medium` or `low`: exit with code 1 when a finding at or above that severity remains in production code after the ignore file (see [Contexts](#contexts)). |
| `--fail-on-all-contexts` | off | Let findings in test, vendored, generated, documentation and example code count for `--fail-on` too. |
| `--ignore FILE` | `<root>/.pqcignore` or `<root>/.scoras-pqcignore` if present | Ignore file to apply. A missing explicit file is an error, and so is having both default names at the root. |
| `--no-ignore` | off | Apply no ignore rules at all: no ignore file, no `exclude` entries from the configuration, no [inline suppressions](#suppressing-a-finding-in-code). |
| `--no-gitignore` | off | Also scan files that `.gitignore` excludes (see [What is skipped](#what-is-skipped)). |
| `--no-config` | off | Do not read `.scoras-pqc.toml` (see [Configuration file](#configuration-file-scoras-pqctoml)). |
| `--baseline FILE` | none | Leave out the findings this baseline accepts; `--fail-on` then counts only new findings (see [Baselines](#baselines)). |
| `--write-baseline FILE` | none | Write a baseline that accepts every finding of this run. |
| `--lang en\|pt` | from locale | Language of `report.md` and terminal messages. |
| `--summary` | off | Print only the summary (counts by severity and context, algorithms by quantum status, top five priorities in production code), not the list of findings. Reports are complete either way. |
| `-q`, `--quiet` | off | Print nothing on success; errors still go to stderr. |

### What is scanned

Files are classified by extension or name:

- **Code**: `py pyi js mjs cjs ts mts cts tsx jsx vue svelte rs go java kt kts
  scala groovy gradle rb php c h cc cpp cxx hpp hh cs vb fs swift m mm dart lua
  pl pm r jl ex exs erl hs clj zig nim sol sh bash zsh ksh ps1 psm1 bat cmd sql`,
  plus `Dockerfile`, `Containerfile`, `Jenkinsfile`, `Makefile`, `Vagrantfile`.
- **Configuration**: `json jsonc yaml yml toml env ini cfg conf cnf properties
  xml plist tf tfvars hcl`, plus `.env`, `.env.*`, `.npmrc`, `.yarnrc`,
  `.pypirc`, `.netrc`, `.gitconfig`, `.curlrc`, `.wgetrc`, `sshd_config`,
  `ssh_config`. Also any other file in a `sites-available` or
  `sites-enabled` directory (web server sites, often without an extension),
  and templates of configuration files, read as the file they render:
  `nginx.conf.j2`, `haproxy.cfg.tmpl` (`j2 jinja jinja2 tmpl tpl template
  erb`).
- **Keys and certificates**: `pem crt cer der key pub csr p8 jwk jwks`, plus
  `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ecdsa_sk`, `id_ed25519`,
  `id_ed25519_sk`, `authorized_keys`, `authorized_keys2`. They are read by the
  key parsers instead of the line rules, binary DER included (see
  [Keys and certificates](#keys-and-certificates)).

Some rules apply only to configuration files (for example `secret-in-config`,
which covers MCP and agent configuration such as `mcp.json`); whole-file rules
(`fake-pqc`, `cbc-ctr-without-mac`) apply only to code files outside test paths.
`fake-pqc` needs three things in the same file: a post-quantum claim (the name
of a post-quantum algorithm in an identifier, string, constant or comment,
excluding refusals such as `NotImplementedError`, `if (alg.equals(...)) throw`,
or `TODO`/`FIXME` migration notes), a cryptographic operation written as code (a
call or a type of an API for encryption, key agreement, signatures or key
generation, or a command such as `openssl enc`), and no post-quantum
operation. A file that only writes about these algorithms (a prompt, notes, a
table of algorithm names, a page of documentation written as comments) protects
nothing and is not reported.

A post-quantum operation in code is a call or type from a known post-quantum
library, provider or hybrid TLS/SSH group, or a prefixed/method call such as
`kem.encap_secret(...)` or `MLDSA65_sign(...)` that is not defined in the same
file. A function defined in the file itself (such as `KyberEncapsulate` or
`encapsulate`) and generic classical verbs such as `sign()` or
`generate_keypair()` do not count as post-quantum operations, and comments never
count as operations:

```python
# Post-quantum key encapsulation of the data key.
return public_key.encrypt(data_key, oaep)
```

When `fake-pqc` fires on a file, `pqc-adoption` findings in the same file are
dropped so a claim in a constant, header or docstring is not listed as adoption.

### What is skipped

- Directories: `.git .hg .svn node_modules bower_components target venv .venv
  __pycache__ .mypy_cache .pytest_cache .ruff_cache .tox dist build .next .nuxt
  .cargo .gradle .terraform vendor site-packages Pods coverage .idea .vscode`.
- Files larger than 2 MB, binary files (a NUL byte in the first 8 KiB) other
  than DER keys and certificates, and unreadable files: counted as *skipped*
  in the report.
- Lines longer than 2,000 bytes (minified code, embedded blobs).
- Symbolic links are not followed.
- Paths matched by ignore-file globs: counted as *excluded* and never read.
- Baseline files (JSON whose `kind` is `scoras-pqc-baseline`): they name
  rules and would match them.
- Dependency lockfiles: `package-lock.json`, `npm-shrinkwrap.json`,
  `pnpm-lock.yaml`, `packages.lock.json`, `conda-lock.yml`, and those whose
  extension is not read at all (`Cargo.lock`, `yarn.lock`, `poetry.lock`,
  `uv.lock`, `go.sum`). A lockfile lists packages by name, version and
  digest: a package named after an algorithm is not a use of it. The
  manifests (`package.json`, `pyproject.toml`, `Cargo.toml`) are read.
- Inside a Git repository, what `.gitignore` files exclude, at every level and
  in parent directories up to the repository root, as Git applies them.
  Global excludes (`core.excludesFile`) and `.git/info/exclude` are not used,
  so the result does not depend on the machine. Unlike Git, a matching file is
  skipped even when it is tracked. Outside a Git repository `.gitignore` has
  no effect, as in Git. These files are not read or counted; `--no-gitignore`
  scans them too, for example to find secrets in untracked `.env` files on a
  server. The report says whether `.gitignore` was applied, did not apply (no
  Git repository) or was turned off; `gitignore_applied` in JSON is `true`
  only in the first case.

### Contexts

Every `scan` finding has a `context`, decided from the path (first match wins)
and then from the content:

| Context | When |
|---|---|
| `vendor` | A directory in the path is `third_party`, `third-party`, `thirdparty` or `3rdparty`. (`vendor/` and `node_modules/` are not scanned at all.) |
| `test` | A test path (below), or a Rust item marked `#[cfg(test)]`, such as `mod tests { ... }`, inside any `.rs` file. |
| `example` | A directory in the path is `examples`, `example`, `samples` or `sample`. |
| `docs` | A directory in the path is `docs`, `doc` or `documentation`. |
| `generated` | Otherwise production, but one of the first 10 lines is a comment saying the file is generated (`Code generated ... DO NOT EDIT.`, `@generated`, `auto-generated`, `automatically generated`, `generated by`). |
| `production` | Everything else. |

Findings outside `production` are listed in their own section of `report.md`
and **do not count for `--fail-on`** unless `--fail-on-all-contexts` is given;
when some are left out that way, the run says so on stderr. They are still in
`findings.json` and `findings.csv`, and `summary.by_context` counts them.

### Test paths

A file is a test file when a directory in its path is `test`, `tests`, `spec`,
`specs`, `__tests__`, `testdata`, `fixtures` or `__fixtures__`, or its name
starts with `test_`, contains `.test.` or `.spec.`, ends with `_test`,
`_tests` or `_spec` before the extension, or its stem ends with `Test` or
`Tests`. In a Rust file, the item after `#[cfg(test)]` or
`#[cfg(all(test, ...))]` is test code too. Secrets
and fixed keys found in test code (test paths and these items) keep
their rule id but are reported in the category `secret-in-test` with **low**
severity. Whole-file heuristics skip test code.

### Examples

```sh
scoras-pqc scan                                   # current directory, report/report.md + report/findings.json
scoras-pqc scan --root ~/src/payments --out /tmp/payments-pqc --format md,json,csv
scoras-pqc scan --root . --fail-on high -q        # CI gate, silent unless it fails
scoras-pqc scan --root . --lang pt                # relatório em português
scoras-pqc scan --root . --no-ignore              # ignore any .pqcignore
```

## `tls`: probe TLS endpoints

```text
scoras-pqc tls [HOST...] [--hosts CSV] [--out DIR] [--format LIST] [--rounds N]
               [--concurrency N] [--timeout SECS] [--port PORT] [--ca PEM]
               [--pause SECS] [--fail-on LEVEL] [--lang en|pt] [-q]
```

| Option | Default | Description |
|---|---|---|
| `HOST...` | | Targets: `example.com`, `example.com:8443`, `[2001:db8::1]:443`, a bare IPv6 address, or a URL (`https://example.com/path`; scheme and path are dropped). |
| `--hosts CSV` | | File with columns `host,category[,port]`. A header row and `#` comments are allowed; invalid lines are skipped with a warning. |
| `--out DIR` | `report` | Where reports are written. |
| `--format LIST` | `md,json,svg` | Comma-separated: `md`, `json`, `csv`, `svg`. (`sarif` and `cbom` are only for `scan`.) |
| `--rounds N` | `2` | Full handshakes per endpoint (1 to 10). |
| `--concurrency N` | `8` | Endpoints probed in parallel (1 to 256). |
| `--timeout SECS` | `10` | Per-handshake timeout, including DNS and TCP (1 to 120). |
| `--port PORT` | `443` | Port for targets that do not name one. |
| `--ca PEM` | | Additional trusted root certificate(s), for internal or test endpoints. |
| `--pause SECS` | `5` | Pause between rounds (0 to 300). |
| `--fail-on LEVEL` | none | Exit 1 when a finding at or above the level exists (for example a classic-only endpoint is `high`). |
| `--lang en\|pt` | from locale | Report language. |
| `-q`, `--quiet` | off | Print nothing on success. |

### What the probe does

1. Opens a TCP connection to the endpoint.
2. Sends a TLS 1.3 / 1.2 ClientHello offering, in order, `X25519MLKEM768`,
   `X25519`, `secp256r1`, `secp384r1`, with ALPN `h2, http/1.1`. Current
   browsers offer `X25519MLKEM768` too, but the rest of this ClientHello
   (extensions, cipher suites) is not that of a browser.
3. Completes the handshake, verifying the certificate chain against the
   bundled Mozilla roots (plus `--ca`) and the host name.
4. Records the negotiated group, TLS version, cipher suite and the leaf
   certificate's key, signature algorithm, issuer and days to expiry.
5. Closes the connection. **No application data is sent.**

Session resumption is disabled, so every round is a full handshake. An endpoint
counts as **hybrid** only when every successful round negotiated a hybrid group;
an endpoint that answers hybrid in some rounds and classic in others (a mixed
fleet behind one name) is reported as `tls-no-hybrid-kex` with the count of
hybrid rounds.

### CSV format

```csv
# host,category[,port]
host,category,port
www.example.com,web
api.example.com,api,8443
[2001:db8::10],internal,443
```

Categories are free text; the Markdown report and `readiness.svg` group
endpoints by them.

### Examples

```sh
scoras-pqc tls example.com                                   # one endpoint
scoras-pqc tls --hosts examples/hosts.example.csv --out pqc  # many endpoints by category
scoras-pqc tls intranet.example.com:8443 --ca root-ca.pem    # internal CA
scoras-pqc tls --hosts fleet.csv --rounds 3 --concurrency 32 --pause 0 --fail-on high
```

Only probe endpoints you own or are authorised to test. The probe is a normal
TLS handshake, but many organisations still expect to be asked first.

## `ssh`: read what SSH servers offer

```text
scoras-pqc ssh [HOST...] [--hosts CSV] [--out DIR] [--format LIST] [--cbom-spec VERSION]
               [--concurrency N] [--timeout SECS] [--port PORT]
               [--fail-on LEVEL] [--lang en|pt] [-q]
```

| Option | Default | Description |
|---|---|---|
| `HOST...` | | Targets: `example.com`, `example.com:2222`, `[2001:db8::1]:22`, or a bare IPv6 address. |
| `--hosts CSV` | | File with columns `host,category[,port]`, as for `tls`. |
| `--out DIR` | `report` | Where reports are written. |
| `--format LIST` | `md,json` | Comma-separated: `md`, `json`, `csv`, `cbom`. (`sarif` and `svg` are not offered.) |
| `--cbom-spec VERSION` | `1.6` | CycloneDX version of the CBOM, `1.6` or `1.7`. |
| `--concurrency N` | `8` | Endpoints probed in parallel (1 to 256). |
| `--timeout SECS` | `10` | Per-endpoint timeout, including DNS and TCP (1 to 120). |
| `--port PORT` | `22` | Port for targets that do not name one. |
| `--fail-on LEVEL` | none | Exit 1 when a finding at or above the level exists (a server that offers no hybrid key exchange is `high`). |
| `--lang en\|pt` | from locale | Report language. |
| `-q`, `--quiet` | off | Print nothing on success. |

### What the probe does

1. Opens a TCP connection to the endpoint and reads the server's
   identification string (RFC 4253, section 4.2). Lines the server sends
   before it are ignored.
2. Sends its own identification string, `SSH-2.0-ScorasPQC_<version>`. A
   server sends its key exchange initialisation only after it has seen the
   client's identification string. **Nothing else is ever sent.**
3. Reads the server's first packet, `SSH_MSG_KEXINIT` (RFC 4253, section
   7.1), which is not encrypted, and takes the name-lists of key exchange
   algorithms, host key algorithms and ciphers.
4. Closes the connection. No key exchange starts and nothing is
   authenticated.

The algorithm names are classified with the [algorithm catalog](ALGORITHMS.md):
`curve25519-sha256` is X25519, `ecdh-sha2-nistp256` is ECDH with P-256,
`rsa-sha2-512` is RSA, `aes256-gcm@openssh.com` is AES-256 in GCM mode. A
name the catalog does not know is listed without a classification. The
signalling names `ext-info-*` and `kex-strict-*` are not algorithms and are
left out of the key exchange list.

Rules: `ssh-hybrid-kex` (info) when the list holds a hybrid method,
`mlkem768x25519-sha256`, `mlkem768nistp256-sha256` or
`mlkem1024nistp384-sha384` (RFC 10042), or `sntrup761x25519-sha512` (RFC 9941;
the earlier name `sntrup761x25519-sha512@openssh.com` is the same method);
`ssh-no-hybrid-kex` (high) when it holds none; `ssh-unreachable` (info) when
no list could be read. This reports what the server **offers**: whether a
session uses a hybrid method depends on the client, which must offer it
too. The static `sshd_config` rules (`ecdh-dh`, `pqc-blocked-by-config` and
others) read a configuration file; this command reads what a running server
announces, and the two can differ.

### Examples

```sh
scoras-pqc ssh bastion.example.com                         # port 22
scoras-pqc ssh git.example.org:2222 --format md,json,cbom  # with a CBOM
scoras-pqc ssh --hosts fleet.csv --fail-on high            # many servers, as a CI gate
```

Only probe servers you own or are authorised to test.

## `cert`: describe certificate and key files

```text
scoras-pqc cert FILE... [--out DIR] [--format LIST] [--cbom-spec VERSION]
                [--fail-on LEVEL] [--lang en|pt] [-q]
```

| Option | Default | Description |
|---|---|---|
| `FILE...` | | Files to read, whatever their name or extension. `-` reads standard input (once), reported as `stdin`. Directories are refused: `scan --root DIR` reads a tree. |
| `--out DIR` | `report` | Where reports are written. |
| `--format LIST` | `md,json` | Comma-separated: `md`, `json`, `csv`, `sarif`, `cbom`. (`svg` is only for `tls`.) |
| `--cbom-spec VERSION` | `1.6` | CycloneDX version of the CBOM: `1.6` or `1.7`. |
| `--fail-on LEVEL` | none | Exit 1 when a finding at or above the level exists. Every finding counts, whatever the path says (the files were named one by one). |
| `--lang en\|pt` | from locale | Language of `report.md` and the terminal. |
| `-q`, `--quiet` | off | Print nothing on success. |

`cert` reads each file whole (up to 2 MB), as DER when it looks like DER and
as text otherwise, with the parsers `scan` uses for key files (see
[Keys and certificates](#keys-and-certificates)): PEM blocks, certificates,
certificate requests, public and private keys, JSON Web Keys and key sets,
and OpenSSH public keys. It is read-only and offline, like `scan`, and
`.gitignore` does not apply: a `*.pem` file that a scan skips is read when it
is named.

The terminal shows each key or certificate on its own; the reports hold the
same findings as a scan, with the same rules, fingerprints and formats:

```text
$ scoras-pqc cert certs/server.crt keys/deploy.key
Scoras PQC 0.3.1 · cert
certs/server.crt:1  X.509 certificate (PEM)
  subject      O=Example, CN=example.com
  issuer       CN=Example Root CA
  serial       3d:95:85:d9:f2:ea:0b:47
  key          RSA-2048
  signature    RSA-SHA256
  validity     2026-01-01 to 2036-12-04 (expires in 3649 days)
  deadline     valid after 2035, when NIST IR 8547 disallows the algorithm
  medium       classical-certificate: Certificate or certificate request with a quantum-vulnerable key or signature
keys/deploy.key:1  private key (PEM)
  key          EC P-256
  high         private-key-block: Private key in source, configuration or a key file
2 file(s) read, 2 key(s) and certificate(s), 2 finding(s) in 0.01s
```

- Of a private key, only the type is shown, never the content.
- A file with no key or certificate gets a warning on stderr; when no file
  has one, `cert` exits with `2`.
- A key of an algorithm that is not classified is listed with no finding.

### Examples

```sh
scoras-pqc cert server.crt chain.pem              # certificates of any name
scoras-pqc cert keys/*.pub --format json,cbom      # public keys, JSON and CBOM
scoras-pqc cert jwks.json --fail-on medium         # fail on a classical signing key
base64 -d secret.b64 | scoras-pqc cert -           # standard input
```

## `report`: merge earlier results

`report` joins what earlier runs of `scan`, `tls` and `cert` found into one
CBOM, so a certificate is tied to its key and signature algorithm and to the
protocol that serves it. It only reads files that those runs wrote: it scans
nothing, probes nothing and opens no connection.

```sh
scoras-pqc scan --root . --out results --format json
scoras-pqc tls example.com --out results --format json
scoras-pqc cert server.crt --out results/cert --format json
cp results/cert/findings.json results/cert.json    # one directory, distinct names
scoras-pqc report --in results --out report --format cbom,md,json
```

| Option | Meaning |
|---|---|
| `--in DIR` | Directory with the JSON files (required). Never modified. |
| `--out DIR` | Where the reports are written [default: `report`]. |
| `--format LIST` | `cbom`, `md`, `json` [default: `cbom,md,json`]. |
| `--cbom-spec VERSION` | CycloneDX `1.6` (default) or `1.7`. |
| `--lang LANG` | `en` or `pt` for the Markdown report. |
| `-q`, `--quiet` | Print only errors. |

- The files are the `.json` files directly inside `DIR`, read in name order.
  `scan` and `cert` write the same layout (`findings.json`), so give each run
  its own file name. A `.json` file that is not a Scoras PQC scan or TLS
  report (a CBOM, a baseline, a previous `consolidated.json`) is skipped and
  listed in the report; a file that is not valid JSON, or has another
  `schema_version`, stops the command with exit code `2`, naming the file.
- Every `scan` and `cert` file counts. The `root` in it is what was typed (`.`
  by default), so it does not tell a second run on one target from a run on
  another target. When files share a `root`, the terminal and the Markdown
  report name them: if they are runs of one target, keep only the latest file,
  or its findings are counted once per run.
- For an endpoint (host and port) measured in several `tls` files, the latest
  measurement counts. The reports say how many endpoints of a file were
  replaced by a later one.
- Paths stay relative to the root of the run that found them, and a finding
  does not say which file it came from.
- The reports are a function of the files: the time they carry is the latest
  `generated_at` among the inputs, so the same directory gives the same bytes.
- Files written: `consolidated.cdx.json`, `consolidated.md`,
  `consolidated.json` ([schema](../schemas/report.schema.json)). Field mapping
  for the CBOM, including the `dependencies` graph, is in
  [CBOM.md](CBOM.md#consolidated-cbom-report).
- `report` exits `0` on success, `2` when the directory is unreadable, empty
  of inputs or holds an invalid file, and `3` for a format other than `cbom`,
  `md` or `json`. It has no `--fail-on`: it reports what the runs found and
  does not judge it.

## `version`

```text
$ scoras-pqc version
Scoras PQC 0.3.1
Cryptographic inventory and post-quantum readiness for code, configuration and TLS endpoints, by Scoras Digital.
TLS backend: rustls + aws-lc-rs (offers X25519MLKEM768, X25519, secp256r1, secp384r1 in this order)
Target: x86_64-linux
License: Apache-2.0 | https://github.com/scoras-labs/scoras-pqc
Pattern-based detection with false positives; not a certification or audit.
```

## Output files

| File | Command | Contents |
|---|---|---|
| `report.md` | `scan` | Summary by severity and category, cryptographic inventory, findings (first 500), what to do per rule with CWE and NIST links, category meanings, NIST timeline. Localized. |
| `findings.json` | `scan` | All findings, enriched with title, remediation, CWE and references. |
| `findings.sarif` | `scan` | SARIF 2.1.0 for code scanning (see [SARIF](#sarif-for-code-scanning)). |
| `cbom.cdx.json` | `scan` | CycloneDX 1.6 (or 1.7) cryptography bill of materials: each cryptographic asset with where it was found. Field mapping in [CBOM.md](CBOM.md). |
| `findings.csv` | `scan` | One row per finding: `severity,category,rule,cwe,file,line,host,port,evidence,confidence,family,context,primitive,algorithm,quantum_status,classical_status,fingerprint,usage`. New columns are only appended. |
| `tls-report.md` | `tls` | Readiness by category, endpoint table, unreachable endpoints, findings, remediation. Localized. |
| `tls.json` | `tls` | Offered groups, summaries per category and endpoint, every measurement, findings. |
| `tls-measurements.csv` | `tls` | One row per handshake. |
| `consolidated.cdx.json` | `report` | One CycloneDX CBOM of every `scan`, `tls` and `cert` input, with `dependencies` linking protocol, certificate, key and signature algorithm. |
| `consolidated.md` | `report` | Inputs, summary, endpoints, inventory and findings of the merged set. Localized. |
| `consolidated.json` | `report` | The merged findings and endpoints, the inputs read and the files skipped. |
| `readiness.svg` | `tls` | Bar chart: share of reachable endpoints with hybrid key exchange, per category. |
| `ssh-report.md` | `ssh` | Endpoint table, unreachable endpoints, the key exchange, host key and cipher algorithms each server offers with their classification, findings, remediation. Localized. |
| `ssh.json` | `ssh` | Every endpoint with the lists it offered, classified, and findings. |
| `ssh-endpoints.csv` | `ssh` | One row per endpoint; algorithm lists joined with `;`. |
| `ssh.cdx.json` | `ssh` | CycloneDX CBOM (`--format cbom`): one `protocol` component of type `ssh` per reachable endpoint, referencing the algorithm components the server offers. |

Evidence is redacted when a rule recognizes a secret on the line: the report
keeps the variable name (`API_KEY = [REDACTED]`) and drops the value. Other
quoted values that look like a password or a generated key are hidden as well
(`login("svc", "[REDACTED]")`). A secret that looks like neither, such as a
plain word or a value with no quotes, can still appear when its line has another
finding, so treat reports as sensitive. Markdown cells are
escaped so code cannot break the table or inject HTML, and CSV cells that a
spreadsheet would read as a formula are prefixed with `'`.

## Ignoring findings (.pqcignore)

`scan` reads `<root>/.pqcignore` or `<root>/.scoras-pqcignore` when one
exists, or the file given with `--ignore`. The two names are equivalent;
having both at the root is an error, so it is always clear which one applies.
One entry per line; blank lines and `#` comments are ignored.

| Entry | Effect |
|---|---|
| `vendor/` | Skip a directory anywhere in the tree. Files below it are not read. |
| `*.min.js` | Skip files matching a glob anywhere in the tree. |
| `/legacy/**/*.c` | A leading `/`, or any `/` inside the pattern, anchors it to the scan root. |
| `docs/*.md` | `*` matches within one path segment, `?` one character, `**` any number of segments. |
| `rule:weak-hash` | Drop every finding of a rule. Unknown rule ids produce a warning. |
| `rule:weak-randomness tests/**` | Drop a rule only under matching paths. |
| `src/cache.py:42` | Drop the findings on one line of one file. |

Paths are relative to the scan root and use `/` on every operating system.
Suppressed counts are always printed and written to every report
(`files_ignored`, `findings_suppressed` in JSON), so an ignore file cannot hide
results silently. Review ignore-file changes like code.

## Suppressing a finding in code

A comment next to the code can silence named rules on one line. A reason is
required; an expiry date is optional:

```python
h = md5(body)  # scoras-pqc: ignore[weak-hash] reason="legacy interop, tracked" until=2027-06-30

# scoras-pqc: ignore[rsa,ecdh-dh] reason="fallback for a partner that has no hybrid support yet"
key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
```

- The marker follows a comment opener (`#`, `//`, `/*`, `*`, `--`, `<!--`,
  `;`, `%`, `'`, `REM`). On a line with code it applies to that line; on a
  line that holds only the comment it applies to the next non-blank line.
- `ignore[...]` lists rule ids separated by commas. There is no wildcard.
- `reason="..."` is required and cannot be empty.
- `until=YYYY-MM-DD` is the last day the marker holds. After it, the marker
  has **expired**: its findings are reported again and the run says so on
  stderr.
- A marker with no reason, an unknown rule or an invalid date is
  **rejected**: its findings stay and the run says why on stderr.

Suppressed findings do not count for `--fail-on`, but they are never hidden:
`report.md` lists every marker in a **Suppressed in code** section (location,
rules, reason, expiry, status, findings), and `findings.json` has a
`suppressions` array with the suppressed findings (fingerprints included) and
`summary.findings_suppressed_in_code`. `--no-ignore` applies no marker.

## Baselines

A baseline accepts the findings that exist today, so that a scan reports only
what is new. It lets a team adopt `--fail-on` on an existing code base
without failing on the first day, and then work the list down:

```sh
scoras-pqc scan --write-baseline pqc-baseline.json     # accept today's findings; commit the file
scoras-pqc scan --baseline pqc-baseline.json --fail-on high   # in CI: fail only on new findings
```

- Matching uses only each finding's [fingerprint](#fingerprints): moving code
  keeps a finding matched; changing the flagged text makes it new.
- The file is JSON (`"kind": "scoras-pqc-baseline"`) with one entry per
  finding: `fingerprint`, plus `rule`, `file` and `line` for people
  reviewing it. Review changes to it like code.
- `--write-baseline` accepts the findings left after the ignore file and
  inline suppressions, before any `--baseline` is applied, so both flags can
  be used in one run to refresh it.
- The report says how many findings the baseline left out and how many of
  its entries no finding matches any more (fixed, removed, suppressed or
  changed); `summary.baseline` in JSON has `file`, `findings_known` and
  `entries_not_reported`.
- `baseline = "pqc-baseline.json"` in the
  [configuration file](#configuration-file-scoras-pqctoml) applies one
  without the flag. Writing a baseline is only ever done with the flag.
- A missing or invalid baseline file is an error (exit code 2).

## Configuration file (.scoras-pqc.toml)

`scan` reads `.scoras-pqc.toml` from the scan root or, inside a Git
repository, from the nearest parent directory up to the repository root.
Outside a Git repository only the scan root is checked. Command-line
arguments take precedence over the file, and the file over the defaults;
`--no-config` skips it. The report names the file in effect
(`summary.config` in JSON). Every key is optional:

```toml
[scan]
fail_on = "high"                 # high, medium or low (--fail-on)
fail_on_all_contexts = false     # --fail-on-all-contexts
format = ["md", "json", "csv"]   # --format
cbom_spec = "1.7"                # --cbom-spec
out = "build/pqc-report"         # --out, relative to this file
lang = "pt"                      # --lang
ignore_file = "config/pqc.ignore" # --ignore, relative to this file
baseline = "pqc-baseline.json"   # --baseline, relative to this file
gitignore = true                 # false is --no-gitignore
# Extra ignore-file entries, same syntax as .pqcignore
exclude = ["legacy/", "rule:weak-hash docs/**"]

# Set the context of matching paths (globs as in .pqcignore). The first
# match in the order vendor, test, example, docs, generated, production
# wins, and content (generated headers, #[cfg(test)]) does not change it.
[scan.contexts]
test = ["qa/**"]
vendor = ["external/**"]
production = ["src/examples_runtime/**"]
```

`--no-ignore` also drops the `exclude` entries. The file comes with the code
being scanned, so `scan` does not trust it:

- **Network targets cannot be set in it.** A `tls` or `ssh` section, or a
  `targets`, `hosts` or `endpoints` key anywhere, is an error. Hosts for `tls`
  come only from command-line arguments, so a repository cannot make a CI job
  probe a network. `tls` does not read the file at all.
- **Paths stay inside its directory.** `out`, `ignore_file` and `baseline` are relative to
  the file; an absolute path, a `..` component or a symbolic link that leads
  outside is an error, so a repository cannot make a CI job write reports
  elsewhere.
- **Unknown keys and invalid values are errors** (exit code 2), never
  silently ignored.

## Severity, priority and `--fail-on`

| Severity | Meaning | Examples |
|---|---|---|
| `high` | Migrate or fix first | Classic key exchange (`ecdh-dh`, `rsa`, `tls-no-hybrid-kex`), secrets, disabled certificate verification, DES/RC4/ECB |
| `medium` | Plan the migration | Classic signatures, certificates and public keys, SHA-1/MD5 in security use, legacy TLS versions, pinned classic groups |
| `low` | Confirm | Secrets in test files |
| `info` | No action; context | Post-quantum adoption signals, hybrid endpoints, unreachable endpoints |

Severity is migration priority, not exploitability. Within a level, findings on
key establishment (exposed to harvest-now-decrypt-later) come first.

`--fail-on high` fails on `high`; `--fail-on medium` on `medium` or `high`;
`--fail-on low` on anything but `info`. `info` findings never fail a run. For
`scan`, only findings in production code count unless `--fail-on-all-contexts`
is given (see [Contexts](#contexts)).

### Confidence

Every finding also carries a **confidence**, set by how it was detected:

| Confidence | Method | Rules |
|---|---|---|
| `high` | Measured: a live TLS handshake | `tls-*` |
| `high` | A call to a known cryptographic API, resolved from the syntax tree (see [Syntax trees](#syntax-trees)) | `rsa`, `ecdh-dh`, `ecdsa-eddsa-dsa`, `weak-cipher`, `weak-hash`, `ecb-mode`, `pqc-adoption` in Python, JavaScript, TypeScript and Go |
| `high` | A key or certificate parsed from its file (see [Keys and certificates](#keys-and-certificates)) | `classical-certificate`, `classical-public-key`, and `private-key-block` and `pqc-adoption` for parsed keys |
| `medium` | A specific text pattern | most `scan` rules |
| `low` | A heuristic (key-like literals, randomness near key material or in a function named for a secret, whole-file claims) | `hardcoded-key-or-nonce`, `hardcoded-key-bytes`, `weak-randomness`, `fake-pqc`, `cbc-ctr-without-mac` |
| `low` | An algorithm name in a string that the code around it does not use (see [Syntax trees](#syntax-trees)), in a value of a data file that no key names as cryptographic (see [Data files](#data-files)), or, for a weak hash, in a name that is not called (see [Security and non-security use](#security-and-non-security-use)) | any rule that names an algorithm, at `info` severity, in Python, JavaScript, TypeScript and Go, and in JSON, YAML and TOML files |

Confidence is shown next to severity in every report and **never changes the
severity**: `--fail-on` always uses the severity, so a low-confidence finding
at `high` still fails `--fail-on high`. Review low-confidence findings first
for false positives.

### Syntax trees

Python (`.py`, `.pyi`), JavaScript (`.js`, `.mjs`, `.cjs`, `.jsx`),
TypeScript (`.ts`, `.mts`, `.cts`, `.tsx`) and Go (`.go`) files are also parsed
into a syntax tree, and the two levels are combined per file:

- A call to a known cryptographic API is resolved through what the file
  imports and reported with confidence `high` and detection `ast`. It takes
  over the pattern findings of the same category on the lines of the call,
  and keeps the evidence and fingerprint of its line. Libraries:

  | Language | Libraries | Names resolved through |
  |---|---|---|
  | Python | `cryptography`, `pycryptodome` (`Crypto`), `pycryptodomex` (`Cryptodome`), `hashlib` | `import`, `from ... import`, aliases (`from hashlib import md5 as _md5`) |
  | JavaScript, TypeScript | `node:crypto`, WebCrypto (`crypto.subtle`), `jsonwebtoken`, `jose` | `import`, `require` (destructuring included), `import x = require()`, aliases (`const subtle = window.crypto.subtle`), and the forms compilers and bundlers write (`(0, crypto_1.createHash)(...)`, `__toESM(require("crypto"))`) |
  | Go | `crypto/rsa`, `crypto/ecdsa`, `crypto/ecdh`, `crypto/elliptic`, `crypto/ed25519`, `crypto/dsa`, `crypto/md5`, `crypto/sha1`, `crypto/des`, `crypto/rc4`, `crypto/mlkem`, and `golang.org/x/crypto` (`curve25519`, `ed25519`, `md4`, `blowfish`) | `import`, renamed imports (`stdrsa "crypto/rsa"`) |

- The literal arguments of the call fill `asset.parameter`:
  - key size: `RSA-2048`, `DSA-2048`, `DH-2048`;
  - curve: `P-256`, `P-384`, `P-521`, `secp256k1`; `Ed25519` or `Ed448`;
  - RSA padding: `OAEP with SHA-256`, `PSS`, `PKCS #1 v1.5`. In Python,
    PKCS #1 v1.5 counts as encryption or as a signature by the method it is
    passed to. In Go, the OAEP hash comes from its `New` function
    (`sha256.New()`).
  - the JOSE `alg` (`ES256` is ECDSA with `P-256 with SHA-256`; symmetric
    algorithms such as `HS256` are not in scope).

  Some arguments change the finding itself:
  - A mode argument of `MODE_ECB`, or an OpenSSL cipher name ending in `-ecb`,
    adds an `ecb-mode` finding.
  - The hash name given to `hashlib.new`, `createHash` or `subtle.digest`
    selects the hash.
  - A post-quantum algorithm (`generateKeyPairSync('ml-kem-768')`,
    `mlkem.GenerateKey768()`) is `pqc-adoption`.
  - `usedforsecurity=False` makes a weak hash a `non-security` use at info
    severity.
- A name is resolved only when an import bound it, or, for WebCrypto, when it
  is the global `crypto` and no local name shadows it. A local variable
  called `rsa` is not the library. The pattern finding on such a line stays,
  at its usual confidence.
- An algorithm, mode, randomness, TLS or post-quantum name inside a comment
  (or a Python docstring) is not a use and is not reported. Secrets are
  reported wherever they are.
  - In the other languages and in configuration files the comment markers
    say what a comment is: `//` and `/* */` (C, C++, Java, C#, Rust, Kotlin,
    Swift, PHP and the like), `#` (shell, Ruby, Perl, PHP, Dockerfile,
    `.conf`, `.ini`, `.properties`, Terraform), `--` (SQL, Lua),
    `<!-- -->` (XML), `;` first on the line (INI), and the documentation
    blocks of Perl (`=head1` to `=cut`) and Ruby (`=begin` to `=end`).
  - Where code and comment can be confused, the line stays code and is
    reported: a marker inside a string, a `#` in the middle of a word, a
    block comment that never closes. A block comment that opens after code
    and closes on a later line counts in C, C++ and Objective-C only.
  - In the same languages a string on one line that reads as a sentence is
    text as well: the message of an error or of a notice
    (`throw new IllegalArgumentException("MD5 is not accepted")`,
    `[Obsolete("... MD5 is kept for the old clients only")]`). So is a name
    that the code compares with a value and refuses on the next line
    (`if (algorithm.equals("MD5")) {` followed by a `throw`). A short value,
    a command line and code kept in a string are reported as before.
- The same name inside a **string** depends on what the string is:
  - **Text** is not a use and is not reported, like a comment: a sentence (a
    log message, a description, an error), a regular expression
    (`re.compile(...)`, `/.../`, `new RegExp(...)`, `regexp.MustCompile(...)`)
    and markup text (JSX).
  - **Code or configuration kept in a string** is reported as before: a
    command line (`"ssh-keygen -t rsa -b 4096"`), a directive
    (`"ssl_protocols TLSv1 TLSv1.1"`), a call (`"SELECT md5(password) ..."`).
    A string over several lines is read line by line; a short line that is
    the end of a sentence wrapped over lines is text with the rest of it.
  - **A short value** is a use when the code around it names it as a
    cryptographic parameter:
    - the function it is passed to (`set_ciphers(...)`, `jwt.decode(...)`);
    - its keyword or key (`algorithms=`, `"alg":`, `namedCurve:`), or another
      key of the same object;
    - the variable or constant it is assigned to or compared with
      (`KEX_ALGORITHMS = [...]`, `keyType === ...`, `case` of a `switch`);
    - the function that returns it, or the class it is an attribute of
      (`name = "3DES"` in `class TripleDES(BlockCipherAlgorithm)`);
    - a command-line tool or a flag next to it in a list
      (`["openssl", "genpkey", "-algorithm", "ED25519"]`);
    - an import (`require('.../ed25519')`).

    An identifier that a protocol or a library registers always counts,
    whatever is around it: JOSE and WebCrypto names (`RS256`, `RSA-OAEP`),
    OpenSSH names (`ssh-rsa`, `ecdh-sha2-nistp256`), TLS cipher suites,
    signature algorithm names (`sha256WithRSAEncryption`), cipher names
    (`des-ede3-cbc`, `DES/CBC/PKCS5Padding`) and named curves (`prime256v1`).
    A bare algorithm name (`X25519`, `MD5`) is not one.
  - **Any other short value** (a keyword in a list, a label) stays in the
    report as inventory: severity `info`, confidence `low`. A value is not
    followed to another statement, so look at these when the list feeds a
    cryptographic call somewhere else.
  - **Where a pattern needs two words**, a word for a cipher and the name of
    one, the string that holds the name decides. In
    `"weak_cipher": "The partner offered 3DES or RC4, which is refused."`
    the name is in a sentence, so the line is text, although `cipher` is in
    the key.
- Some files are left to the patterns alone, as are all other languages:
  - a file that does not parse;
  - a file larger than 2 MB;
  - minified code (a line longer than 2,000 bytes).

  A file is parsed only when it names one of these libraries or has a pattern
  finding a comment or a string could explain.

### Data files

JSON, YAML and TOML files hold settings (`ssl_protocols: TLSv1`) and text (a
description, a prompt, a question with its expected answer) in the same
syntax. The scan reads their structure, and the keys above a value say what
an algorithm, mode, randomness, TLS or post-quantum name in it is:

- **A comment** is not a use and is not reported.
- **A value whose own key names cryptography** is a setting and is reported
  as before, whatever it looks like: `ciphers`, `tls_min_version`,
  `kexAlgorithms`, `jwt_algorithm`. A key that says its value is text
  (`ssl_description`, `tls_notes`) does not count.
- **Any other value** is read as a [string in code](#syntax-trees) is:
  - a sentence or a regular expression is text, and is not reported;
  - a command line, a directive or an assignment is reported as before
    (`run: openssl genrsa ...`, `- SSL_PROTOCOLS=TLSv1`). Text over several
    lines is read line by line, so a script in a workflow or a server
    configuration in a `ConfigMap` keeps its findings, and the sentences
    and `#` comments around them do not give any;
  - a registered identifier (`RS256`, `ssh-rsa`, a TLS cipher suite) is
    reported as before.
- **A short value** is a use when:
  - a key above it, at any level, names cryptography (`tls: {min: TLSv1}`,
    a `[server.tls]` table);
  - it sits next to a tool or a flag in a list (`[ssh-keygen, -t, ecdsa]`);
  - another key of its record is a cryptographic parameter
    (`{name: ECDSA, curve: P-256}`);
  - its record names the setting (`name: SSL_PROTOCOLS` next to
    `value: TLSv1`, as in a container's `env` list).
- **Any other short value** (a keyword in a list, a tag, a title) stays in
  the report as inventory: severity `info`, confidence `low`.

A configuration or data file under a directory of translations (`locales/`,
`locale/`, `_locales/`, `i18n/`, `l10n/`, `translations/`) holds the texts
of an interface. Nothing in it is a setting: a name in a value or in a key
(`"checkout.card.md5": "Card fingerprint (MD5)"`) is not reported. Secrets
are still looked for there, and so are keys and certificates.

What stays as it was:

- **Keys.** A key that names an algorithm (`md5: ...`, `enable_3des: true`)
  is reported as before, outside a directory of translations.
- **Secrets**, wherever they are.
- **What does not parse.** A template (`{{ ... }}` in a YAML or JSON file)
  keeps its pattern findings in the part that does not parse; so does a file
  larger than 2 MB.
- **Other configuration formats** (`.env`, `.ini`, `.properties`, XML, HCL),
  which are read line by line.

### Keys and certificates

Keys and certificates are parsed, not matched as text.

- **Key and certificate files** (see [What is scanned](#what-is-scanned)) are
  read by the key parsers only:
  - PEM blocks: certificates, certificate requests, public keys
    (SubjectPublicKeyInfo, PKCS #1) and private keys (PKCS #8, PKCS #1,
    SEC 1, DSA, OpenSSH);
  - DER files: certificates, requests, public keys and PKCS #8 private keys;
  - JSON Web Keys and key sets;
  - OpenSSH public keys, one per line (`.pub`, `authorized_keys`).
- **In code and configuration**, PEM blocks are parsed too, wherever they
  sit: an indented YAML value, a string literal with `\n` escapes, the lines of
  a string concatenation. So are OpenSSH public key lines (cloud-init user
  data, provisioning scripts) and, in configuration files, JSON Web Keys.
  - A parsed private key takes over the `private-key-block` pattern finding
    on its line, with the same evidence and fingerprint.
  - Pattern findings on the base64 lines of a decoded block are dropped.

Each one is reported with confidence `high` and detection `parsed`:

| Found | Rule | Evidence |
|---|---|---|
| Certificate or request whose key or signature is RSA, elliptic-curve or DSA | `classical-certificate` | `X.509 certificate CN=example.com: key RSA-2048, signature RSA-SHA256, notAfter 2036-12-04 (after 2035, when NIST IR 8547 disallows it)` |
| RSA, elliptic-curve, DSA or Diffie-Hellman public key | `classical-public-key` | `public key EC P-256 (JWK, kid signing-2026)` |
| Private key | `private-key-block` | `private key RSA-2048 (PEM)`: the type only, never the content |
| ML-KEM, ML-DSA or SLH-DSA key or certificate | `pqc-adoption` | `public key ML-KEM-768 (PEM)` |

- `asset` gives the algorithm with its size or curve: `RSA` with `RSA-2048`,
  `ECDSA` with `P-256`, `EdDSA` with `Ed25519`.
  - A certificate's asset is its key, or its signature when only the
    signature is classical (an ML-DSA key signed with RSA).
  - A JSON Web Key declared for encryption (`use: enc`, an `RSA-OAEP` or
    `ECDH-ES` algorithm) is key establishment; other keys count as signature
    keys.
- **Certificate details.** A certificate or request finding also has a
  `certificate` object: `kind` (`certificate` or `request`), `format` (`PEM`
  or `DER`), and, when the file has them, `subject` and `issuer`
  (distinguished names, such as `O=Example, CN=example.com`),
  `serial_number`, `not_before`, `not_after` (UTC, RFC 3339) and
  `signature_algorithm`. SARIF gives the same object in the result's
  `properties`, and the CBOM gives each certificate as a `certificate`
  component (see [CBOM.md](CBOM.md)).
- **Deadlines.** A certificate valid past a NIST IR 8547 date says so in its
  evidence: after 2030 (deprecated) or after 2035 (disallowed). The date comes
  from the certificate, so the evidence and the fingerprint change when the
  certificate is renewed.
- **Nothing is verified or decrypted.**
  - An encrypted private key is reported as `encrypted private key`, with its
    algorithm when the format shows it (legacy PEM encryption, OpenSSH).
  - A private key block that does not decode (a header alone, a PGP key) is
    reported from its label at confidence `medium`, as the pattern rule does.
- **Not reported:** symmetric JSON Web Keys (`oct`), and keys of an algorithm
  not listed here.
- **Ignored files.** Key files that a `.gitignore` excludes are skipped like
  any other ignored file. A `*.pem` rule is common; `--no-gitignore` reads
  them.

### Server configuration

nginx, Apache httpd and HAProxy configuration, the OpenSSL configuration
file they inherit from (`openssl.cnf`), and OpenSSH configuration
(`sshd_config`, `ssh_config`) are read by a parser for each format, in any
configuration file (see [What is scanned](#what-is-scanned)):
blocks and their names, containers, sections, quoting, comments, line
continuations. The parsers read the directives that set protocol versions,
key-exchange groups and cipher strings, and say what each one leaves
enabled:

| Software | Directives |
|---|---|
| nginx | `ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve`, `ssl_conf_command` (and their `proxy_`, `grpc_`, `uwsgi_` forms) |
| Apache httpd | `SSLProtocol`, `SSLProxyProtocol`, `SSLCipherSuite`, `SSLProxyCipherSuite`, `SSLOpenSSLConfCmd` |
| OpenSSL (`openssl.cnf`) | `MinProtocol`, `MaxProtocol`, `Protocol`, `Groups`, `Curves`, `CipherString`, as `name = value` in a section such as the one `system_default` names |
| OpenSSH (`sshd_config`, `ssh_config`) | `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` (and `PubkeyAcceptedKeyTypes`), `HostbasedAcceptedAlgorithms`, `CASignatureAlgorithms`, `Ciphers`, in `Host` and `Match` blocks |
| HAProxy | `ssl-default-bind-*` and `ssl-default-server-*` (`options`, `ciphers`, `curves`), and the TLS options of `bind`, `server` and `default-server` lines (`ssl-min-ver`, `ssl-max-ver`, `force-*`, `no-*`, `ciphers`, `curves`) |

| The directive | Finding |
|---|---|
| Leaves SSL 3.0, TLS 1.0 or TLS 1.1 enabled | `tls-legacy-version` |
| Leaves TLS 1.3 disabled (a version list without it, a maximum below it, `no-tlsv13`) | `pqc-blocked-by-config`: the hybrid groups exist only in TLS 1.3 |
| Allows only classical key-exchange groups or methods | `ecdh-dh` and `pqc-blocked-by-config` |
| Allows a hybrid or post-quantum group or method (`X25519MLKEM768`, `mlkem768x25519-sha256`) | `pqc-adoption` |
| Turns on RC4, DES, 3DES or RC2 | `weak-cipher` |
| Stops a proxy from verifying the server behind it (`proxy_ssl_verify off`, `SSLProxyVerify none`, `SSLProxyCheckPeerName off`, HAProxy `server ... verify none`) | `tls-verification-disabled`, from a pattern |
| In any file, a setting that turns verification off by name (`verify_ssl: false`, `insecure_skip_verify: true`, `ssl.verification_mode: none`, `TrustServerCertificate=True`) | `tls-verification-disabled`, from a pattern |
| Lists classical signature algorithms for host or user keys (OpenSSH) | `ecdsa-eddsa-dsa` |

- **What each directive means.**
  - Apache's `all` is TLS 1.0 to 1.3; a version written without `+` or `-`
    replaces the set, as mod_ssl reads it.
  - HAProxy's minimum is TLS 1.2 unless `ssl-min-ver` lowers it.
  - OpenSSL commands are read the same way in every server: `Groups` and
    `Curves` (with the OpenSSL 3.5 `*`, `?`, `-` and `/` syntax),
    `MinProtocol`, `MaxProtocol`, `Protocol` (from `ALL` or `-ALL`),
    `CipherString`. In `openssl.cnf`, the `MinProtocol` and `MaxProtocol`
    of a section are read together.
  - A cipher entry that removes (`!RC4`, `-3DES`) or reorders (`+RC4`)
    turns nothing on.
  - In an OpenSSL configuration file, `Groups` and `Curves` count when the
    list names at least one group the [algorithm catalog](ALGORITHMS.md)
    knows: `Groups = admins:operators` in some other file is not a setting.
    A value that refers to another one (`$name`, `${section::name}`) is
    not read.
- **OpenSSH algorithm lists.** A list replaces the defaults of the
  installed OpenSSH, or changes them when it starts with `+`, `-` or `^`:

  | List | Meaning | Finding |
  |---|---|---|
  | `KexAlgorithms a,b` | Only these methods | `pqc-adoption` if one is hybrid; otherwise `ecdh-dh` and `pqc-blocked-by-config` |
  | `KexAlgorithms +a` or `^a` | Added to the defaults, or put first | `ecdh-dh` for a classical method (the defaults stay, so no `pqc-blocked-by-config`); `pqc-adoption` for a hybrid one |
  | `KexAlgorithms -a` | Removed from the defaults (wildcards allowed) | None, unless every hybrid method is removed: then `pqc-blocked-by-config` |
  | `HostKeyAlgorithms a,b`, `+a`, `^a` | Signature algorithms enabled | One `ecdsa-eddsa-dsa`, named after DSA or RSA when the list has them |
  | `HostKeyAlgorithms -a` | Removed | None |
  | `Ciphers ...` | As above | `weak-cipher` for `3des-cbc` and `arcfour` when enabled |

  The defaults are those of the installed version: since OpenSSH 9.0 they
  include a hybrid key exchange, which is why a list that only adds or
  reorders is not reported as ruling it out. On an older OpenSSH, check
  `ssh -Q kex`.
- **Takes over the patterns.** A parsed directive replaces the pattern
  findings of the same subject on its lines. `ssl_ciphers HIGH:!aNULL:!MD5`
  is not a use of MD5, and `SSLProtocol all -SSLv3` is TLS 1.0 even though
  it does not name it.
- **Comments.** In a file with a parsed directive, algorithm names on
  comment lines (`#`) are not reported; secrets still are.
- **Left to the patterns.** Values the file does not hold, such as template
  variables (`{{ protocols }}`, `${CIPHERS}`), and library defaults (no
  directive, `auto`, `DEFAULT`): what they enable depends on the build.
- **Each finding has a `config` object:**
  - `software` (`nginx`, `apache`, `haproxy`, `openssl`, `openssh`) and
    `directive`;
  - `scope`: the block the directive is in, such as `server example.com`,
    `VirtualHost *:443 (example.org)`, `frontend web`,
    `system_default_sect` or `Match User backup`;
  - `protocols` (the versions left enabled) or `groups` (key-exchange
    groups, or methods in OpenSSH) and `hybrid`. `hybrid` is absent when the
    list only adds to defaults the file does not show.

  The confidence is `high` and the detection `parsed`. A directive
  inherited from an enclosing block is reported once, where it is written.

### Settings by their key

In configuration files that have no parser of their own (`.properties`,
`.ini`, `.env`, HCL, XML) and in JSON, YAML and TOML, these settings are
read by the name of the key, with or without quotes around the value:

| The setting | Example | Finding |
|---|---|---|
| The lowest version of TLS is 1.0 or 1.1 | `min_tls_version = "1.0"`, `minimum_protocol_version = "TLSv1_2016"` | `tls-legacy-version` |
| A load-balancer policy named for TLS 1.0 or 1.1 | `ssl_policy = "ELBSecurityPolicy-TLS-1-0-2015-04"` | `tls-legacy-version` |
| A list of protocols with no TLS 1.3 | `ssl-protocols: "TLSv1.2"`, `server.ssl.enabled-protocols=TLSv1.1,TLSv1.2`, `tls_version = TLSv1.2`, `tls-protocols "TLSv1.2"`, `<SSLHostConfig protocols="TLSv1.2">` | `pqc-blocked-by-config` |
| The highest version of TLS is below 1.3 | `max_tls_version = "1.2"`, `sslVersionMax = TLSv1.2`, `maxVersion: VersionTLS12` | `pqc-blocked-by-config` |
| The groups pinned to a classical curve | `ssl-ecdh-curve: "prime256v1"`, `ssl_curve_list = P-256:P-384`, `ecdh_curves: [P-256, P-384]`, `curvePreferences: [CurveP256]` | `ecdh-dh` and `pqc-blocked-by-config` |
| The signature algorithm of a token | `jwt.signature-algorithm=RS256`, `algorithm: ES256` | `ecdsa-eddsa-dsa` |
| The kind of key to create | `algorithm = "RSA"`, `keyAlgorithm: rsa` | `rsa` |

A list of protocols that enables a legacy version and leaves TLS 1.3 out
gives both findings on its line. A value that is a reference
(`var.min_tls_version`, `${JWT_ALGORITHM}`, `{{ curves }}`) is not read,
and `auto` for the groups leaves the choice to the library.

A name that says no protocol (`max_version`, `curves`) counts only when its
value does: `maxVersion: VersionTLS12` is read, `max_version: 1.2` and
`curves = 12` are not.

### The same settings in code and on command lines

`pqc-blocked-by-config` also reads the calls, properties and options that
say the same two things. The finding is on the line of the setting.

| What is said | Read as |
|---|---|
| The groups of TLS, as a list written in the call | `setNamedGroups(new String[] {"secp256r1"})`, `-Djdk.tls.namedGroups=secp256r1`, `tls.DEFAULT_ECDH_CURVE = 'prime256v1'`, `ecdhCurve: 'prime256v1'`, `set_ecdh_curve("prime256v1")`, `SSL_CTX_set1_groups_list(ctx, "P-256")`, `CURLOPT_SSL_EC_CURVES`, `ctx.ecdh_curves = "P-256"`, `CurvePreferences: []tls.CurveID{tls.CurveP256}` |
| The key exchange methods of SSH | `KeyExchanges: []string{"curve25519-sha256"}`, `kex_algs=["curve25519-sha256"]`, a list of methods given to a name with `kex` in it |
| The highest version of TLS | `MaxVersion: tls.VersionTLS12`, `ctx.maximum_version = ssl.TLSVersion.TLSv1_2`, `ssl_maximum_version=`, `SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION)`, `tls.DEFAULT_MAX_VERSION = 'TLSv1.2'`, `maxVersion: 'TLSv1.2'`, `ctx.max_version = OpenSSL::SSL::TLS1_2_VERSION`, `CURL_SSLVERSION_MAX_TLSv1_2` |
| A list of protocols with no TLS 1.3 | `setEnabledProtocols(new String[] {"TLSv1.2"})`, `setProtocols(...)`, `-Djdk.tls.client.protocols=TLSv1.2`, `-Dhttps.protocols=TLSv1.2`, `SslProtocols = SslProtocols.Tls12`, `SecurityProtocol = SecurityProtocolType.Tls12` |
| One version only | `ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)`, `secureProtocol: 'TLSv1_2_method'`, `ctx.ssl_version = :TLSv1_2`, `SSLContext.getInstance("TLSv1.2")`, `SSL_CTX_new(TLSv1_2_client_method())`, `ssl::context::tlsv12`, `SSL_version => 'TLSv1_2'`, `wget --secure-protocol=TLSv1_2`, and the same with an older version |
| A list of versions with no TLS 1.3, in other libraries | `.tlsVersions(TlsVersion.TLS_1_2)`, `versions: [:"tlsv1.2"]`, `System.setProperty("jdk.tls.client.protocols", "TLSv1.2")`, `-SslProtocol Tls12` |
| TLS 1.3 turned off | `SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_3)`, `ctx.options \|= ssl.OP_NO_TLSv1_3`, `secureOptions: constants.SSL_OP_NO_TLSv1_3` |
| Command lines | `openssl s_server -groups P-256`, `-curves`, `-no_tls1_3`; `curl --curves prime256v1`, `curl --tls-max 1.2`; `node --tls-max-v1.2`; `ssh -o KexAlgorithms=curve25519-sha256` |
| The hybrid group turned off for the Go runtime | `GODEBUG=tlsmlkem=0`, `tlskyber=0` |

What is not a finding:

- a list with a hybrid group or method in it (`X25519MLKEM768`,
  `mlkem768x25519-sha256`), and `auto` for the groups;
- a lowest version (`minVersion`, `--tlsv1.2`, `CURL_SSLVERSION_TLSv1_2`),
  and the options that turn the old versions off;
- a list that is a variable (`setNamedGroups(groups)`, `kex_algs=kex`): the
  call says nothing about what the list holds, and a value is not followed
  to another statement;
- `ssh -o KexAlgorithms=+name`, which adds to the defaults;
- an option that is cleared (`SSL_CTX_clear_options`) or only tested, and
  the definition of the constant in a library.

A classical curve in a list of groups is also `ecdh-dh`, and it is not
`ecdsa-eddsa-dsa`: the curve of a key exchange signs nothing.

`openssl dhparam`, `keytool -keyalg RSA` and `--key-type rsa` in a script
are read in the same way.

A list of groups over several lines is read from the line that opens it:
Go's `CurvePreferences: []tls.CurveID{` and `KeyExchanges: []string{`, and
a block list in YAML (`curvePreferences:` or `ecdh_curves:` with one
`- name` on each of the next lines). Infrastructure described in a
programming language is not read.

### TLS versions and verification by their library

`tls-legacy-version` reports SSL 3, TLS 1.0 and TLS 1.1 where they are
enabled, and `tls-verification-disabled` reports a client that does not
verify the server. Besides the names of the versions (`TLSv1`, `SSLv3`) and
the settings of Python, Go, Java, Node.js and OpenSSL, they know:

| Library | `tls-legacy-version` | `tls-verification-disabled` |
| --- | --- | --- |
| .NET, PowerShell | `SslProtocols.Tls`, `SslProtocols.Tls11`, `SecurityProtocolType.Ssl3`, `[Net.SecurityProtocolType]::Tls`, `-SslProtocol Tls` | `ServerCertificateCustomValidationCallback = (...) => true`, `ServerCertificateValidationCallback = { $true }`, `-SkipCertificateCheck` |
| OkHttp | `TlsVersion.TLS_1_0`, `TlsVersion.TLS_1_1`, `TlsVersion.SSL_3_0` | |
| Swift | `tlsMinimumSupportedProtocolVersion = .TLSv10`, `tlsMinimumSupportedProtocol = .tlsProtocol1`, `sec_protocol_options_set_min_tls_protocol_version(..., .TLSv11)` | a verify block that completes with `true`; `URLCredential(trust:)` in a file where nothing evaluates the trust |
| Ruby | `OpenSSL::SSL::TLS1_VERSION`, `min_version: :TLS1_1` | `ssl: { verify: false }` |
| Erlang, Elixir | `versions: [:tlsv1, :"tlsv1.1"]` | `verify: :verify_none`, `{verify, verify_none}`, `hackney: [:insecure]` |
| Dart | | `onBadCertificate: (certificate) => true` |
| OpenSSL, libcurl, Boost.Asio | `TLSv1_1_client_method()`, `SSLv3_method()`, `secureProtocol: "TLSv1_method"`, `CURL_SSLVERSION_TLSv1_0`, `CURL_SSLVERSION_MAX_TLSv1_1`, `ssl::context::tlsv1_client`, `ssl::context::sslv3` | |
| The mail session of Java | | `mail.smtp.ssl.trust=*`, `mail.smtp.ssl.checkserveridentity=false` |
| Command lines | `curl --tlsv1.0`, `curl --tls-max 1.1`, `node --tls-min-v1.0` | |

A line that enables only versions below TLS 1.3 is reported by
`pqc-blocked-by-config` too: the hybrid groups exist in TLS 1.3 only.

Not reported:

- a version that the line compares with another value, which sets nothing:
  `if (negotiated == SslProtocols.Tls)`, `version === "TLSv1"`,
  `if version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):`. A loop
  over the names (`for name in ("TLSv1", "TLSv1.1"):`) is not a comparison;
- the old versions taken out: `SSL_OP_NO_TLSv1`, `ssl::context::no_tlsv1`,
  `SSLProtocol all -TLSv1`, `'SSLv23:!SSLv3:!TLSv1'`;
- the declaration of a method in the library that has it
  (`const SSL_METHOD *TLSv1_method(void);`);
- `URLCredential(trust:)` in a file that calls `SecTrustEvaluateWithError`
  or reads the certificates of the trust: the trust is looked at before it
  is accepted. Only the file is read, so a check in another file is not
  seen;
- a callback whose answer is on another line, and a callback that compares
  the certificate with a pin.

### Keys written in the source

`hardcoded-key-or-nonce` and `hardcoded-key-bytes` report a key, an IV, a
nonce, a salt or a seed whose value is in the file. The value is never
shown.

| Written as | Reported |
|---|---|
| Hexadecimal text of 32 digits or more | `KEY = "9f1c..."`, `bytes.fromhex("9f1c...")`, `Buffer.from("9f1c...", "hex")`, `hex!("9f1c...")` |
| A list of twelve bytes or more | `{0x9c, 0x41, ...}`, `[]byte{0x9c, ...}`, `byteArrayOf(0x9c.toByte(), ...)`, `{(byte) 0x9c, ...}`, `b"\x9c\x41..."` |
| Numbers in decimal, in what opens a list of bytes | `new byte[] {12, -87, ...}`, `bytes([12, 169, ...])`, `new Uint8Array([12, 169, ...])` |
| One byte repeated | `[0x42; 32]`, `bytes([0x00]) * 16`, `b"\x00" * 16` |
| A text of sixteen characters or more turned into bytes | `b"..."`, `[]byte("...")`, `"...".getBytes()`, `"...".toByteArray()`, `Encoding.UTF8.GetBytes("...")`, `Buffer.from("...")`, `unsigned char iv[16] = "..."` |
| A text in base64 that a decoder is given | `Base64.getDecoder().decode("...")`, `base64.b64decode("...")`, `base64.StdEncoding.DecodeString("...")`, `Convert.FromBase64String("...")`, `Data(base64Encoded: "...")` |
| A text of 16 to 128 characters that reads as generated | `NOTES_KEY = "Tq4Wm8Zx..."`, `aes-key: "Tq4Wm8Zx..."` |
| A salt as a text, of any length | `KDF_SALT = b"..."`, `salt = "..."` |

The name decides: it must have a word for key material (`key`, `iv`,
`nonce`, `secret`, `seed`, `salt`) as one of its words, in snake_case,
camelCase or PascalCase (`MASTER_KEY`, `fixedIv`, `SigningKey`). A name
that says something else is not reported: a public key
(`update_public_key`), a table (`key_table`), the key of a lookup
(`cache_key`), a fact about a key (`KEY_LENGTH`, `key_id`), the credential
of a service (`api_key`, which `hardcoded-secret` reports).

A text reads as generated when it has two digits or more, a fifth or more
of capitals and a fifth or more of small letters, and only the characters
of base64. A name in camelCase (`"userSessionStorageKeyV12"`) and a
sentence do not, and a text longer than 128 characters is the encoding of
something else (a public key, a certificate).

A value that goes on over the next lines is read whole, up to 64 lines,
and reported on the line where it starts: a list that a formatter wraps,
with one row or one byte on each line, a call with its argument on the
next line, a list whose brace is on a line of its own.

```c
static const uint8_t hmac_key[32] = {
    0x9c, 0x41, 0xe2, 0x07, 0x5b, 0xd8, 0x33, 0x6a,
    ...
};
```

#### In the call that takes it

Where a call takes a key, an IV, a nonce or a salt, the call says what the
value is, and no name is needed:

| Given to the call | Reported |
|---|---|
| A key, as a text or as a text for a decoder | `new SecretKeySpec("...".getBytes(), "AES")`, `aes.NewCipher([]byte("..."))`, `Aes256Gcm::new_from_slice(b"...")`, `Fernet(b"...")`, `AESGCM(b"...")`, `createCipheriv("aes-256-gcm", "...", iv)`, `new AesGcm(Convert.FromBase64String("..."))`, `new HMACSHA256(Encoding.ASCII.GetBytes("..."))`, `EVP_EncryptInit_ex(ctx, cipher, NULL, "...", iv)`, `hash_hmac('sha256', $body, '...')`, `OpenSSL::HMAC.hexdigest("SHA256", "...", body)`, `SymmetricKey(data: Data("...".utf8))`, `Key.fromUtf8('...')` |
| An IV or a nonce of zeros, or one written as a text | `new GCMParameterSpec(128, new byte[12])`, `new IvParameterSpec(new byte[16])`, `cipher.NewCBCEncrypter(block, make([]byte, 16))`, `gcm.Seal(nil, make([]byte, 12), note, nil)`, `Nonce::from_slice(&[0u8; 12])`, `Nonce::from_slice(b"...")`, `.encrypt(bytes(12), note, None)`, `modes.CBC(bytes(16))`, `AES.new(key, AES.MODE_CBC, iv=bytes(16))`, `createCipheriv("aes-256-cbc", key, Buffer.alloc(16))`, `aes.IV = new byte[16];`, `Nonce(data: Data(repeating: 0, count: 12))`, `IV.fromLength(12)` |
| A salt | `new PBEKeySpec(passphrase, "...".getBytes(), ...)`, `scryptSync(passphrase, "...", 32)`, `hashlib.pbkdf2_hmac("sha256", passphrase, b"...", ...)`, `new Rfc2898DeriveBytes(passphrase, Encoding.ASCII.GetBytes("..."), ...)`, `hash_pbkdf2('sha256', $passphrase, '...', ...)`, `pbkdf2.Key(passphrase, []byte("..."), ...)` |

A buffer that the language fills with zeros is judged by its first use. A
buffer named for an IV or a nonce (`nonce := make([]byte, 12)`,
`byte[] iv = new byte[16];`, `unsigned char iv[12] = {0};`,
`const iv = Buffer.alloc(12);`) is reported, on the line that declares it,
when the first line that names it again gives it to a cipher
(`gcm.Seal(nil, nonce, note, nil)`, `new IvParameterSpec(iv)`,
`EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv)`). When that line is
anything else, the buffer is not reported: a generator that fills it
(`rand.Read(nonce)`, `RANDOM.nextBytes(nonce)`), a counter written into it,
a copy. The first use is looked for in the 80 lines after the declaration
and inside its block.

Not reported:

- a buffer that the generator fills: `new byte[32]`, `make([]byte, 12)`,
  `[0u8; 16]`, `os.urandom(32)`;
- a key, a nonce or a salt that the call is given as a value
  (`new SecretKeySpec(storeKey, "AES")`, `Fernet(os.environ["..."])`,
  `scryptSync(passphrase, salt, 32)`), and a text that a decoder reads
  from somewhere else (`b64decode(os.environ["..."])`);
- an IV of zeros in a function that computes a MAC with a block cipher
  (`CMAC_Init`, `cbc_mac`): the IV of zeros is part of its definition;
- a public key, by a word of the name or before a hyphen in it
  (`ssh-public-keys: "..."`);
- a list of numbers that nothing says are bytes (`keyCodes = [37, 38, ...]`);
- a text with `:`, `%`, `{` or `/` in it, which is the name of an entry or a
  format rather than a key (`b"users:%d:profile"`);
- in a test, the severity is low (see [Test paths](#test-paths)).

Known-answer vectors of a cryptographic library are keys written in its
source, and they are reported: suppress the file or the line when that is
what they are.

A list of groups is read over several lines in the same way:
`CurvePreferences: []tls.CurveID{` with a hybrid group on one of the next
lines is not `pqc-blocked-by-config`.

### Secrets

`hardcoded-secret` and `secret-in-config` report a password, a token or an
API key written in a file. The value is never shown.

| Where | Reported |
|---|---|
| An assignment with a quoted value | `API_KEY = "..."`, `password: '...'`, `"token": "..."` |
| A default value | `os.environ.get("JWT_SECRET", "...")`, `process.env.JWT_SECRET \|\| "..."`, `env::var("JWT_SECRET").unwrap_or_else(\|_\| "...".into())`, `${JWT_SECRET:-...}` |
| A value with no quotes, in a configuration file | `spring.datasource.password=...`, `api_key = ...`, `DB_PASSWORD: ...` |
| A password inside a URL | `postgres://app:...@db:5432/app` |
| An array of settings, a constant, the entry of a table | `'password' => '...'`, `:password => "..."`, `define('DB_PASSWORD', '...')`, `app.config["SECRET_KEY"] = "..."` |
| A password under a shorter name | `DB_PASS = "..."`, `'smtp_pass' => '...'`, `"Pass": "..."`, `PGPASSWORD=...` |
| A shell or a container file, with no quotes | `ENV DB_PASSWORD=...`, `ARG REPORT_TOKEN=...`, `export API_TOKEN=...` |
| A connection string | `Server=db;User Id=app;Password=...`, `?user=app&password=...`, `"host=db user=app password=..."`, `app:...@tcp(db:3306)/orders` |
| A command line | `mysqldump -p...`, `sshpass -p ...`, `--password ...`, `curl -u user:...` |
| The credentials of a request | `Authorization: "Bearer ..."`, `-H "Authorization: Basic ..."`, a JSON Web Token anywhere |
| A literal where a function takes the secret | `jwt.sign(claims, "...")`, `jwt.encode(claims, "...")`, `SignedString([]byte("..."))`, `.signWith(alg, "...")`, `createHmac("sha256", "...")`, `hmac.new(b"...")` |
| A literal where a function takes the password | `setPassword("...")`, `smtp.login(user, "...")`, `auth=(user, "...")`, `Credentials.basic(user, "...")` |
| An element, in a configuration file | `<password>...</password>` |
| A name on one line and its value on another, in a configuration file | `- name: DB_PASSWORD` with `value: ...` on the next line; `variable "db_password" {` with `default = "..."` inside. Reported at the name |

A default value is a secret that works wherever the variable is not set,
so it is reported like any other. The name decides: it must end in a word
for a secret (`JWT_SECRET`, `db.password`, `apiKey`), which `PASSWORD_FILE`,
`token_ttl_seconds`, `MAX_TOKENS` and `cache_key` do not.

Not reported:

- a reference: `${DB_PASSWORD}`, `var.db_password`, `ENC(...)`,
  `vault:...`, a path;
- a placeholder or a note that there is none: `<your token>`, `changeme`,
  `not-needed`, `NOT_AVAILABLE`;
- in a URL, a word for the password (`user:password@`), the user name
  again (`guest:guest@`) and a host reserved for documentation
  (`example.com`, `.invalid`, `.test`).

With no quotes there is less to tell a secret from a name, so the rule
asks for more: a password must have a digit in it (`password: Passwort`
is taken for a text), and a token or a key must look generated
(`secretKey: admin-password` is the name of an entry). A password in a URL
must have a digit too. A secret made only of letters is missed in these
two places.

The same holds wherever no name says what the value is, or the name says
little:

- a password in a connection string, on a command line or given to a
  function has eight characters or more when it has no quotes, and a digit
  in every case (`--password PASSWORD` and `setPassword("changeit")` are
  not reported);
- `pass` is a password alone (`"Pass"`) or after what it is of
  (`smtp_pass`, `DB_PASS`), not after another word (`first_pass`,
  `render_pass`), and its value has a digit and is not an address;
- the key of a MAC has a digit: a key made of words can be a public label
  of a derivation (`hmac.new(b"session-keys", master)`);
- a `Bearer` token looks generated; `Basic` credentials are decoded and
  judged as the user and the password of a URL, so the `username:password`
  of a guide is not reported;
- the header is in a text of the program, with a quote before the name of
  the header or before its value. A header with no quotes is a message
  shown in a comment or a text.

What signs a token is reported whatever it looks like:
`jwt.sign(claims, "secret")` signs every token with a word that anyone
can try. It is read as the argument after the claims.

A name that is the last part of a path is not the name of a secret
(`"dialogs/export/token": "text/export.html#id"`).

### Encryption with no authentication

`cbc-ctr-without-mac` reports CBC or CTR mode, of any block cipher, when
nothing authenticates what is encrypted. It looks where the mode is used:

- in a file with no MAC and no AEAD at all, the file is reported;
- in a file that has one, the function that uses the mode is reported, by
  name, when the MAC or the AEAD is in neither that function, a function
  that calls it nor a function it calls. A GCM cipher or an HMAC of a
  request elsewhere in the file says nothing about the function that
  encrypts with CBC.

A key derivation is not a MAC (`pbkdf2_hmac`, `PBKDF2WithHmacSHA256`,
HKDF), and a comment that names a mode is not a use. The functions come
from the layout of the code; a use outside any function is judged by the
whole file. The MAC may also live in another file, which the rule cannot
see: the confidence is `low` and the finding asks to confirm.

### Generators that are not cryptographic

`weak-randomness` reports a general-purpose generator where a secret is
made. It looks in two places:

- a line that names the secret before the generator: a key, a token, a
  password, a nonce, a salt, a seed, an OTP or an IV;
- a function whose name says it makes one (`reset_code`, `newSessionId`,
  `InviteCode`, `generate_password`), on any line of its body. A function
  that is one expression on the line of its header counts too
  (`fun inviteCode(): String = ...`, `string ResetCode() => ...;`).

The generators it knows, besides `random.*` of Python, `Math.random`,
`rand()`, `rand.Intn` of Go, `new Random()` and `SHA1PRNG`:

| Language | Generator |
| --- | --- |
| Java, Kotlin, Scala | `ThreadLocalRandom`, `SplittableRandom`, `RandomStringUtils`, `Random.nextInt(...)`, `Random.alphanumeric`, `Random(42)` |
| C# | `Random.Shared` |
| Dart | `Random()` |
| Ruby | `rand(n)`, `Random.rand`, `Random.new.rand` |
| PHP | `rand(a, b)`, `mt_rand`, `str_shuffle`, `uniqid`, `lcg_value`, `array_rand` |
| Rust | `SmallRng`, `fastrand::`, a generator seeded with a number (`StdRng::seed_from_u64`) |
| Swift, C | `drand48`, `lrand48`, `mrand48`, `srand48` |

Not reported: the secure generator of each language (`SecureRandom`,
`RandomNumberGenerator`, `random_bytes`, `Random.secure()`, `OsRng`); the
general-purpose generator in a function that makes nothing secret (a delay
before a retry, the pick of one item of a list); and the seed of a
generator that is named (`SeedableRng`,
`let mut seed = SmallRng::seed_from_u64(7)`), which says how the generator
starts and not what is drawn from it.

### ECB written by hand

`ecb-mode` reports the mode by its name (`AES.MODE_ECB`, `"AES/ECB/..."`,
`aes-256-ecb`, `CipherMode.ECB`, `EncryptEcb`, `kCCOptionECBMode`) and a
Java transformation with the cipher alone, whose mode is ECB. In Rust and
Go it also reports the mode written by hand, a block cipher called on each
block of a message:

- Rust: `cipher.encrypt_block(block)` on the block that a `for` loop
  draws, and `cipher.encrypt_blocks(blocks)`;
- Go, which has no ECB mode: `block.Encrypt(dst[i:], src[i:])`, from a
  place of one slice to the same place of another, and
  `block.Encrypt(dst, src[:size])` followed by the two slices moving on
  (`src = src[size:]`, `dst = dst[size:]`).

One block given to the cipher outside a loop is not reported, and neither
is a call with an XOR in the lines of its block: that is a chained mode, a
counter mode or a MAC written by hand, and not ECB.

### Public-key algorithms by their library

`rsa`, `ecdh-dh` and `ecdsa-eddsa-dsa` report the classic public-key
algorithms where a library names them. Besides the names of the algorithms
and the calls of Python, Go, Java, Node.js, Rust and OpenSSL, they know:

| Library | `rsa` | `ecdh-dh` | `ecdsa-eddsa-dsa` |
| --- | --- | --- | --- |
| .NET | `RSAEncryptionPadding` | | `DSA.Create`, `DSACng`, `RSASignaturePadding` |
| CryptoKit and the Security framework (Swift) | `kSecAttrKeyTypeRSA`, `.rsaEncryptionOAEPSHA256` | `P256.KeyAgreement`, `sharedSecretFromKeyAgreement`, `.ecdhKeyExchangeStandard` | `P256.Signing`, `Curve25519.Signing`, `kSecAttrKeyTypeECSECPrimeRandom`, `.ecdsaSignatureMessageX962SHA256`, `.rsaSignatureMessagePSSSHA256` |
| Ruby, PHP, Node.js | `public_encrypt(`, `openssl_public_encrypt(`, `publicEncrypt(`, `OPENSSL_PKCS1_OAEP_PADDING` | `OpenSSL::PKey::DH`, `dh_compute_key(`, `OPENSSL_KEYTYPE_DH` | `OPENSSL_KEYTYPE_EC`, `OPENSSL_KEYTYPE_DSA` |
| libsodium, in any binding | | `crypto_box...(`, `crypto_kx...(`, `crypto_scalarmult...(` | `crypto_sign...(` |
| OpenSSL (C) | `RSA_PKCS1_OAEP_PADDING` | `DH_compute_key(` | `EVP_EC_gen`, `EVP_PKEY_EC`, `ECDSA_sign`, `EC_KEY_new_by_curve_name` |
| Dart, Java | `RSAKeyGenerator`, `RSAKeyPairGenerator`, `RSAEngine` | | `"RSASSA-PSS"` |
| Rust | | `ECDH_P256`, `ECDH_P384` | |
| Python, by the syntax tree | `paramiko.RSAKey.generate` | `nacl.public.PrivateKey`, `Box`, `SealedBox` | `nacl.signing.SigningKey`, `VerifyKey`, `paramiko.ECDSAKey.generate` |
| Go, by the syntax tree | | `nacl/box` | `nacl/sign` |

In Rust, a type imported from a crate of one algorithm
(`use ed25519_dalek::SigningKey;`, `use x25519_dalek::EphemeralSecret;`,
`use p256::ecdsa::SigningKey;`, `use p256::ecdh::EphemeralSecret;`) is
reported where a key is made from it (`SigningKey::generate(&mut OsRng)`),
besides the line of the import. The import has to be on one line.

`pqc-adoption` also lists a provider that is asked for a family alone:
`KEM.getInstance("ML-KEM")`.

Not reported:

- the declaration of a function or of a constant of a C API, in the library
  itself or in a binding to it: `pub fn ECDH_compute_key(`,
  `def crypto_box_keypair(`, `pub const EVP_PKEY_EC: i32 = 408;`, a macro of
  that name, and a prototype (`int ECDSA_sign(int type, ...`);
- `crypto_secretbox`, which has one shared key and no key agreement;
- `Curve25519.Signing` as a key agreement: it is a signature;
- the `ECB` in the transformation of a public-key cipher
  (`"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"`), which has no mode of
  operation: `ecb-mode` leaves the line to `rsa`.

In the languages with a syntax tree, a registered name kept under a name
that says it is refused (`REFUSED = new Set(["RSA-OAEP"])`,
`forbidden_algorithms`, `denylist`, `blocked`, `unsupported`) is inventory
at `info`, not a problem.

### Classification fields

Each finding is classified from the rule catalog ([RULES.md](RULES.md) lists
the values per rule). When the text a rule matched names an algorithm in the
[algorithm catalog](ALGORITHMS.md), such as `ES256`, `sha1`, `DESede` or
`TLSv1.1`, the finding takes that algorithm's name, parameter, statuses and
deadline instead; for `tls`, the negotiated group is looked up the same way:

| Field | Meaning |
|---|---|
| `family` | Rule family, `domain.topic`: `pqc.key-establishment`, `pqc.signature`, `pqc.certificate`, `pqc.public-key`, `pqc.adoption`, `pqc.claim`, `secret.private-key`, `secret.credential`, `secret.key-material`, `hygiene.cipher`, `hygiene.mode`, `hygiene.hash`, `hygiene.random`, `transport.verification`, `transport.version`, `transport.certificate`, `transport.reachability`. Rule ids do not change. |
| `detection` | `pattern` (source text), `ast` (syntax tree, see [Syntax trees](#syntax-trees)), `parsed` (key, certificate or server configuration, see [Keys and certificates](#keys-and-certificates) and [Server configuration](#server-configuration)) or `network` (TLS handshake). |
| `context` | `production`, `test`, `vendor`, `generated`, `docs` or `example` (see [Contexts](#contexts)); `scan` findings only. |
| `asset` | `primitive` (`key-establishment`, `signature`, `cipher`, `cipher-mode`, `hash`, `random`, `protocol`, `certificate`, `private-key`, `credential`, `key-material`) and, when known, `algorithm` (the catalog's canonical name, such as `ECDSA` for `ES256`) and `parameter` (such as `P-256 with SHA-256`). For `tls`, the algorithm is the negotiated group or the certificate key. |
| `quantum_status` | `vulnerable` (Shor), `weakened` (Grover), `safe`, `hybrid` or `unknown`. Omitted when it does not apply or varies within the rule. |
| `classical_status` | `acceptable`, `deprecated`, `broken` or `unknown`. Omitted when it depends on parameters a pattern cannot see, such as key size. |
| `replacement` | Short recommended replacement, for cryptographic assets. |
| `deadline` | `deprecated_after`, `disallowed_after` (years) and `source`, for quantum-vulnerable public-key cryptography (NIST IR 8547: after 2030 and after 2035). |
| `fingerprint` | Stable identity of the finding across runs, 32 hex characters (see below). |
| `usage` | `security`, `non-security` or `unknown`, for weak hashes (`weak-hash`): see [Security and non-security use](#security-and-non-security-use). Omitted for other rules. |
| `certificate` | Names and validity of a certificate or request read from a file (see [Keys and certificates](#keys-and-certificates)). Omitted for other findings. |
| `config` | The server configuration directive behind the finding: software, directive, scope, and the protocols or groups it leaves enabled (see [Server configuration](#server-configuration)). Omitted for other findings. |

### Security and non-security use

MD5 and SHA-1 are often used where they protect nothing: checksums, ETags,
cache keys, deduplication. For `weak-hash`, the words on the line decide:

1. `usedforsecurity=False` (or `usedForSecurity: false`): `non-security`, as
   the code declares;
2. a word for a secret or a proof (`password`, `token`, `secret`,
   `signature`, `sign`, `auth`, `credential`, `session`, `salt`, `nonce`,
   `csrf`, `cert` and variants): `security`, even if a non-security word is
   also there;
3. a non-security word, a checksum command (`md5sum`, `sha1sum`, `shasum`,
   `cksum`), a word that says the hash names something (`id`, `uuid`,
   `slug`), or the name of something a store keeps (`object_name`,
   `blob_name`, `chunk_id`, `content_address`, `asset_digest`,
   `object_key`): `non-security`. The non-security words say:
   - a checksum or a validator: `checksum`, `etag`, `fingerprint`,
     `content_hash`, `Content-MD5`, the digest of a file (`md5_file`,
     `FileMd5`, `Digest::SHA1.file`);
   - a cache or a remembered result: `cache`, `memo`;
   - a copy or a change: `dedup`, `duplicate`, `changed`, `modified`,
     `revision`;
   - a place among several: `shard`, `bucket`, `partition`, `slot`;
   - a name: `avatar`, `filename`, `tempname`, `lock_name`;
4. a word for a check (`verify`, `verification`): `security`. It comes
   after the non-security words because a checksum is checked too:
   `verify_checksum(md5(body), expected)` is a `non-security` use;
5. a digest cut to 16 characters or fewer (`.hexdigest()[:12]`,
   `.digest('hex').slice(0, 12)`) or reduced to a bucket
   (`int(..., 16) % 10`): `non-security`, because what is left identifies or
   distributes and protects nothing;
6. otherwise `unknown`.

When the line says nothing, the name of the function it is in can: a hash
computed in `cache_key()`, `etag_for()`, `fileChecksum()`, `fingerprint()`,
`has_changed()`, `avatar_url()` or `blob_name()` is a `non-security` use.
The name of a stored thing takes two words, what is kept and what it is
found by: `display_name()` and `get_user_id()` say nothing about the hash.
A function name never makes a use a `security` one, and never undoes a
security word on the line. It does undo the weakest reading, the digest cut
short: in a function that makes a credential (`session_token()`,
`reset_code()`, `invite_code()`, `activation_key()`) a short digest stays
`unknown`.

When neither the line nor the function says anything, the name of the file
can: `cache.py`, `Checksums.java`, `etag.go`, `image_cache.rb`. It counts
only where the name of the function says nothing of its own (`get`,
`md5Hex`, `path_for`, or no function at all). A hash in `link_code()` of
`cache_store.rb` stays `unknown`, and so does every hash of
`session_cache.py`.

- In Python, JavaScript, TypeScript and Go the syntax tree gives the function
  of a call it resolves.
- Everywhere else (Rust, Java, C, C++, C#, Kotlin, Swift, PHP, Ruby, Perl,
  shell, and the lines the tree does not resolve) the layout of the code
  does: the nearest line above that is indented less and reads as the header
  of a function. Code that is not indented gives no name, and the use stays
  `unknown`.
- In an INI file the section plays the part of the function: `algorithm =
  md5` under `[checksums]` is a `non-security` use.

Identifiers are split at `_`, `-`, `.` and camelCase, so `fileChecksum`
contains `checksum` but `assignee` does not contain `sign`. A `non-security`
finding is reported at **info** severity, so it never fails `--fail-on`; it
stays in the inventory. HMAC (with any hash), Git object ids and digest values
written down (`"sha1": "5178..."`) are not reported at all.

In the same four languages, `md5` and `sha1` are also everyday names of
fields, arguments and variables that hold a digest. A match in such a name
is not the computation: `upload(body, md5=digest)`, `row.sha1 == expected`,
`MD5 = 2` in an enumeration. These are reported as inventory, at **info**
severity and `low` confidence. A name is still a use when it is called
(`md5(data)`, `self.sha1.update(b)`), imported in the file (so
`derive(md5, salt, password)` after `from hashlib import md5` counts), the
object of an access (`md5.digest_size`), or a member of something
cryptographic (`hashlib.sha1`, `hashes.SHA1`).

### Cryptographic inventory

Every algorithm a finding names is also an asset. `report.md` lists them in a
**Cryptographic inventory** table, and `summary.inventory` in `findings.json`
has one entry per algorithm and primitive, with its quantum status, the
parameters seen, the number of findings and the number of files
(`locations`). Post-quantum (`safe`) and hybrid algorithms come first: ML-KEM,
ML-DSA, SLH-DSA, FN-DSA (Falcon), HQC and the hybrid groups
(`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`,
`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) are reported by
`pqc-adoption` at info severity, as assets, not problems. A hybrid keeps its
own name and is never read as its classical component: a line that names a
hybrid group does not also produce a classical key-establishment finding.
`summary.by_quantum_status` counts findings per status. Findings without a
known algorithm (secrets, private-key files) are not in the inventory.

FN-DSA and HQC are selected by NIST but their standards (FIPS 206 and FIPS
207) were not final when the catalog was last reviewed; the
[algorithm reference](ALGORITHMS.md) says so.

### Policy profiles

`scan` and `cert` take `--policy PROFILE[,PROFILE]` with `nist-ir-8547` and
`cnsa-2.0`, and `--policy-date YYYY-MM-DD` to evaluate as of a day other than
today. The profiles are built in; a policy file of your own is not supported.
A finding that names an algorithm a profile has dates for gets
`policy: [{ "profile", "status", "date", "source" }]` in the JSON;
`summary.policy` has one entry per profile with the counts of allowed,
deprecated, disallowed and not evaluated findings, the sources and the day
each was read. The Markdown report adds a section that says, for example,
"RSA does not meet profile cnsa-2.0 as of 2031-12-31 according to NSA CNSA 2.0
FAQ". `status` is `allowed` until the profile's deprecation date, `deprecated`
until its disallowance date, then `disallowed`; `date` is the date that
decides it. `report` keeps the results that each file recorded and does not
evaluate anything again.

A result is what an official document sets for an algorithm on a date. It is
not a certification, a conformance claim or an audit, and it does not change
the severity, the exit code or `--fail-on`. The dates live in
`catalog/policy.toml`, with the document and the day it was read; they are
listed in [POLICY.md](POLICY.md).

`cnsa-2.0` looks at the parameter set: ML-KEM-768 is outside the suite and
ML-KEM-1024 is in it. A finding that says only "ML-KEM" is counted as not
evaluated, never as allowed. So are the algorithms of the suite, which have no
end date, and a hash with a non-security use, such as a checksum.

### Fingerprints

A fingerprint identifies the same finding from one run to the next, for
baselines and comparisons. For `scan` it is computed from the rule id, the
file path, the flagged text with all whitespace removed, and which occurrence
of that text it is in the file (counted from the top); for `tls`, from the
rule id, host and port. **The line number is not used**: moving code within a
file, re-indenting it or editing other lines keeps the fingerprint. Editing
the flagged text, renaming the file or adding an identical line above it gives
a new one. The value is the first 16 bytes of a SHA-256 digest (aws-lc-rs),
in hex. The scheme is versioned in the source (`fingerprint::SCHEME_VERSION`,
currently 1); a change would be announced in the changelog.

## Language

Reports and terminal messages are available in English (default) and Brazilian
Portuguese. The language is chosen by `--lang en|pt`; without it, by the first
non-empty of `LC_ALL`, `LC_MESSAGES` and `LANG` (any `pt*` locale selects
Portuguese); otherwise English. JSON and CSV are language-independent: rule
titles and remediations in JSON are always in English.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success. No finding at or above `--fail-on` (in production code, for `scan`), or `--fail-on` not given. |
| `1` | At least one finding at or above the `--fail-on` level (in production code, for `scan`, unless `--fail-on-all-contexts`). |
| `2` | Execution failure: missing or unreadable root, ignore file, host list, `--ca` or `cert` file (or one larger than 2 MB); reports could not be written; no TLS or SSH endpoint could be reached (the reports are still written); no key or certificate in the files given to `cert`; or, for `report`, a directory that is missing, has no `scan`, `tls` or `cert` JSON, or holds an invalid one. |
| `3` | Invalid arguments: unknown flag, subcommand or value, a malformed target, `svg` with `scan` or `cert`, `sarif` or `cbom` with `tls`, `sarif` or `svg` with `ssh`, `csv`, `sarif` or `svg` with `report`, `tls`, `ssh` or `cert` without a target, a directory given to `cert`, or `-` given twice. |

A run that both fails to execute and meets `--fail-on` exits with `2`: an
incomplete run must never look like a clean policy result. `--help` and
`--version` exit with `0`.

## Continuous integration

Run `scan` on every change and keep the reports as build artifacts. On an
existing code base, commit a [baseline](#baselines) and run with
`--baseline pqc-baseline.json --fail-on high`, so only new findings fail the
build; keep reviewed exceptions in `.pqcignore` or as
[inline suppressions](#suppressing-a-finding-in-code).

**GitHub Actions**

The repository is also a GitHub Action. It installs the prebuilt release that
matches the action's ref, checks the archive against the release's
`SHA256SUMS`, runs `scan`, uploads `findings.sarif` to code scanning and adds
the Markdown report to the job summary:

```yaml
name: post-quantum readiness
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # findings in code scanning
jobs:
  scoras-pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: scoras-labs/scoras-pqc@v0.3.1
        with:
          fail-on: high
      - name: Keep the report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: pqc-report
          path: scoras-pqc-report/
```

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory to scan. |
| `version` | the action's own | Release to install, such as `0.2.0`, or `latest`. |
| `fail-on` | none | `high`, `medium` or `low`: fail the job when a finding at or above it remains in production code. Without it, findings never fail the job. |
| `baseline` | none | [Baseline](#baselines) file: only findings it does not accept are reported and count for `fail-on`. |
| `format` | `md,json,sarif` | Report formats, as in `--format`. |
| `output-dir` | `scoras-pqc-report` | Directory where the reports are written. |
| `args` | none | Extra `scan` arguments separated by spaces, such as `--cbom-spec 1.7 --lang pt`. |
| `upload-sarif` | `true` | Upload `findings.sarif` to code scanning. A failed upload is a warning, not a failed job. |
| `sarif-category` | `scoras-pqc` | Code scanning category of the upload. |
| `job-summary` | `true` | Add `report.md` to the job summary. |
| `verify-provenance` | `false` | Also verify the archive's build provenance with `gh attestation verify`. Releases built while the repository was private (0.2.0 and earlier) have none. |

Outputs: `version` (the version that ran), `exit-code` (see
[Exit codes](#exit-codes)), `report-dir` and `sarif-file`.

- The action needs a network connection to download the release from GitHub.
  The scan itself runs offline and never modifies the checked-out files.
- Linux, macOS (x64 and Arm64) and Windows runners are
  supported; any shell the job uses is fine, the action runs its steps in bash.
- Pinned by commit SHA (`uses: scoras-labs/scoras-pqc@<sha>`), the action
  installs the release whose version is in `Cargo.toml` at that commit.
- The SARIF upload needs `security-events: write` and code scanning available
  for the repository. Pull requests from forks get a read-only token, so their
  upload fails with a warning; set `upload-sarif: false` where it cannot work.

Ready-to-copy files for GitHub Actions without the action, GitLab CI, Azure
Pipelines and pre-commit are in [`examples/ci/`](../examples/ci/); to save
build time there, download a prebuilt release binary instead of compiling (see
[INSTALL.md](INSTALL.md)).

**Scheduled TLS checks**: run `tls --hosts endpoints.csv --fail-on high` on a
schedule (for example nightly) from a runner that can reach your endpoints, and
publish `readiness.svg` to track adoption over time.

## SARIF for code scanning

`scan --format sarif` writes `findings.sarif`, a SARIF 2.1.0 log that code
scanning platforms import. In GitHub Actions, upload it after the scan (the
job needs `security-events: write`):

```yaml
      - name: Scan
        run: scoras-pqc scan --root . --out pqc-report --format md,json,sarif --fail-on high
      - name: Upload to code scanning
        if: always() && hashFiles('pqc-report/findings.sarif') != ''
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: pqc-report/findings.sarif
          category: scoras-pqc
```

What the log contains:

- **Rules**: every `scan` rule, with its title, a description (quantum and
  classical status, replacement), the remediation and references as help, and
  a link to its section in [RULES.md](RULES.md). `defaultConfiguration.level`
  and `security-severity` follow the rule's severity: high is `error` and 8.0,
  medium `warning` and 5.5, low `note` and 3.0. Informational rules
  (post-quantum signals) are `note`, without `security-severity` or the
  `security` tag. CWE tags use the `external/cwe/cwe-N` form.
- **Results**: one per reported finding, with the finding's own severity as
  `level`, its title and redacted evidence as the message, and the
  fingerprint in `partialFingerprints` (`scorasPqcFingerprint/v1`). Context,
  confidence, quantum and classical status, usage and replacement are in
  `properties`.
- **Paths** are relative to the repository root (`%SRCROOT%`): a scan of
  `services/api` inside a repository reports `services/api/src/app.py`.
  Outside a repository they are relative to the scan root.
- A finding without a line (a whole-file rule such as `fake-pqc`) points at
  line 1 and has `"whole_file": true` in `properties`.
- Findings left out by the ignore file, inline suppressions or a baseline are
  not in the log, as in `findings.json`. With `--baseline`, every result has
  `"baselineState": "new"`.
- The disclaimer is in `runs[0].properties.disclaimer`.

The test suite validates the log against the official SARIF 2.1.0 schema.

## Reading the JSON

`findings.json` (abridged):

```json
{
  "schema_version": 1,
  "kind": "scan",
  "tool": { "name": "Scoras PQC", "version": "0.3.1", "vendor": "Scoras Digital", "url": "https://github.com/scoras-labs/scoras-pqc" },
  "generated_at": "2026-12-05T21:30:00Z",
  "root": ".",
  "summary": {
    "files_scanned": 412, "files_skipped": 3, "files_ignored": 12,
    "findings": 27, "findings_suppressed": 4,
    "by_severity": { "high": 9, "medium": 14, "low": 1, "info": 3 },
    "by_context": { "docs": 0, "example": 2, "generated": 0, "production": 24, "test": 1, "vendor": 0 },
    "findings_suppressed_in_code": 0,
    "by_quantum_status": { "hybrid": 1, "safe": 1, "unknown": 0, "vulnerable": 12, "weakened": 6 },
    "inventory": [
      { "algorithm": "ML-KEM", "primitive": "key-establishment", "quantum_status": "safe",
        "parameters": ["ML-KEM-768"], "findings": 1, "locations": 1 },
      { "algorithm": "X25519MLKEM768", "primitive": "key-establishment", "quantum_status": "hybrid",
        "findings": 1, "locations": 1 },
      { "algorithm": "RSA", "primitive": "key-establishment", "quantum_status": "vulnerable",
        "parameters": ["2048-bit"], "findings": 7, "locations": 4 }
    ],
    "duration_seconds": 0.41
  },
  "findings": [
    {
      "rule": "ecdh-dh",
      "category": "quantum-vulnerable",
      "severity": "high",
      "file": "src/kex.py",
      "line": 42,
      "evidence": "shared = key.exchange(ec.ECDH(), peer)",
      "family": "pqc.key-establishment",
      "confidence": "medium",
      "detection": "pattern",
      "context": "production",
      "asset": { "primitive": "key-establishment" },
      "quantum_status": "vulnerable",
      "replacement": "X25519MLKEM768 (hybrid) now; ML-KEM-768 (FIPS 203) where policy requires pure post-quantum",
      "deadline": { "deprecated_after": 2030, "disallowed_after": 2035, "source": "NIST IR 8547" },
      "fingerprint": "4f1c2a9e0b7d6c3851a2e9f0c4b7d613",
      "title": "Classic key agreement (ECDH, X25519, X448, DH)",
      "remediation": "Elliptic-curve and finite-field Diffie-Hellman are broken by Shor's algorithm...",
      "cwe": "CWE-327",
      "references": [{ "name": "NIST IR 8547 (transition to PQC standards)", "url": "https://csrc.nist.gov/pubs/ir/8547/final" }]
    }
  ],
  "disclaimer": "Pattern-based detection with false positives; not a certification or audit."
}
```

Field names and enum values (`severity`: `high|medium|low|info`; `category`:
`quantum-vulnerable`, `secret`, `hardcoded-key`, `secret-in-test`,
`weak-algorithm`, `unauthenticated-cipher`, `fake-pqc`, `tls-config`,
`weak-randomness`, `pqc-signal`, `tls-endpoint`; and the values listed under
[Classification fields](#classification-fields)) are stable within
`schema_version` 1: fields are only added, never removed or redefined. Optional
fields (`file`, `line`, `host`, `port`, `cwe`, `context`, `asset`,
`quantum_status`, `classical_status`, `replacement`, `deadline`, `usage`,
`certificate`, `config`) are omitted when not applicable; so are `summary.config` and `summary.baseline`
when no configuration file or baseline was used, and the top-level
`suppressions` array when the tree has no inline markers.

**Schemas.** Each JSON file has a published
[JSON Schema](https://json-schema.org/) (draft 2020-12) in
[`schemas/`](../schemas/):

| File | Schema |
|---|---|
| `findings.json` | [`schemas/findings.schema.json`](../schemas/findings.schema.json) |
| `tls.json` | [`schemas/tls.schema.json`](../schemas/tls.schema.json) |
| `ssh.json` | [`schemas/ssh.schema.json`](../schemas/ssh.schema.json) |
| Baseline (`--write-baseline`) | [`schemas/baseline.schema.json`](../schemas/baseline.schema.json) |

Use the schemas from the release that wrote the file. They allow unknown
fields, so a consumer that validates with an older schema keeps working after
a minor release adds a field. The test suite validates the reports against
them with unknown fields forbidden, so every field the tool writes is
declared.

Useful one-liners:

```sh
jq '.summary.by_severity' report/findings.json
jq -r '.findings[] | select(.severity=="high") | "\(.file):\(.line)  \(.rule)"' report/findings.json
jq -r '.endpoints[] | select(.hybrid|not) | "\(.host):\(.port)  \(.key_exchange)"' report/tls.json
```

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `tls-unreachable` with `UnknownIssuer` | The endpoint uses a private CA. Pass it with `--ca`. |
| `tls-unreachable` with `timed out` | Firewall or wrong port. Check reachability from the same machine; raise `--timeout` for slow links. |
| `tls-unreachable` with `failed to lookup address` | DNS name does not resolve from this machine. |
| A finding is a false positive | Add a precise `.pqcignore` entry (`file:line` or `rule:<id> <glob>`) and please [report it](https://github.com/scoras-labs/scoras-pqc/issues/new?template=false_positive.yml) so the rule can improve. |
| Reports appear in the scan results | They do not: an `--out` directory inside the root is always skipped by the scan. |
| Too many findings in vendored code | Add the directory to `.pqcignore` (common ones such as `vendor/` and `node_modules/` are already skipped). |
