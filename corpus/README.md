# Labelled corpus

Small synthetic projects in which every line that Scoras PQC reports, or
should report, has a label written by hand. A label says what is true of the
line, not what the scanner does with it. Comparing the two measures the
scanner: how many of the problems it finds, and how many of the findings it
reports as problems are problems.

The fixtures in [`tests/fixtures/`](../tests/fixtures/README.md) answer
another question: one file per case, and every one must pass. The corpus may
disagree with the scanner. The disagreements are the measurement, and they
are never hidden by changing a label.

## Layout

```text
corpus/
  calibration/          a set of projects
    web-service/        a project: the tree that is scanned
    web-service.toml    its labels, kept outside the tree
  holdout/              a second set, with the same layout
```

The labels stay outside the project so that the scanner reads exactly the
files a project would have.

| Project | Contents |
|---|---|
| `web-service` | Python service: passwords, tokens, signatures, uploads, outbound calls, settings in YAML and JSON |
| `storefront` | Node.js store in JavaScript and TypeScript: sessions, payments, image cache, texts of the interface |
| `gateway` | Go gateway: TLS listeners, keys, SSH deploys, records on disk |
| `ledger` | Java ledger: digests, ciphers, keys, TLS client, application properties |
| `device-agent` | Device agent in C and Rust: TLS client, keys, digests, settings in TOML |
| `edge` | Infrastructure: nginx, Apache httpd, HAProxy, OpenSSH, OpenSSL, a provisioning script, containers, Terraform, public keys |
| `key-tools` | Key handling in eight languages (Java, Kotlin, Go, Rust, Python, TypeScript, C#, C): keys, IVs, nonces and salts written in the source, next to tables, public keys and random buffers |
| `back-office` | Credentials as PHP, Ruby, C#, Kotlin, Go, JavaScript, Python, Java, XML, shell, containers and Terraform write them: passwords in connection strings and command lines, tokens in headers, signing secrets, next to references, examples of a help text and public labels |
| `transport` | The hybrid key exchange ruled out, and not: the groups and the versions of TLS and the methods of SSH as Java, JavaScript, Python, C, C#, Ruby and Go set them, as command lines and start scripts pass them, and as a database, a cache, a mail server, a TLS tunnel and proxies configure them |
| `vault` | Records sealed at rest: keys, IVs, nonces and salts given straight to a cipher, a MAC or a derivation, as text, in base64 and as a buffer of zeros, in twelve languages, each next to the same call with a key that is given and a nonce that is drawn |
| `media-library` | A library of media files: MD5 and SHA-1 as checksums, ETags, keys of a cache, names of stored objects, shards and identifiers, next to the same hashes over passwords, tokens, codes and signatures, in eleven languages |
| `help-desk` | A help desk: session tokens, reset codes and invitation codes from the general-purpose generator of each language, next to the secure one and to the same generator where nothing is secret; the notes of a ticket encrypted block by block, next to an authenticated mode, in twelve languages |
| `courier` | A courier of sealed messages: key pairs, key agreement, signatures and public-key encryption with the classic algorithms, written with the libraries of thirteen languages, next to the post-quantum algorithms, to HMACs and symmetric boxes, and to the names of the algorithms in texts, comments and refusals |
| `uplink` | An uplink between depots and a gateway: TLS clients that keep the old versions of the protocol or turn the verification of the server off, written with the libraries of fifteen languages and in the settings of a runtime and of a container, next to the same clients with the current versions and the verification on, and to the old versions in texts, comments and refusals |
| `strongbox` | A strongbox service for sealed exports and signed receipts: files that claim post-quantum protection in identifiers, constants, strings or comments while using classic algorithms, next to real post-quantum implementations, refusals, a plan in a TODO and algorithm tables across thirteen languages |

`calibration` is the set that detection may be adjusted against: when the
scanner is wrong about one of its lines, the rule can be corrected. Its score
is therefore the best case.

`holdout` is the set that only measures:

| Project | Contents |
|---|---|
| `billing-api` | TypeScript service for invoices and payment webhooks: tokens, passwords, signatures, notes encrypted at rest, an outbound client |
| `membership-site` | PHP site with a members area: login, password reset, uploads, a payment callback, outbound requests, a deploy script |
| `records-service` | Python document store: records encrypted at rest, signed links, deduplication, backups over SSH and HTTPS, key management |
| `claims-portal` | JVM service in Kotlin and Java: ciphers, signatures, keystores, tokens, TLS clients, application settings |
| `fleet-agent` | Agent for machines: a daemon in Go, a C library for a hardware token, an updater in Rust |
| `platform` | Infrastructure: web servers, OpenSSH, OpenSSL, Terraform, containers, a CI workflow, an Ansible playbook, provisioning scripts, public keys |

### Rules for the holdout set

1. A project of the holdout is written and labelled without running the
   scanner and without reading its source. The writer has the
   [rule reference](../docs/RULES.md) and this guide, and nothing else of the
   project.
2. No rule is corrected against a line of the holdout. A disagreement stays
   in [docs/ACCURACY.md](../docs/ACCURACY.md) as it is. When a change made
   for another reason moves the score of the holdout, the diff of that
   document shows it.
3. If a rule is ever corrected against a project of the holdout, the project
   moves to `calibration` in the same pull request, and the accuracy document
   says so. A set that was used to correct no longer measures.
4. A label written after the scanner was first run on the project, for a line
   that it reported and that had no label, has `late = true`. The accuracy
   document counts them.

## Labels

```toml
description = "A Python web service: passwords, tokens, signatures."

[[file]]
path = "app/security.py"
labels = [
  { at = 'hashlib.md5(password.encode())', rule = "weak-hash", verdict = "problem", why = "MD5 of a password" },
]
```

| Field | Meaning |
|---|---|
| `at` | The line: the one whose text, without the indentation, is exactly this, or else the one that contains it. It must be one line of the file. Without `at`, the label is about the file as a whole (rules `fake-pqc` and `cbc-ctr-without-mac`) |
| `rule` | The id of a rule of `scan` ([rule reference](../docs/RULES.md)), or `*` for every rule, with the verdict `either` only |
| `verdict` | What is true of the line for that rule (table below) |
| `why` | The reason, in a few words |
| `late` | `true` for a label written after the scanner was first run on the project, for a line it reported that had no label. Absent otherwise |

| Verdict | Meaning | The scanner agrees when it |
|---|---|---|
| `problem` | A weakness, a quantum-vulnerable use, a setting that disables a protection, or an exposed secret | reports the rule on the line above `info` |
| `inventory` | A real use that is not a weakness: MD5 or SHA-1 as a checksum, cache key or identifier; a post-quantum algorithm in use | reports the rule on the line at `info` |
| `none` | Nothing to report: an algorithm named in a text or a comment, a placeholder, a value read from the environment, a setting that is safe | reports nothing |
| `either` | Reporting it is neither required nor wrong | always; the label is left out of the score |

## Rules for labelling

1. Write the code as a project would write it, then label what is true, then
   run the scanner. A verdict is never changed to match the scanner.
2. Every finding of the scanner in a corpus project needs a label, so a new
   finding is always judged by a person. `tests/corpus.rs` enforces it.
3. `either` is for conventions, not for doubts about the scanner: an import or
   an include, a type in a signature, a dependency named after an algorithm,
   the second line of a use already labelled, a classical group kept as the
   fallback of a hybrid one, a TLS 1.2 suite with a classical key exchange,
   and the uses on which the standards give no clear answer (HMAC-SHA-1).
4. One fact, one label. Where two rules describe the same fact (a credential
   in a configuration file is `secret-in-config` and `hardcoded-secret`; a
   key literal is `hardcoded-key-or-nonce`, `hardcoded-key-bytes` and
   `hardcoded-secret`), the label names the rule whose description fits the
   file. The scanner agrees when it reports any of these four rules on the
   line, so a label does not have to know which name the scanner uses.
5. A construct over several lines is labelled on the line that the scanner
   reports, when it reports one of them.
6. Hosts are RFC 2606 names. Keys, tokens and passwords are synthetic.

## Score

| Label | Reported above `info` | Reported at `info` | Not reported |
|---|---|---|---|
| `problem` | found | missed | missed |
| `inventory` | false alarm | listed | not listed |
| `none` | false alarm | false entry | quiet |

- **Precision** is found / (found + false alarms): of the findings reported
  as a problem, the share that is one.
- **Recall** is found / (found + missed): of the problems in the corpus, the
  share that is reported as one.

The current score, by rule and by language, and every line on which the
scanner and the labels disagree are in
[docs/ACCURACY.md](../docs/ACCURACY.md), which is generated from this
directory.

`tests/corpus.rs` checks that the labels are sound, that every finding has
one, that every rule of `scan` has a label, that the document is up to date
and that the score has not fallen below [the floor](#the-floor). It does not
require the scanner to agree with each label.

```sh
cargo test --test corpus -- --nocapture       # the score and every disagreement
SCORAS_PQC_BLESS=1 cargo test --test corpus   # rewrite docs/ACCURACY.md, raise the baseline
```

### The floor

[`baseline.toml`](baseline.toml) records the precision and the recall of the
`calibration` set. The test fails when either falls below the recorded number
by more than the tolerance in the file (two percentage points), so a change
that makes detection worse does not pass the checks unnoticed.

The command above raises the recorded numbers when the score improves and
never lowers them. A lower score is accepted only by editing the file by
hand, with the reason in the pull request: new labels for cases the scanner
does not handle yet, or a finding that was counted as right and is not.

The `holdout` set has no floor. A floor would be a reason to correct a rule
against it. Its score is in the accuracy document, and a change that moves
it shows in the diff of that document.

## What the corpus does not say

- It is synthetic and written for this project. The `calibration` set has
  the cases its writers thought of and the rules were corrected against it,
  so it says which known cases work, and whether a change makes them better
  or worse. The `holdout` set is written without knowing the patterns of the
  scanner, which makes its score closer to what other code gives. Neither is
  the rate of error on other code.
- It is small. A rule with five labels moves twenty points with one of them.
- A label is about one line and one rule. The severity above `info`, the
  algorithm named in the finding and the remediation text are not measured.

## Synthetic values

Every key, token and password in this directory was written for the corpus;
none is, or was ever, a real credential. The public keys and the
certificates were generated for it and their private halves were discarded.
The private key blocks have no key in them. One access key identifier of
the `calibration` set is the example published in the documentation of the
service; the others are invented.

The repository's own `.pqcignore` excludes this directory from scans of the
repository.
