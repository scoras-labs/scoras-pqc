# Accuracy

<!-- Generated from `corpus/` by `tests/corpus.rs`; do not edit by hand. After changing detection or the corpus run `SCORAS_PQC_BLESS=1 cargo test --test corpus`. -->

How often `scoras-pqc scan` is right on the [labelled corpus](../corpus/README.md): synthetic projects in which every line that the scanner reports, or should report, has a label written by hand. Measured with Scoras PQC 0.2.0 on 2026-12-07.

Detection is pattern-based. It reports things that are not problems and it misses problems; the numbers below say how many on this corpus, and [where](#where-the-scanner-is-wrong). They are not a certification or an audit, and they are not the rate of error on other code (see [Limits](#limits)).

## Reading the numbers

| Term | Meaning |
|---|---|
| Found | A line labelled as a problem, reported above `info` |
| Missed | A line labelled as a problem, not reported or reported at `info` only |
| False alarm | A line that is not a problem, reported above `info` |
| Precision | Found / (found + false alarms): of the findings reported as a problem, the share that is one |
| Recall | Found / (found + missed): of the problems in the corpus, the share that is reported as one |
| Listed, not listed | A real use that is not a weakness (a checksum, a post-quantum algorithm), reported at `info` or not reported |
| False entry | A line with nothing to report, reported at `info` |
| n/a | Nothing to divide by: the rule reported no problem, or the corpus has none for it |

## Summary

| Set | Projects | Files | Labels scored | Found | Missed | False alarms | Precision | Recall | Listed | Not listed | False entries |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `calibration` | 6 | 50 | 296 | 126 | 52 | 10 | 93% | 71% | 15 | 0 | 1 |

## The `calibration` set

Of the 95 lines labelled as nothing to report, 92 are not reported. 53 more labels are matters of convention (an import, a type in a signature) and are left out of the score.

### By rule

| Rule | Found | Missed | False alarms | Precision | Recall | Listed | Not listed | False entries |
|---|---|---|---|---|---|---|---|---|
| `aws-access-key-id` | 1 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `cbc-ctr-without-mac` | 1 | 4 | 0 | 100% | 20% | 0 | 0 | 0 |
| `classical-certificate` | 1 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `classical-public-key` | 3 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `curl-insecure` | 2 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `ecb-mode` | 3 | 1 | 0 | 100% | 75% | 0 | 0 | 0 |
| `ecdh-dh` | 7 | 4 | 0 | 100% | 64% | 0 | 0 | 0 |
| `ecdsa-eddsa-dsa` | 19 | 3 | 0 | 100% | 86% | 0 | 0 | 0 |
| `fake-pqc` | 0 | 1 | 0 | n/a | 0% | 0 | 0 | 0 |
| `hardcoded-key-bytes` | 0 | 5 | 0 | n/a | 0% | 0 | 0 | 0 |
| `hardcoded-key-or-nonce` | 1 | 3 | 0 | 100% | 25% | 0 | 0 | 0 |
| `hardcoded-secret` | 17 | 2 | 0 | 100% | 89% | 0 | 0 | 0 |
| `pqc-adoption` | 0 | 0 | 0 | n/a | n/a | 8 | 0 | 0 |
| `pqc-blocked-by-config` | 8 | 4 | 1 | 89% | 67% | 0 | 0 | 0 |
| `private-key-block` | 1 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `rsa` | 10 | 5 | 0 | 100% | 67% | 0 | 0 | 0 |
| `secret-in-config` | 1 | 3 | 0 | 100% | 25% | 0 | 0 | 0 |
| `ssh-host-key-verification-disabled` | 5 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `tls-legacy-version` | 11 | 2 | 0 | 100% | 85% | 0 | 0 | 0 |
| `tls-verification-disabled` | 11 | 7 | 0 | 100% | 61% | 0 | 0 | 0 |
| `weak-cipher` | 12 | 1 | 1 | 92% | 92% | 0 | 0 | 0 |
| `weak-hash` | 7 | 2 | 8 | 47% | 78% | 7 | 0 | 1 |
| `weak-randomness` | 5 | 5 | 0 | 100% | 50% | 0 | 0 | 0 |

### By language

| Language | Found | Missed | False alarms | Precision | Recall | Listed | Not listed | False entries |
|---|---|---|---|---|---|---|---|---|
| C and C++ | 4 | 5 | 1 | 80% | 44% | 1 | 0 | 0 |
| Configuration | 40 | 19 | 1 | 98% | 68% | 6 | 0 | 1 |
| Go | 14 | 8 | 2 | 88% | 64% | 1 | 0 | 0 |
| Java | 11 | 8 | 1 | 92% | 58% | 0 | 0 | 0 |
| JavaScript and TypeScript | 17 | 3 | 1 | 94% | 85% | 2 | 0 | 0 |
| Key files | 3 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| Python | 21 | 5 | 2 | 91% | 81% | 4 | 0 | 0 |
| Rust | 4 | 3 | 1 | 80% | 57% | 1 | 0 | 0 |
| Shell | 12 | 1 | 1 | 92% | 92% | 0 | 0 | 0 |

### Where the scanner is wrong

Every line of this set on which the scanner and the label disagree.

#### Problems not reported (52)

The label says problem and the scanner reports nothing on the line.

| Rule | Language | The line | Where |
|---|---|---|---|
| `cbc-ctr-without-mac` | Go | Triple DES in CBC mode with no authentication of the ciphertext | [gateway/internal/box/box.go](../corpus/calibration/gateway/internal/box/box.go) |
| `cbc-ctr-without-mac` | Java | Triple DES in CBC mode with no authentication of the ciphertext | [ledger/src/main/java/com/example/ledger/crypto/Ciphers.java](../corpus/calibration/ledger/src/main/java/com/example/ledger/crypto/Ciphers.java) |
| `cbc-ctr-without-mac` | JavaScript and TypeScript | Triple DES in CBC mode with no authentication of the ciphertext | [storefront/src/payments/gateway.ts](../corpus/calibration/storefront/src/payments/gateway.ts) |
| `cbc-ctr-without-mac` | Python | CBC encryption with no authentication of the ciphertext | [web-service/app/archive.py](../corpus/calibration/web-service/app/archive.py) |
| `ecb-mode` | Java | AES with no mode, which the default provider runs in ECB | [ledger/src/main/java/com/example/ledger/crypto/Ciphers.java:29](../corpus/calibration/ledger/src/main/java/com/example/ledger/crypto/Ciphers.java#L29) |
| `ecdh-dh` | Rust | X25519 key agreement | [device-agent/agent/src/crypto.rs:27](../corpus/calibration/device-agent/agent/src/crypto.rs#L27) |
| `ecdh-dh` | Configuration | classical group only | [edge/k8s/ingress.yaml:8](../corpus/calibration/edge/k8s/ingress.yaml#L8) |
| `ecdh-dh` | Shell | finite-field Diffie-Hellman parameters | [edge/scripts/provision.sh:8](../corpus/calibration/edge/scripts/provision.sh#L8) |
| `ecdh-dh` | Go | ECDH groups for the key exchange | [gateway/internal/tlsconf/tlsconf.go:27](../corpus/calibration/gateway/internal/tlsconf/tlsconf.go#L27) |
| `ecdsa-eddsa-dsa` | Go | host keys limited to Ed25519 signatures | [gateway/internal/sshx/sshx.go:31](../corpus/calibration/gateway/internal/sshx/sshx.go#L31) |
| `ecdsa-eddsa-dsa` | Configuration | the setting that selects RSA signatures | [ledger/src/main/resources/application.properties:8](../corpus/calibration/ledger/src/main/resources/application.properties#L8) |
| `ecdsa-eddsa-dsa` | Configuration | the setting that selects RSA signatures | [web-service/deploy/config.yaml:5](../corpus/calibration/web-service/deploy/config.yaml#L5) |
| `fake-pqc` | Python | claims ML-KEM and wraps the key with RSA-OAEP | [web-service/app/quantum_safe.py](../corpus/calibration/web-service/app/quantum_safe.py) |
| `hardcoded-key-bytes` | Rust | constant key | [device-agent/agent/src/crypto.rs:8](../corpus/calibration/device-agent/agent/src/crypto.rs#L8) |
| `hardcoded-key-bytes` | C and C++ | key written in the source, over several lines | [device-agent/src/tls.c:9](../corpus/calibration/device-agent/src/tls.c#L9) |
| `hardcoded-key-bytes` | C and C++ | key written in the source | [device-agent/src/tls.c:14](../corpus/calibration/device-agent/src/tls.c#L14) |
| `hardcoded-key-bytes` | Go | key written in the source | [gateway/internal/box/box.go:12](../corpus/calibration/gateway/internal/box/box.go#L12) |
| `hardcoded-key-bytes` | Java | fixed initialization vector | [ledger/src/main/java/com/example/ledger/crypto/Ciphers.java:10](../corpus/calibration/ledger/src/main/java/com/example/ledger/crypto/Ciphers.java#L10) |
| `hardcoded-key-or-nonce` | Configuration | encryption key in the file | [edge/config/app.ini:5](../corpus/calibration/edge/config/app.ini#L5) |
| `hardcoded-key-or-nonce` | Java | key written in the source | [ledger/src/main/java/com/example/ledger/crypto/Ciphers.java:11](../corpus/calibration/ledger/src/main/java/com/example/ledger/crypto/Ciphers.java#L11) |
| `hardcoded-key-or-nonce` | Python | key written in the source | [web-service/app/archive.py:8](../corpus/calibration/web-service/app/archive.py#L8) |
| `hardcoded-secret` | JavaScript and TypeScript | a secret written as the default value | [storefront/src/server.js:9](../corpus/calibration/storefront/src/server.js#L9) |
| `hardcoded-secret` | Python | a secret written as the default value | [web-service/app/settings.py:10](../corpus/calibration/web-service/app/settings.py#L10) |
| `pqc-blocked-by-config` | Configuration | TLS 1.3 left out, so no hybrid key exchange | [edge/k8s/ingress.yaml:6](../corpus/calibration/edge/k8s/ingress.yaml#L6) |
| `pqc-blocked-by-config` | Configuration | groups pinned to a classical curve | [edge/k8s/ingress.yaml:8](../corpus/calibration/edge/k8s/ingress.yaml#L8) |
| `pqc-blocked-by-config` | Go | TLS 1.3 left out, so no hybrid key exchange | [gateway/internal/tlsconf/tlsconf.go:26](../corpus/calibration/gateway/internal/tlsconf/tlsconf.go#L26) |
| `pqc-blocked-by-config` | Configuration | TLS 1.3 left out, so no hybrid key exchange | [ledger/src/main/resources/application.properties:5](../corpus/calibration/ledger/src/main/resources/application.properties#L5) |
| `rsa` | Rust | RSA PKCS #1 v1.5 encryption | [device-agent/agent/src/crypto.rs:17](../corpus/calibration/device-agent/agent/src/crypto.rs#L17) |
| `rsa` | C and C++ | RSA key generation | [device-agent/src/tls.c:43](../corpus/calibration/device-agent/src/tls.c#L43) |
| `rsa` | Configuration | RSA key generation | [edge/terraform/main.tf:22](../corpus/calibration/edge/terraform/main.tf#L22) |
| `rsa` | Go | RSA key transport | [gateway/internal/tlsconf/tlsconf.go:29](../corpus/calibration/gateway/internal/tlsconf/tlsconf.go#L29) |
| `rsa` | Configuration | a suite with RSA key transport | [ledger/src/main/resources/application.properties:6](../corpus/calibration/ledger/src/main/resources/application.properties#L6) |
| `secret-in-config` | Configuration | password inside a connection string | [edge/compose/docker-compose.yml:5](../corpus/calibration/edge/compose/docker-compose.yml#L5) |
| `secret-in-config` | Configuration | API key in the file | [edge/config/app.ini:4](../corpus/calibration/edge/config/app.ini#L4) |
| `secret-in-config` | Configuration | database password in the file | [ledger/src/main/resources/application.properties:4](../corpus/calibration/ledger/src/main/resources/application.properties#L4) |
| `tls-legacy-version` | Configuration | TLS 1.0 as the minimum | [device-agent/config/agent.toml:4](../corpus/calibration/device-agent/config/agent.toml#L4) |
| `tls-legacy-version` | Configuration | a policy that accepts TLS 1.0 | [edge/terraform/main.tf:5](../corpus/calibration/edge/terraform/main.tf#L5) |
| `tls-verification-disabled` | Configuration | certificate verification off | [device-agent/config/agent.toml:3](../corpus/calibration/device-agent/config/agent.toml#L3) |
| `tls-verification-disabled` | Configuration | certificate of the upstream server not verified | [edge/apache/ssl.conf:19](../corpus/calibration/edge/apache/ssl.conf#L19) |
| `tls-verification-disabled` | Configuration | host name of the upstream server not checked | [edge/apache/ssl.conf:20](../corpus/calibration/edge/apache/ssl.conf#L20) |
| `tls-verification-disabled` | Configuration | certificate of the backend server not verified | [edge/haproxy/haproxy.cfg:19](../corpus/calibration/edge/haproxy/haproxy.cfg#L19) |
| `tls-verification-disabled` | Configuration | certificate of the upstream server not verified | [edge/nginx/nginx.conf:39](../corpus/calibration/edge/nginx/nginx.conf#L39) |
| `tls-verification-disabled` | Java | a trust manager that accepts every certificate | [ledger/src/main/java/com/example/ledger/net/Http.java:17](../corpus/calibration/ledger/src/main/java/com/example/ledger/net/Http.java#L17) |
| `tls-verification-disabled` | Java | a verifier that accepts every host name | [ledger/src/main/java/com/example/ledger/net/Http.java:26](../corpus/calibration/ledger/src/main/java/com/example/ledger/net/Http.java#L26) |
| `weak-cipher` | Go | Triple DES cipher suite | [gateway/internal/tlsconf/tlsconf.go:29](../corpus/calibration/gateway/internal/tlsconf/tlsconf.go#L29) |
| `weak-hash` | C and C++ | SHA-1 in a signature | [device-agent/src/tls.c:38](../corpus/calibration/device-agent/src/tls.c#L38) |
| `weak-hash` | Java | SHA-1 in a signature | [ledger/src/main/java/com/example/ledger/crypto/Keys.java:28](../corpus/calibration/ledger/src/main/java/com/example/ledger/crypto/Keys.java#L28) |
| `weak-randomness` | C and C++ | nonce from rand() | [device-agent/src/tls.c:48](../corpus/calibration/device-agent/src/tls.c#L48) |
| `weak-randomness` | Go | invitation code from math/rand | [gateway/internal/store/store.go:34](../corpus/calibration/gateway/internal/store/store.go#L34) |
| `weak-randomness` | Java | password reset code from java.util.Random | [ledger/src/main/java/com/example/ledger/crypto/Keys.java:49](../corpus/calibration/ledger/src/main/java/com/example/ledger/crypto/Keys.java#L49) |
| `weak-randomness` | JavaScript and TypeScript | session identifier from Math.random | [storefront/src/auth/session.ts:7](../corpus/calibration/storefront/src/auth/session.ts#L7) |
| `weak-randomness` | Python | password reset code from a non-cryptographic generator | [web-service/app/security.py:26](../corpus/calibration/web-service/app/security.py#L26) |

#### Reported as a problem, and not one (10)

The scanner reports the line above `info`; the label says inventory or nothing.

| Rule | Language | The line | Where |
|---|---|---|---|
| `pqc-blocked-by-config` | Go | the list, on the next lines, starts with a hybrid group | [gateway/internal/tlsconf/tlsconf.go:14](../corpus/calibration/gateway/internal/tlsconf/tlsconf.go#L14) |
| `weak-cipher` | Python | error message | [web-service/app/messages.py:12](../corpus/calibration/web-service/app/messages.py#L12) |
| `weak-hash` | Rust | name of a stored object | [device-agent/agent/src/crypto.rs:31](../corpus/calibration/device-agent/agent/src/crypto.rs#L31) |
| `weak-hash` | C and C++ | cache tag of a path | [device-agent/src/tls.c:33](../corpus/calibration/device-agent/src/tls.c#L33) |
| `weak-hash` | Configuration | MD5 selected for checksums | [edge/config/app.ini:10](../corpus/calibration/edge/config/app.ini#L10) |
| `weak-hash` | Shell | checksum of a download | [edge/scripts/provision.sh:15](../corpus/calibration/edge/scripts/provision.sh#L15) |
| `weak-hash` | Go | name of a stored object | [gateway/internal/store/store.go:14](../corpus/calibration/gateway/internal/store/store.go#L14) |
| `weak-hash` | Java | file checksum | [ledger/src/main/java/com/example/ledger/crypto/Hashing.java:18](../corpus/calibration/ledger/src/main/java/com/example/ledger/crypto/Hashing.java#L18) |
| `weak-hash` | JavaScript and TypeScript | detection of duplicate files | [storefront/src/catalog/images.js:13](../corpus/calibration/storefront/src/catalog/images.js#L13) |
| `weak-hash` | Python | name of a stored object | [web-service/app/files.py:28](../corpus/calibration/web-service/app/files.py#L28) |

#### Listed, with nothing to list (1)

The scanner reports the line at `info`; the label says nothing to report.

| Rule | Language | The line | Where |
|---|---|---|---|
| `weak-hash` | Configuration | text of the interface | [storefront/src/locales/en.json:6](../corpus/calibration/storefront/src/locales/en.json#L6) |

## Limits

- The corpus is synthetic and written by the maintainers of the scanner. It has the cases they thought of. The numbers say which known cases work, and whether a version is better or worse than the one before. On other code the scanner meets cases nobody wrote down, so expect it to be wrong more often than here.
- The corpus is small. A rule with five labels moves twenty points with one of them: read the counts before the percentages.
- A label is about one line and one rule. The severity above `info`, the algorithm named in the finding and the remediation text are not measured.
- Only `scan` is measured. The rules of the `tls` command come from a handshake and are tested against local servers (`tests/tls_local.rs`).
- A label is a judgement. [corpus/README.md](../corpus/README.md#rules-for-labelling) has the rules it follows; a label that looks wrong is a welcome issue.

## Reproducing

```sh
cargo test --test corpus -- --nocapture                # the tables and every disagreement
SCORAS_PQC_BLESS=1 cargo test --test corpus            # rewrite this document
```

`tests/corpus.rs` fails when this document and the corpus disagree, so a change in detection that moves a number shows in the same pull request. It also fails when the precision or the recall of the `calibration` set falls below the score recorded in [corpus/baseline.toml](../corpus/baseline.toml) by more than the tolerance set there.
