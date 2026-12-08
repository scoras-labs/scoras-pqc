# Accuracy

<!-- Generated from `corpus/` by `tests/corpus.rs`; do not edit by hand. After changing detection or the corpus run `SCORAS_PQC_BLESS=1 cargo test --test corpus`. -->

How often `scoras-pqc scan` is right on the [labelled corpus](../corpus/README.md): synthetic projects in which every line that the scanner reports, or should report, has a label written by hand. Measured with Scoras PQC 0.2.0 on 2026-12-08.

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
| `calibration` | 6 | 50 | 306 | 172 | 6 | 5 | 97% | 97% | 20 | 0 | 1 |
| `holdout` | 6 | 64 | 390 | 160 | 55 | 14 | 92% | 74% | 24 | 4 | 2 |

## The `calibration` set

The rules are corrected against this set: when the scanner is wrong about one of its lines, the rule can be changed until it is right. Its numbers are the best case.

Of the 105 lines labelled as nothing to report, 102 are not reported. 54 more labels are matters of convention (an import, a type in a signature) and are left out of the score.

### By rule

| Rule | Found | Missed | False alarms | Precision | Recall | Listed | Not listed | False entries |
|---|---|---|---|---|---|---|---|---|
| `aws-access-key-id` | 1 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `cbc-ctr-without-mac` | 5 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `classical-certificate` | 1 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `classical-public-key` | 3 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `curl-insecure` | 2 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `ecb-mode` | 4 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `ecdh-dh` | 9 | 2 | 0 | 100% | 82% | 0 | 0 | 0 |
| `ecdsa-eddsa-dsa` | 21 | 1 | 0 | 100% | 95% | 0 | 0 | 0 |
| `fake-pqc` | 0 | 1 | 0 | n/a | 0% | 0 | 0 | 0 |
| `hardcoded-key-bytes` | 4 | 1 | 0 | 100% | 80% | 0 | 0 | 0 |
| `hardcoded-key-or-nonce` | 4 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `hardcoded-secret` | 19 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `pqc-adoption` | 0 | 0 | 0 | n/a | n/a | 8 | 0 | 0 |
| `pqc-blocked-by-config` | 12 | 0 | 1 | 92% | 100% | 0 | 0 | 0 |
| `private-key-block` | 1 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `rsa` | 14 | 1 | 0 | 100% | 93% | 0 | 0 | 0 |
| `secret-in-config` | 4 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `ssh-host-key-verification-disabled` | 5 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `tls-legacy-version` | 13 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `tls-verification-disabled` | 18 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `weak-cipher` | 13 | 0 | 1 | 93% | 100% | 0 | 0 | 0 |
| `weak-hash` | 9 | 0 | 3 | 75% | 100% | 12 | 0 | 1 |
| `weak-randomness` | 10 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |

### By language

| Language | Found | Missed | False alarms | Precision | Recall | Listed | Not listed | False entries |
|---|---|---|---|---|---|---|---|---|
| C and C++ | 8 | 1 | 0 | 100% | 89% | 2 | 0 | 0 |
| Configuration | 59 | 0 | 0 | 100% | 100% | 7 | 0 | 1 |
| Go | 20 | 2 | 2 | 91% | 91% | 1 | 0 | 0 |
| Java | 19 | 0 | 0 | 100% | 100% | 1 | 0 | 0 |
| JavaScript and TypeScript | 20 | 0 | 0 | 100% | 100% | 3 | 0 | 0 |
| Key files | 3 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| Python | 25 | 1 | 2 | 93% | 96% | 4 | 0 | 0 |
| Rust | 5 | 2 | 1 | 83% | 71% | 1 | 0 | 0 |
| Shell | 13 | 0 | 0 | 100% | 100% | 1 | 0 | 0 |

### Where the scanner is wrong

Every line of this set on which the scanner and the label disagree.

#### Problems not reported (6)

The label says problem and the scanner reports nothing on the line.

| Rule | Language | The line | Where |
|---|---|---|---|
| `ecdh-dh` | Rust | X25519 key agreement | [device-agent/agent/src/crypto.rs:29](../corpus/calibration/device-agent/agent/src/crypto.rs#L29) |
| `ecdh-dh` | Go | ECDH groups for the key exchange | [gateway/internal/tlsconf/tlsconf.go:27](../corpus/calibration/gateway/internal/tlsconf/tlsconf.go#L27) |
| `ecdsa-eddsa-dsa` | Go | host keys limited to Ed25519 signatures | [gateway/internal/sshx/sshx.go:31](../corpus/calibration/gateway/internal/sshx/sshx.go#L31) |
| `fake-pqc` | Python | claims ML-KEM and wraps the key with RSA-OAEP | [web-service/app/quantum_safe.py](../corpus/calibration/web-service/app/quantum_safe.py) |
| `hardcoded-key-bytes` | C and C++ | key written in the source, over several lines | [device-agent/src/tls.c:13](../corpus/calibration/device-agent/src/tls.c#L13) |
| `rsa` | Rust | RSA PKCS #1 v1.5 encryption | [device-agent/agent/src/crypto.rs:19](../corpus/calibration/device-agent/agent/src/crypto.rs#L19) |

#### Reported as a problem, and not one (5)

The scanner reports the line above `info`; the label says inventory or nothing.

| Rule | Language | The line | Where |
|---|---|---|---|
| `pqc-blocked-by-config` | Go | the list, on the next lines, starts with a hybrid group | [gateway/internal/tlsconf/tlsconf.go:14](../corpus/calibration/gateway/internal/tlsconf/tlsconf.go#L14) |
| `weak-cipher` | Python | error message | [web-service/app/messages.py:12](../corpus/calibration/web-service/app/messages.py#L12) |
| `weak-hash` | Rust | name of a stored object | [device-agent/agent/src/crypto.rs:33](../corpus/calibration/device-agent/agent/src/crypto.rs#L33) |
| `weak-hash` | Go | name of a stored object | [gateway/internal/store/store.go:14](../corpus/calibration/gateway/internal/store/store.go#L14) |
| `weak-hash` | Python | name of a stored object | [web-service/app/files.py:28](../corpus/calibration/web-service/app/files.py#L28) |

#### Listed, with nothing to list (1)

The scanner reports the line at `info`; the label says nothing to report.

| Rule | Language | The line | Where |
|---|---|---|---|
| `weak-hash` | Configuration | text of the interface | [storefront/src/locales/en.json:6](../corpus/calibration/storefront/src/locales/en.json#L6) |

## The `holdout` set

This set only measures. Its projects were written and labelled without running the scanner and without reading its source, and no rule is corrected against it. If that ever changes, this document will say so.

Of the 143 lines labelled as nothing to report, 131 are not reported. 55 more labels are matters of convention (an import, a type in a signature) and are left out of the score.

19 of the labels of this set were written after the scanner was first run on it, for lines that it reported and that had no label (`late = true` in the label files). They say what is true of the line, as the others do. A problem labelled that way is found by construction: counting only the labels written before the first run, the recall of this set is 73%.

### By rule

| Rule | Found | Missed | False alarms | Precision | Recall | Listed | Not listed | False entries |
|---|---|---|---|---|---|---|---|---|
| `aws-access-key-id` | 5 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `cbc-ctr-without-mac` | 5 | 1 | 0 | 100% | 83% | 0 | 0 | 0 |
| `classical-certificate` | 2 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `classical-public-key` | 2 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `curl-insecure` | 4 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `ecb-mode` | 2 | 5 | 1 | 67% | 29% | 0 | 0 | 0 |
| `ecdh-dh` | 12 | 1 | 0 | 100% | 92% | 0 | 0 | 0 |
| `ecdsa-eddsa-dsa` | 14 | 2 | 0 | 100% | 88% | 0 | 0 | 0 |
| `fake-pqc` | 0 | 2 | 0 | n/a | 0% | 0 | 0 | 0 |
| `hardcoded-key-bytes` | 1 | 6 | 0 | 100% | 14% | 0 | 0 | 0 |
| `hardcoded-key-or-nonce` | 3 | 4 | 0 | 100% | 43% | 0 | 0 | 0 |
| `hardcoded-secret` | 6 | 8 | 1 | 86% | 43% | 0 | 0 | 0 |
| `pqc-adoption` | 0 | 0 | 0 | n/a | n/a | 9 | 0 | 1 |
| `pqc-blocked-by-config` | 10 | 6 | 1 | 91% | 62% | 0 | 0 | 0 |
| `private-key-block` | 2 | 0 | 1 | 67% | 100% | 0 | 0 | 0 |
| `rsa` | 8 | 1 | 0 | 100% | 89% | 0 | 0 | 0 |
| `secret-in-config` | 20 | 7 | 0 | 100% | 74% | 0 | 0 | 0 |
| `ssh-host-key-verification-disabled` | 9 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| `tls-legacy-version` | 13 | 4 | 0 | 100% | 76% | 0 | 0 | 0 |
| `tls-verification-disabled` | 17 | 2 | 0 | 100% | 89% | 0 | 0 | 0 |
| `weak-cipher` | 11 | 0 | 1 | 92% | 100% | 0 | 0 | 0 |
| `weak-hash` | 11 | 2 | 9 | 55% | 85% | 15 | 4 | 1 |
| `weak-randomness` | 3 | 4 | 0 | 100% | 43% | 0 | 0 | 0 |

### By language

| Language | Found | Missed | False alarms | Precision | Recall | Listed | Not listed | False entries |
|---|---|---|---|---|---|---|---|---|
| C and C++ | 3 | 3 | 1 | 75% | 50% | 0 | 0 | 0 |
| Configuration | 77 | 17 | 2 | 97% | 82% | 11 | 1 | 0 |
| Go | 10 | 5 | 3 | 77% | 67% | 1 | 0 | 0 |
| Java | 10 | 4 | 1 | 91% | 71% | 0 | 0 | 0 |
| JavaScript and TypeScript | 14 | 6 | 2 | 88% | 70% | 3 | 0 | 0 |
| Key files | 2 | 0 | 0 | 100% | 100% | 0 | 0 | 0 |
| Kotlin | 8 | 3 | 0 | 100% | 73% | 2 | 0 | 0 |
| PHP | 9 | 4 | 1 | 90% | 69% | 0 | 2 | 0 |
| Python | 14 | 5 | 0 | 100% | 74% | 4 | 0 | 1 |
| Rust | 2 | 4 | 1 | 67% | 33% | 1 | 1 | 1 |
| Shell | 11 | 4 | 3 | 79% | 73% | 2 | 0 | 0 |

### Where the scanner is wrong

Every line of this set on which the scanner and the label disagree.

#### Problems not reported (54)

The label says problem and the scanner reports nothing on the line.

| Rule | Language | The line | Where |
|---|---|---|---|
| `cbc-ctr-without-mac` | Shell | openssl enc with AES-256-CBC and nothing that authenticates the dump | [membership-site/deploy/deploy.sh](../corpus/holdout/membership-site/deploy/deploy.sh) |
| `ecb-mode` | Java | ECB mode | [claims-portal/src/main/java/com/example/claims/crypto/DocumentCipher.java:19](../corpus/holdout/claims-portal/src/main/java/com/example/claims/crypto/DocumentCipher.java#L19) |
| `ecb-mode` | Configuration | ECB mode | [claims-portal/src/main/resources/claims-security.xml:8](../corpus/holdout/claims-portal/src/main/resources/claims-security.xml#L8) |
| `ecb-mode` | Configuration | ECB mode selected | [fleet-agent/config/enroll.example.json:17](../corpus/holdout/fleet-agent/config/enroll.example.json#L17) |
| `ecb-mode` | C and C++ | ECB mode | [fleet-agent/token/hwtoken.c:27](../corpus/holdout/fleet-agent/token/hwtoken.c#L27) |
| `ecb-mode` | PHP | ECB mode | [membership-site/src/Payment/GatewayCallback.php:38](../corpus/holdout/membership-site/src/Payment/GatewayCallback.php#L38) |
| `ecdh-dh` | JavaScript and TypeScript | classical key agreement for the content key | [billing-api/src/webhooks/verify.ts:62](../corpus/holdout/billing-api/src/webhooks/verify.ts#L62) |
| `ecdsa-eddsa-dsa` | JavaScript and TypeScript | Ed25519 signature verified; the algorithm comes from the key | [billing-api/src/webhooks/verify.ts:54](../corpus/holdout/billing-api/src/webhooks/verify.ts#L54) |
| `ecdsa-eddsa-dsa` | Rust | RSA signature still accepted | [fleet-agent/updater/src/verify.rs:51](../corpus/holdout/fleet-agent/updater/src/verify.rs#L51) |
| `fake-pqc` | Java | the comment says the transport pair is ML-KEM-768; the code generates RSA and wraps with RSA-OAEP | [claims-portal/src/main/java/com/example/claims/crypto/KeyStoreManager.java](../corpus/holdout/claims-portal/src/main/java/com/example/claims/crypto/KeyStoreManager.java) |
| `fake-pqc` | Python | docstring and manifest say ML-KEM-768; the key is wrapped with RSA-OAEP | [records-service/worker/backup.py](../corpus/holdout/records-service/worker/backup.py) |
| `hardcoded-key-bytes` | JavaScript and TypeScript | fixed HMAC key written as a byte array | [billing-api/src/auth/credentials.ts:12](../corpus/holdout/billing-api/src/auth/credentials.ts#L12) |
| `hardcoded-key-bytes` | JavaScript and TypeScript | fixed 3DES key written as a byte array | [billing-api/src/storage/notes.ts:9](../corpus/holdout/billing-api/src/storage/notes.ts#L9) |
| `hardcoded-key-bytes` | C and C++ | 3DES transport key as a byte array | [fleet-agent/token/hwtoken.c:14](../corpus/holdout/fleet-agent/token/hwtoken.c#L14) |
| `hardcoded-key-bytes` | Rust | HMAC key as a byte array | [fleet-agent/updater/src/verify.rs:12](../corpus/holdout/fleet-agent/updater/src/verify.rs#L12) |
| `hardcoded-key-bytes` | Python | one fixed IV for every archive | [records-service/records_service/legacy_archive.py:17](../corpus/holdout/records-service/records_service/legacy_archive.py#L17) |
| `hardcoded-key-bytes` | Python | AES key as a bytes literal | [records-service/records_service/legacy_archive.py:19](../corpus/holdout/records-service/records_service/legacy_archive.py#L19) |
| `hardcoded-key-or-nonce` | JavaScript and TypeScript | fixed IV as a hex string | [billing-api/src/storage/notes.ts:13](../corpus/holdout/billing-api/src/storage/notes.ts#L13) |
| `hardcoded-key-or-nonce` | Java | fixed IV as a hex literal | [claims-portal/src/main/java/com/example/claims/crypto/DocumentCipher.java:23](../corpus/holdout/claims-portal/src/main/java/com/example/claims/crypto/DocumentCipher.java#L23) |
| `hardcoded-key-or-nonce` | Go | HMAC key written as a hex string | [fleet-agent/daemon/transport/client.go:26](../corpus/holdout/fleet-agent/daemon/transport/client.go#L26) |
| `hardcoded-key-or-nonce` | Shell | fixed all-zero IV | [platform/scripts/provision.sh:34](../corpus/holdout/platform/scripts/provision.sh#L34) |
| `hardcoded-secret` | JavaScript and TypeScript | sandbox token written in the code, next to the one read from the environment | [billing-api/src/clients/paymentProvider.ts:28](../corpus/holdout/billing-api/src/clients/paymentProvider.ts#L28) |
| `hardcoded-secret` | Go | password of the recovery account | [fleet-agent/daemon/bastion/tunnel.go:55](../corpus/holdout/fleet-agent/daemon/bastion/tunnel.go#L55) |
| `hardcoded-secret` | Go | key of a deployed staging service, in a test | [fleet-agent/daemon/transport/client_test.go:15](../corpus/holdout/fleet-agent/daemon/transport/client_test.go#L15) |
| `hardcoded-secret` | Shell | database password written in the script | [membership-site/deploy/deploy.sh:10](../corpus/holdout/membership-site/deploy/deploy.sh#L10) |
| `hardcoded-secret` | Configuration | registry password baked into the image | [platform/Dockerfile:23](../corpus/holdout/platform/Dockerfile#L23) |
| `hardcoded-secret` | Shell | password as the default of the variable | [platform/scripts/provision.sh:8](../corpus/holdout/platform/scripts/provision.sh#L8) |
| `hardcoded-secret` | Python | cookie signing key written in the source | [records-service/records_service/api.py:14](../corpus/holdout/records-service/records_service/api.py#L14) |
| `hardcoded-secret` | Python | password of an account on a shared server, in a test | [records-service/tests/test_storage.py:14](../corpus/holdout/records-service/tests/test_storage.py#L14) |
| `pqc-blocked-by-config` | Kotlin | client protocols limited to TLS 1.2, so TLS 1.3 is off | [claims-portal/build.gradle.kts:37](../corpus/holdout/claims-portal/build.gradle.kts#L37) |
| `pqc-blocked-by-config` | Java | the protocol list leaves TLS 1.3 out | [claims-portal/src/main/java/com/example/claims/http/PartnerTlsFactory.java:48](../corpus/holdout/claims-portal/src/main/java/com/example/claims/http/PartnerTlsFactory.java#L48) |
| `pqc-blocked-by-config` | Configuration | groups pinned to classical ones | [claims-portal/src/main/resources/application.yml:12](../corpus/holdout/claims-portal/src/main/resources/application.yml#L12) |
| `pqc-blocked-by-config` | Configuration | TLS groups pinned to classical ones | [fleet-agent/config/agent.toml:34](../corpus/holdout/fleet-agent/config/agent.toml#L34) |
| `pqc-blocked-by-config` | Go | SSH key exchange pinned to classical algorithms | [fleet-agent/daemon/bastion/tunnel.go:46](../corpus/holdout/fleet-agent/daemon/bastion/tunnel.go#L46) |
| `pqc-blocked-by-config` | PHP | maximum version leaves TLS 1.3 out | [membership-site/src/Http/Client.php:32](../corpus/holdout/membership-site/src/Http/Client.php#L32) |
| `rsa` | PHP | RSA-OAEP encryption of the refund request | [membership-site/src/Payment/GatewayCallback.php:53](../corpus/holdout/membership-site/src/Payment/GatewayCallback.php#L53) |
| `secret-in-config` | Configuration | password inside a connection URL | [billing-api/.env:6](../corpus/holdout/billing-api/.env#L6) |
| `secret-in-config` | Configuration | encryption key in a configuration file | [billing-api/.env:14](../corpus/holdout/billing-api/.env#L14) |
| `secret-in-config` | Configuration | merchant secret | [membership-site/config/services.xml:9](../corpus/holdout/membership-site/config/services.xml#L9) |
| `secret-in-config` | Configuration | LDAP bind password in the file | [platform/apache/sites-available/intranet.conf:24](../corpus/holdout/platform/apache/sites-available/intranet.conf#L24) |
| `secret-in-config` | Configuration | password of the statistics page | [platform/haproxy/haproxy.cfg:36](../corpus/holdout/platform/haproxy/haproxy.cfg#L36) |
| `secret-in-config` | Configuration | session secret as a literal value | [platform/k8s/gateway.yaml:58](../corpus/holdout/platform/k8s/gateway.yaml#L58) |
| `secret-in-config` | Configuration | password inside a connection URL | [records-service/config/service.toml:6](../corpus/holdout/records-service/config/service.toml#L6) |
| `tls-legacy-version` | Configuration | TLS 1.0 allowed | [claims-portal/src/main/resources/claims-security.xml:23](../corpus/holdout/claims-portal/src/main/resources/claims-security.xml#L23) |
| `tls-legacy-version` | Configuration | listener accepts TLS 1.0 | [fleet-agent/config/agent.toml:14](../corpus/holdout/fleet-agent/config/agent.toml#L14) |
| `tls-legacy-version` | Rust | TLS 1.0 allowed for the site mirror | [fleet-agent/updater/src/download.rs:32](../corpus/holdout/fleet-agent/updater/src/download.rs#L32) |
| `tls-legacy-version` | PHP | TLS 1.0 allowed | [membership-site/src/Http/Client.php:45](../corpus/holdout/membership-site/src/Http/Client.php#L45) |
| `tls-verification-disabled` | Configuration | every certificate trusted when the local profile is active | [claims-portal/src/main/resources/application.yml:35](../corpus/holdout/claims-portal/src/main/resources/application.yml#L35) |
| `tls-verification-disabled` | Configuration | certificate verification off by a setting | [membership-site/config/services.xml:12](../corpus/holdout/membership-site/config/services.xml#L12) |
| `weak-hash` | Rust | SHA-1 as the digest of a signature | [fleet-agent/updater/src/verify.rs:51](../corpus/holdout/fleet-agent/updater/src/verify.rs#L51) |
| `weak-randomness` | Kotlin | sign-in code from java.util.Random | [claims-portal/src/main/kotlin/com/example/claims/security/TokenService.kt:35](../corpus/holdout/claims-portal/src/main/kotlin/com/example/claims/security/TokenService.kt#L35) |
| `weak-randomness` | Kotlin | CSRF token from java.util.Random seeded with the session id | [claims-portal/src/main/kotlin/com/example/claims/security/TokenService.kt:44](../corpus/holdout/claims-portal/src/main/kotlin/com/example/claims/security/TokenService.kt#L44) |
| `weak-randomness` | Go | anti-replay nonce from math/rand | [fleet-agent/daemon/enroll/identity.go:62](../corpus/holdout/fleet-agent/daemon/enroll/identity.go#L62) |
| `weak-randomness` | C and C++ | rand() fills an authentication challenge | [fleet-agent/token/hwtoken.c:69](../corpus/holdout/fleet-agent/token/hwtoken.c#L69) |

#### Problems reported at info only (1)

The label says problem and the scanner lists the line as inventory.

| Rule | Language | The line | Where |
|---|---|---|---|
| `weak-hash` | Configuration | MD5 password authentication for the database | [records-service/docker-compose.yml:32](../corpus/holdout/records-service/docker-compose.yml#L32) |

#### Reported as a problem, and not one (14)

The scanner reports the line above `info`; the label says inventory or nothing.

| Rule | Language | The line | Where |
|---|---|---|---|
| `ecb-mode` | Java | ECB is only the name the JCA gives RSA transformations; no block mode | [claims-portal/src/main/java/com/example/claims/crypto/KeyStoreManager.java:49](../corpus/holdout/claims-portal/src/main/java/com/example/claims/crypto/KeyStoreManager.java#L49) |
| `hardcoded-secret` | Go | made-up value that only the in-process test server knows | [fleet-agent/daemon/transport/client_test.go:12](../corpus/holdout/fleet-agent/daemon/transport/client_test.go#L12) |
| `pqc-blocked-by-config` | Go | the list that opens here starts with the hybrid group | [fleet-agent/daemon/transport/server.go:47](../corpus/holdout/fleet-agent/daemon/transport/server.go#L47) |
| `private-key-block` | Shell | marker searched by grep, no key | [platform/scripts/provision.sh:18](../corpus/holdout/platform/scripts/provision.sh#L18) |
| `weak-cipher` | C and C++ | named in a log message | [fleet-agent/token/hwtoken.c:33](../corpus/holdout/fleet-agent/token/hwtoken.c#L33) |
| `weak-hash` | JavaScript and TypeScript | name of a scheme in a type, no digest computed | [billing-api/src/auth/credentials.ts:4](../corpus/holdout/billing-api/src/auth/credentials.ts#L4) |
| `weak-hash` | JavaScript and TypeScript | SHA-1 thumbprint of a public key, used as its identifier | [billing-api/src/auth/tokens.ts:23](../corpus/holdout/billing-api/src/auth/tokens.ts#L23) |
| `weak-hash` | Go | MD5 as an identifier to drop repeated batches | [fleet-agent/daemon/transport/client.go:68](../corpus/holdout/fleet-agent/daemon/transport/client.go#L68) |
| `weak-hash` | Rust | MD5 as a transfer checksum; trust comes from the signatures | [fleet-agent/updater/src/download.rs:62](../corpus/holdout/fleet-agent/updater/src/download.rs#L62) |
| `weak-hash` | Shell | a file name with the .md5 extension being removed; nothing is hashed on the line | [membership-site/deploy/deploy.sh:41](../corpus/holdout/membership-site/deploy/deploy.sh#L41) |
| `weak-hash` | PHP | SHA-1 shortens the user agent into an identifier | [membership-site/src/Auth/Session.php:34](../corpus/holdout/membership-site/src/Auth/Session.php#L34) |
| `weak-hash` | Configuration | name of the checksum file only; MD5 is computed by the md5sum command two lines below | [platform/Dockerfile:13](../corpus/holdout/platform/Dockerfile#L13) |
| `weak-hash` | Configuration | file name in a URL only; MD5 is computed by the md5sum command on the next line | [platform/Dockerfile:14](../corpus/holdout/platform/Dockerfile#L14) |
| `weak-hash` | Shell | name of the checksum file being uploaded; MD5 is computed by the md5sum command two lines above | [platform/scripts/provision.sh:38](../corpus/holdout/platform/scripts/provision.sh#L38) |

#### Inventory entries not listed (4)

The label says inventory and the scanner reports nothing on the line.

| Rule | Language | The line | Where |
|---|---|---|---|
| `weak-hash` | Rust | SHA-1 of a URL as a cache file name | [fleet-agent/updater/src/download.rs:40](../corpus/holdout/fleet-agent/updater/src/download.rs#L40) |
| `weak-hash` | PHP | SHA-1 as the content identifier of an upload | [membership-site/src/Uploads/Storage.php:30](../corpus/holdout/membership-site/src/Uploads/Storage.php#L30) |
| `weak-hash` | PHP | MD5 checksum of a stored file | [membership-site/src/Uploads/Storage.php:38](../corpus/holdout/membership-site/src/Uploads/Storage.php#L38) |
| `weak-hash` | Configuration | SHA-1 as a cache key | [platform/.github/workflows/deploy.yml:21](../corpus/holdout/platform/.github/workflows/deploy.yml#L21) |

#### Listed, with nothing to list (2)

The scanner reports the line at `info`; the label says nothing to report.

| Rule | Language | The line | Where |
|---|---|---|---|
| `pqc-adoption` | Python | a name written in the manifest; no post-quantum call | [records-service/worker/backup.py:28](../corpus/holdout/records-service/worker/backup.py#L28) |
| `weak-hash` | Rust | name of an HTTP header | [fleet-agent/updater/src/download.rs:55](../corpus/holdout/fleet-agent/updater/src/download.rs#L55) |

## Limits

- The corpus is synthetic and written by the maintainers of the scanner. It has the cases they thought of. The numbers say which known cases work, and whether a version is better or worse than the one before. On other code the scanner meets cases nobody wrote down, so expect it to be wrong more often than here.
- The rules are corrected against the `calibration` set, so its numbers are the best case. The `holdout` set is the one to read for code the rules were not corrected against. It is synthetic too, and small, and written for this project: code from elsewhere can still be harder.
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
