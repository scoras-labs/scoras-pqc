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

## The `calibration` set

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

## Limits

- The corpus is synthetic and written by the maintainers of the scanner. It has the cases they thought of. The numbers say which known cases work, and whether a version is better or worse than the one before. On other code the scanner meets cases nobody wrote down, so expect it to be wrong more often than here.
- The rules are corrected against the `calibration` set: when the scanner is wrong about one of its lines, the rule can be changed until it is right. Its numbers are the best case, and not an estimate for code the rules were not corrected against.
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
