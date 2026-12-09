# Policy profiles

<!-- Generated from `catalog/policy.toml` by `tests/docs_sync.rs`; do not edit by hand. After changing the policy run `SCORAS_PQC_BLESS=1 cargo test --test docs_sync`. -->

`scan` and `cert` take `--policy PROFILE[,PROFILE]` (and `--policy-date YYYY-MM-DD`, to evaluate as of another day). Each finding that names an algorithm a profile has dates for gets `policy: [{ profile, status, date, source }]`, and the report gets a summary per profile. `status` is `allowed`, `deprecated` or `disallowed` on the day evaluated; `date` is the date that decides it. Reports say "does not meet profile X as of DATE according to SOURCE". A result states what an official document sets for an algorithm; it is not a certification, a conformance claim or an audit. Findings whose algorithm a profile has no rule for are counted as not evaluated. Every date comes from an official document, read on the day shown; where none publishes a date, the profile has none.

## `br-gov`

Brazilian government: ICP-Brasil (DOC-ICP-01.01) and the mapping in docs/pt-BR/BRASIL-LGPD.md

No dates yet: IN ITI 35/2026 adds ML-DSA and ML-KEM to ICP-Brasil and sets no deprecation or prohibition date for any algorithm, and no other official Brazilian document consulted does. Every finding is reported as not evaluated until an official source gives dates.

Sources

| Document | Consulted |
|---|---|
| [Instrução Normativa ITI nº 35, de 30 de janeiro de 2026 (DOC-ICP-01.01, versão 6.0)](https://repositorio.iti.gov.br/instrucoes-normativas/IN2026_35_DOC_ICP_01.01_PQC.htm) | 2026-12-09 |

No dates are defined for this profile; every finding is reported as not evaluated.

## `cnsa-2.0`

NSA CNSA 2.0, Commercial National Security Algorithm Suite 2.0

Covers the quantum-vulnerable public-key algorithms, none of which is in the CNSA 2.0 algorithm tables. AES-128, SHA-256 and the other algorithms outside the suite are not evaluated, because the documents consulted give no dates for them.

Sources

| Document | Consulted |
|---|---|
| [NSA, Commercial National Security Algorithm Suite 2.0 and Quantum Computing Frequently Asked Questions (October 2026, Ver. 2.2), Timeframe](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) | 2026-12-09 |
| [NSA, Announcing the Commercial National Security Algorithm Suite 2.0 (September 2022, Ver. 1.0), Tables I to III](https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF) | 2026-12-09 |

| Algorithms | Deprecated from | Disallowed from | Source |
|---|---|---|---|
| RSA, ECDH, X25519, X448, DH, ECDSA, EdDSA | 2027-01-01 | 2031-12-31 | NSA CNSA 2.0 FAQ |

How the source was read: Deprecated from the date CNSA 2.0 is required in new acquisitions; disallowed from the date CNSA 2.0 algorithms are mandated for use, "unless otherwise noted". The mapping to these two statuses is Scoras PQC's, not the document's.

## `nist-ir-8547`

NIST IR 8547, transition to post-quantum cryptography standards

Covers the quantum-vulnerable public-key algorithms in Tables 2 and 4. Symmetric algorithms and hash functions are not evaluated.

Sources

| Document | Consulted |
|---|---|
| [NIST IR 8547, Transition to Post-Quantum Cryptography Standards (final, October 2026), Tables 2 and 4](https://csrc.nist.gov/pubs/ir/8547/final) | 2026-12-09 |

| Algorithms | Deprecated from | Disallowed from | Source |
|---|---|---|---|
| RSA, ECDH, X25519, X448, DH, ECDSA, EdDSA | 2031-01-01 | 2036-01-01 | NIST IR 8547 |

How the source was read: "Deprecated after 2030" is read as from 2031-01-01 and "disallowed after 2035" as from 2036-01-01.

