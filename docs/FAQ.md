# Frequently asked questions

- [General](#general)
- [Results](#results)
- [TLS probe](#tls-probe)
- [Privacy and safety](#privacy-and-safety)
- [Project](#project)

## General

### What does Scoras PQC do?

It finds where a codebase depends on cryptography that a quantum computer will
break (RSA, elliptic curves, Diffie-Hellman) or that is already weak (DES, RC4,
ECB, MD5, SHA-1 in security uses, disabled certificate checks, hard-coded
secrets), and it checks whether TLS endpoints negotiate the hybrid post-quantum
key exchange `X25519MLKEM768`. Each finding has a priority, a remediation and
the NIST reference behind it.

### Why act now, if quantum computers that break RSA do not exist yet?

Because of "harvest now, decrypt later": encrypted traffic recorded today can be
decrypted once such a computer exists. Data that must stay confidential for
years is already exposed if its key exchange is classic. Migrations also take
years, and NIST IR 8547 deprecates quantum-vulnerable public-key algorithms
after 2030 and disallows them after 2035. See [NIST.md](NIST.md).

### Does it fix my code?

No. It reports and recommends. It never changes the scanned files, and it never
implements cryptography. A future version may propose diffs, always validated
externally and reviewed by a human (see the [roadmap](ROADMAP.md)).

### Which languages does it support?

Any text-based source or configuration file: 60+ extensions including Python,
JavaScript/TypeScript, Java, Kotlin, Go, Rust, C/C++, C#, Swift, PHP, Ruby,
shell, PowerShell, SQL, Terraform, YAML, JSON, TOML, nginx/Apache/OpenSSL/SSH
configuration and Dockerfiles. See [USAGE.md](USAGE.md#what-is-scanned).

### Does it need Python, OpenSSL or internet access?

No. It is one binary. `scan` is fully offline; `tls` connects only to the hosts
you name.

## Results

### Why so many findings?

A first scan of a large codebase often shows hundreds, mostly classic
cryptography that is everywhere today. Start with `high`, key exchange first;
use `--format csv` to sort and assign in a spreadsheet; add reviewed
`.pqcignore` entries for what you accept.

### Is a finding always a real problem?

No. Detection is pattern-based: it sees what is written, not what runs, and it
produces false positives. It also misses problems. [ACCURACY.md](ACCURACY.md)
has the measured share of each on a labelled corpus, by rule and by language,
and the lines it gets wrong. Treat each finding as a pointer to review. Please
[report false positives](https://github.com/scoras-labs/scoras-pqc/issues/new?template=false_positive.yml)
so the rules improve.

### Does a clean report mean we are quantum-safe?

No. Cryptography inside compiled dependencies, operating systems, hardware,
managed services and partners is out of view, and pattern matching can miss
unusual code. A clean report means none of the patterns matched.

### What does the severity mean?

Migration priority, not exploitability. `high` first; within a level, key
establishment comes first because of harvest-now-decrypt-later. `info` findings
are context (post-quantum adoption, hybrid endpoints) and never fail a build.

### Why is a secret in my tests reported as low?

Test fixtures are usually throwaway values, but real keys do end up in tests.
Findings under test paths stay visible with low severity in the category
`secret-in-test`.

### Why does a file that mentions ML-KEM get a `fake-pqc` finding?

The file names a post-quantum algorithm but contains no sign of using one
(no encapsulation, key generation, signing or verification call). It may be a
comment, a marketing claim or an unfinished migration. If it is documentation,
ignore it with `.pqcignore`.

## TLS probe

### Is probing an endpoint safe?

The probe performs a normal TLS handshake and sends no application data. Still,
only probe endpoints you own or are authorized to test.

### Our CDN supports post-quantum, but the report says no. Why?

The report shows what the endpoint negotiated with the probe in each round.
Common causes: a hybrid group is configured only on some edge nodes or origins
(the report shows "hybrid in k of n rounds"), the name resolves to a different
service than expected, or a load balancer in front terminates TLS with its own
configuration.

### It says `UnknownIssuer`.

The endpoint uses a certificate from a private CA. Pass the CA certificate with
`--ca ca.pem`. Scoras PQC trusts the Mozilla root store bundled in the binary,
not the operating system's store.

### Does it work through an HTTP proxy?

No, on purpose: a proxy would terminate TLS itself and the report would describe
the proxy, not the endpoint.

### Does it check post-quantum certificates?

It reports the certificate's key and signature algorithm and recognizes ML-DSA
and SLH-DSA. Post-quantum certificates are not yet broadly issued in the public
Web PKI, so key exchange is the first migration step.

## Privacy and safety

### Can a report leak our secrets?

Values that a rule recognizes as a secret, and quoted values that look like a
password or a generated key, are redacted when the finding is created, before
any report is written. A secret that looks like neither (a plain word, a value
with no quotes) can still appear when its line has another finding. Reports also
reveal where weaknesses are, so treat them as sensitive and keep them out of
public places.

### Does Scoras PQC send any data anywhere?

No. There is no telemetry, no update check and no network access in `scan`.
CI checks this on every change: `scan` runs under a system-call trace that must
show no network socket, and inside a network namespace with no interfaces, where
it must produce the same findings.

### Is it safe to let an AI coding agent run it?

`scan` is read-only and offline, and recognized secrets are redacted before they
reach the agent's context, which makes it safe to allowlist. Keep approval on for `tls`.
See [AI-AGENTS.md](AI-AGENTS.md).

## Project

### Who maintains it?

Scoras Digital (Scoras Tecnologia Digital LTDA), with contributions from the
community.

### Can I use it commercially?

Yes. It is licensed under Apache-2.0. The "Scoras" name and logos are
trademarks and are not licensed for use in the name or branding of derivative
works.

### Is it a certification or an audit?

No. It never presents itself as a certifier, and its reports say so. For
high-value systems, have a cryptographer review the migration plan.

### How can I help?

Report false positives, add rules with fixtures, improve docs and translations.
See [CONTRIBUTING.md](../CONTRIBUTING.md).
