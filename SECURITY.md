# Security policy

Scoras PQC is a security tool, so we hold it to the standard it checks for.
Thank you for helping keep it and its users safe.

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for a
vulnerability.**

Report it privately through GitHub:
[**Report a vulnerability**](https://github.com/scoras-labs/scoras-pqc/security/advisories/new)
(Security tab → "Report a vulnerability"). Only the maintainers can see the
report.

Please include:

- the affected version (`scoras-pqc version`) and platform;
- a description of the issue and its impact;
- steps or a minimal input to reproduce it (synthetic data only, no real
  secrets or proprietary code);
- any suggested fix or mitigation.

## What to expect

| Step | Target |
|---|---|
| Acknowledgement of your report | within 3 business days |
| Initial assessment and severity | within 10 business days |
| Fix or mitigation for confirmed high or critical issues | as fast as possible, normally within 30 days |
| Coordinated disclosure | after a fixed release is available, with credit to you unless you prefer otherwise |

We will keep you informed throughout and agree on a disclosure date with you.

## Supported versions

| Version | Supported |
|---|---|
| Latest release (0.4.x) | Yes |
| Older releases | No; please upgrade |

Before 1.0, fixes are released only for the latest minor version.

## Scope

In scope, for example:

- a secret value appearing in any report or terminal output despite redaction;
- `scan` writing, modifying or deleting anything outside the report directory,
  or opening a network connection;
- `tls` sending application data, connecting to hosts it was not given, or
  accepting an invalid certificate as valid;
- `ssh` sending anything but its identification line, or connecting to hosts it
  was not given;
- injection through reports (Markdown, HTML in Markdown, CSV formulas, SVG)
  from crafted file contents or host names;
- crashes or excessive resource use triggered by crafted input files;
- vulnerabilities in the release process or the published binaries.

Out of scope:

- false positives and missed detections: please use the
  [false positive template](https://github.com/scoras-labs/scoras-pqc/issues/new?template=false_positive.yml);
- vulnerabilities in third-party dependencies that do not affect Scoras PQC
  (report them upstream; we track advisories with `cargo-deny` and `cargo-audit`);
- findings that Scoras PQC reports in your own code: those are its purpose.

## Verifying releases

Release archives come with a `SHA256SUMS` file and GitHub build provenance
attestations. Verify a download with:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify scoras-pqc-<version>-<target>.tar.gz --repo scoras-labs/scoras-pqc
```
