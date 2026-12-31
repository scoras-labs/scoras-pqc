# Scoras PQC instructions for coding agents

Copy the block below into the instructions file your coding agent reads, in the
repository you want to check: `AGENTS.md` (Codex CLI, GitHub Copilot coding
agent, Cursor, Devin, OpenCode, Kimi Code, Antigravity and others), `GEMINI.md`
(Gemini CLI), `QWEN.md` (Qwen Code), `CLAUDE.md` (Claude Code) or
`CONVENTIONS.md` (Aider). See [docs/AI-AGENTS.md](../docs/AI-AGENTS.md) for the
per-harness details.

---

```markdown
## Post-quantum readiness (Scoras PQC)

This repository is checked with Scoras PQC (`scoras-pqc`), a read-only, offline
scanner for quantum-vulnerable and weak cryptography.

- Run it with: `scoras-pqc scan --root . --out .scoras-pqc --format json,md -q`
  (`.scoras-pqc/` is in `.gitignore`). Exit code 0 = done, 1 = findings at or
  above `--fail-on`, 2 = execution failure (read stderr), 3 = invalid
  arguments.
- Read `.scoras-pqc/findings.json`. Each finding has `rule`, `severity`
  (migration priority: high, medium, low, info), `file`, `line`, `evidence`,
  `remediation` and NIST `references`. Work from `high` down; within a level,
  key exchange (`ecdh-dh`, `rsa`, `pqc-blocked-by-config`) comes first.
- Secrets are redacted as `[REDACTED]`. Never try to recover, print or log a
  secret value; report the file and line and recommend rotating it.
- Never write cryptographic primitives. Migrate by switching to audited
  libraries and standard algorithms: ML-KEM-768 (FIPS 203), preferably the TLS
  hybrid `X25519MLKEM768`; ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for
  signatures; AES-GCM or ChaCha20-Poly1305 for symmetric encryption.
- Propose cryptographic changes as a diff for human review. Do not change key
  sizes, algorithms or protocol settings silently, and do not suppress findings
  in `.pqcignore` without stating why in the same change.
- Findings are pattern-based and can be false positives. Check the context
  before changing code, and say so when a finding does not apply.
- `scoras-pqc tls HOST` probes a live endpoint (handshake only), and
  `scoras-pqc ssh HOST` reads the algorithms an SSH server offers (no
  authentication). Run them only against hosts the user owns or names
  explicitly.
```
