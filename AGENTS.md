# AGENTS.md — rules for any coding agent in this repository

This is the cross-agent instructions file (the `AGENTS.md` convention, read by
Codex, Cursor, Gemini CLI and Claude Code alike). If you are an AI agent working
in this repository, follow these rules. Read `docs/DESIGN.md`,
`docs/ROADMAP.md` and `docs/BUILD_PLAN.md` first.

Project: **Scoras PQC**, an open-source (Apache-2.0) post-quantum readiness
scanner by Scoras Digital. Primary language: **Rust**.

## Non-negotiable rules

1. **Never write cryptography.** No new primitive (cipher, KEM, hash, signature).
   Use only audited libraries (rustls, aws-lc-rs, RustCrypto). This tool analyzes
   and advises; it does not implement crypto.
2. **`scan` is read-only.** Never modify, move, or delete files in the target.
3. **`scan` is offline.** No network access. Only `tls` and `ssh` open a
   connection, and only to the hosts the user passes to the command, as arguments
   or in a file named by `--hosts`, and never to hosts taken from the project's
   files. Both have a size limit and a timeout. `tls` does the handshake only and
   sends no data. `ssh` sends only its identification line and reads the server's
   banner and `SSH_MSG_KEXINIT`; it never authenticates or completes a key
   exchange. **Zero telemetry:** no command reports usage, checks for updates or
   contacts any other server. `tests/offline.rs` and the `offline` CI job enforce
   this; keep them green.
4. **No external runtime dependency.** Nothing that requires Python or OpenSSL
   installed on the user's machine. One binary, static on Linux: prefer a `musl`
   target so it runs on any Linux distribution.
5. **Secrets are redacted in output.** Show file and line, never the value.
6. **No automatic migration.** The tool never changes code. If a later version
   helps with migration, it only proposes a diff, with external validation and
   human review.
7. **Never promise certainty.** Every report states that detection is
   pattern-based with false positives, and that this is not a certification or
   audit.

## Brand

- Keep the **Scoras** name across modules, output strings, and docs.
- Copyright holder in `LICENSE`/`NOTICE`: Scoras Tecnologia Digital LTDA.
- "Scoras" is a trademark; derivative works may not use it in their name/branding.

## Public content

Everything in this repository is public: files, code comments, user-facing
strings, test fixtures, examples, commit messages, pull requests, issues and
release notes. In all of them:

1. **Name no company or organization** other than Scoras Digital (Scoras
   Tecnologia Digital LTDA). Do not compare Scoras PQC with other projects or
   products. Use RFC 2606 names (`example.com`, `example.org`, `.invalid`) for
   hosts in examples, tests and fixtures.
2. **Name no researcher or other individual.** Cite the standard or the official
   document instead.
3. **Publish no scan or probe result about a real third-party system.**
4. **Keep the text about the project:** no personal goals, marketing or
   positioning.

Technical vocabulary is not a mention: names of standards and the bodies that
publish them (NIST, IETF, ISO, public regulators), protocols, algorithms
(including those named after people), file formats, the software that findings
and remediations refer to (libraries, runtimes, servers, with the versions that
matter), and the platforms and tools Scoras PQC runs on, depends on or
integrates with.

## How to work

- One step of `docs/BUILD_PLAN.md` at a time, each on its own branch and commit.
- Every step ends with `cargo build`, `cargo test`, `cargo clippy` and
  `cargo fmt --check` green. Do not advance with a red test.
- Every new detection rule ships with at least one positive and two negative
  fixtures.
- When touching an output format (SARIF, CBOM), validate against the official
  schema.
- User-facing strings in English; a Portuguese translation lives under
  `docs/pt-BR/` and `i18n`. Code comments may be in English.
- Do not add a dependency without need; justify it in the commit message.

## Commit attribution

Do not add `Co-Authored-By:` trailers or "generated with" footers for AI tools
to commits or pull requests. The person who signs off the commit
(`git commit -s`) is its author and is responsible for it.
