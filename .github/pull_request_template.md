## What and why

<!-- What does this change do, and why? Link the issue it closes. -->

## Checklist

- [ ] `scripts/check.sh` (or `scripts/check.ps1`) passes: build, test, clippy, fmt.
- [ ] No cryptographic primitive is implemented or modified.
- [ ] `scan` stays read-only and offline; `tls` stays handshake-only.
- [ ] New or changed detection rules have positive and negative fixtures in `tests/fixtures/rules/<id>/`.
- [ ] Catalog changes are reflected in `docs/RULES.md` (`SCORAS_PQC_BLESS=1 cargo test --test docs_sync`).
- [ ] User-facing strings are in English, with the Portuguese translation in `src/i18n.rs` or `src/catalog.rs`.
- [ ] No secrets, real keys, internal host names or proprietary code in code, fixtures or docs.
- [ ] `CHANGELOG.md` updated under "Unreleased" for user-visible changes.
- [ ] Commits are signed off (`git commit -s`, DCO), with the GitHub noreply address as author and in `Signed-off-by`.
