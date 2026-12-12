# CI examples

Copy-and-adapt recipes that run `scoras-pqc scan` in continuous integration,
keep the reports as artifacts and fail the build on high-priority findings.
On GitHub, the action at the repository root does the same in one step
(`uses: scoras-labs/scoras-pqc@v0.3.0`; see
[USAGE.md](../../docs/USAGE.md#continuous-integration)).

| File | Platform |
|---|---|
| [`github-actions.yml`](github-actions.yml) | GitHub Actions (prebuilt binary, checksum verified, job summary) |
| [`gitlab-ci.yml`](gitlab-ci.yml) | GitLab CI |
| [`azure-pipelines.yml`](azure-pipelines.yml) | Azure Pipelines |
| [`pre-commit-config.yaml`](pre-commit-config.yaml) | pre-commit hook (local) |

Adopting it in an existing codebase:

1. Run without `--fail-on` first and read the report.
2. Record today's findings in a baseline (`--write-baseline pqc-baseline.json`),
   commit it and add `--baseline pqc-baseline.json`, so only new findings fail
   the build (see [USAGE.md](../../docs/USAGE.md#baselines)). Keep reviewed
   exceptions in `.pqcignore` or as inline suppressions, each with a reason.
3. Turn on `--fail-on high`, and later `--fail-on medium`.

The GitHub Actions recipe also uploads `findings.sarif` to code scanning
(see [USAGE.md](../../docs/USAGE.md#sarif-for-code-scanning)).

All recipes pin a release (`0.2.0`) and verify its SHA-256 checksum. Update the
version deliberately after reading the [changelog](../../CHANGELOG.md).
