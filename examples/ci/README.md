# CI examples

Copy-and-adapt recipes that run `scoras-pqc scan` in continuous integration,
keep the reports as artifacts and fail the build on high-priority findings.

| File | Platform |
|---|---|
| [`github-actions.yml`](github-actions.yml) | GitHub Actions (prebuilt binary, checksum verified, job summary) |
| [`gitlab-ci.yml`](gitlab-ci.yml) | GitLab CI |
| [`azure-pipelines.yml`](azure-pipelines.yml) | Azure Pipelines |
| [`pre-commit-config.yaml`](pre-commit-config.yaml) | pre-commit hook (local) |

Adopting it in an existing codebase:

1. Run without `--fail-on` first and read the baseline report.
2. Add a reviewed `.pqcignore` for accepted findings, each with a comment
   (see [USAGE.md](../../docs/USAGE.md#ignoring-findings-pqcignore)).
3. Turn on `--fail-on high`, and later `--fail-on medium`.

All recipes pin a release (`0.1.0`) and verify its SHA-256 checksum. Update the
version deliberately after reading the [changelog](../../CHANGELOG.md).
