# Test fixtures

Every static detection rule has a directory under `rules/<rule-id>/`:

- `positive*.<ext>` must produce at least one finding of that rule;
- `negative*.<ext>` must produce none;
- `info*.<ext>` (optional) must produce findings of that rule at info
  severity only: uses that are inventory, not a problem.

`tests/rule_fixtures.rs` enforces both, checks that every static rule in the
catalog has at least one of each, and that every fixture uses a file type the
scanner actually reads. When you add a rule, add its fixtures in the same
change (see `AGENTS.md`).

`secret-in-test/` holds the same value in a test path and in a source path, to
check that the first is reported with low severity and the second with high.

All keys, tokens and passwords in this directory are synthetic values written
for these tests. None of them is, or was ever, a real credential. The AWS
example key is the one published in the AWS documentation.

The repository's own `.pqcignore` excludes this directory from dogfood scans.
