<!--
Thank you for contributing. Please read CONTRIBUTING.md first.
Found a vulnerability? Do not open a pull request; follow SECURITY.md.
-->

## What and why

<!-- What does this change do, and why is it needed? Link the issue, for example "Fixes #123". -->

## Type of change

- [ ] Bug fix
- [ ] New feature or change in behaviour
- [ ] Documentation
- [ ] Tests, CI or tooling
- [ ] Dependency update

## Security-sensitive?

- [ ] This change touches cryptography, key handling, file parsing or the file format.

## Checklist

- [ ] The change follows the MUST and MUST NOT rules in INTENT.md, or I explain below why a rule should change.
- [ ] The `eonseal-h3-v1` format is unchanged: `testdata/t4a` and `testdata/t4b` are untouched.
- [ ] No `unsafe` code, no new cryptographic dependency, and no cryptographic code of our own.
- [ ] No test, lint, limit or CI check was weakened.
- [ ] Tests were added or updated. INTENT.md rules or tests covered (for example K7, T12):
- [ ] `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` and
      `cargo test --workspace` pass locally.
- [ ] If dependencies changed: `cargo deny check` and `cargo audit` pass.
- [ ] CHANGELOG.md has a line under `Unreleased` (for changes that users can notice).
- [ ] The README, `docs/` or SECURITY.md are updated where the change affects them.
- [ ] Everything is written in English.
- [ ] I agree that my contribution is licensed under MIT OR Apache-2.0, as described in CONTRIBUTING.md.

## Notes for reviewers

<!-- Anything that needs special attention, open questions, or how you tested the change by hand. -->
