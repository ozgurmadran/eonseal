# Maintaining eonseal

This guide is for maintainers. It covers the GitHub settings and how issues, pull requests, dependency updates,
security reports and changes are tracked. Contributors read [CONTRIBUTING.md](../CONTRIBUTING.md).

## 1. Repository settings (once, after the first push)

**General**
- Default branch: `main`.
- Pull requests: allow "Squash merging" only. Turn on "Always suggest updating pull request branches" and
  "Automatically delete head branches".

**Rules for `main`** (Settings → Rules → Rulesets, or Branches → Branch protection rule)
- Require a pull request before merging, with at least 1 approval. Dismiss stale approvals when new commits are
  pushed.
- Require these status checks to pass (the job names in `.github/workflows/ci.yml`):
  - `checks (ubuntu-latest)`
  - `checks (windows-latest)`
  - `MSRV 1.89 (Linux)`
  - `T2 format conformance (official Go age v1.4 age-inspect)`
  - `Fuzz (short, Linux)`
  - `Miri (Linux)`
- Require branches to be up to date before merging, and require all conversations to be resolved.
- Block force pushes and deletion of `main`.

**Code security** (Settings → Code security)
- **Private vulnerability reporting: on.** [SECURITY.md](../SECURITY.md) depends on it.
- Dependabot alerts and Dependabot security updates: on.
- Secret scanning and push protection: on.

**Actions** (Settings → Actions → General)
- Workflow runs for pull requests from forks: require approval for first-time contributors (or for all outside
  collaborators).
- Workflow permissions: "Read repository contents". The workflows ask for no more than `contents: read`.

**Labels:** create the labels in §2. Without them, the issue templates and Dependabot cannot apply them.

## 2. Labels

| Label | Meaning |
|---|---|
| `bug`, `enhancement`, `documentation`, `question` | Type (GitHub's default labels) |
| `needs-triage` | Set by the issue templates; removed after triage |
| `needs-design` | Needs a change to INTENT.md; a maintainer decides |
| `security-sensitive` | Touches cryptography, key handling, file parsing or the file format; needs a line-by-line review |
| `area:core`, `area:cli`, `area:format`, `area:ci`, `area:docs` | The part of the project involved |
| `dependencies` | Dependency updates (Dependabot sets this label) |
| `blocked` | Waits for something outside the pull request, such as an upstream fix or a decision |
| `good first issue`, `help wanted` | Open for new contributors (GitHub's default labels) |

## 3. Issue triage

Triage new issues at least once a week:

1. Reproduce the problem, or ask for the missing information.
2. Set a type label and an area label, then remove `needs-triage`.
3. Close duplicates and invalid issues with a short reason and a link.
4. Requests that conflict with an INTENT.md rule get `needs-design`. If the change is accepted, it becomes a new
   INTENT.md version with an Appendix B entry before any code is written.
5. If someone reports a vulnerability in public, ask them to use private reporting. Hide or delete the details,
   and open a draft security advisory with the content (§6).

Use GitHub milestones that match INTENT.md §9 (for example `M5 audit`, `M6 age plugin`) to group issues.

## 4. Reviewing pull requests

Check every pull request against this list:

- CI passes on both platforms.
- The template is filled in. Every change that users can notice has a line under `Unreleased` in
  [CHANGELOG.md](../CHANGELOG.md).
- The change follows INTENT.md §7: no `unsafe` code, no weakened lints or tests, no new cryptographic crate, no
  secrets in logs or errors.
- The format is unchanged: `testdata/t4a` and `testdata/t4b` are untouched, and `docs/FORMAT.md` still matches
  INTENT.md K2.
- **Security-sensitive files:** add the `security-sensitive` label and review line by line. These are everything
  in `crates/eonseal-core/src/`, the passphrase and key handling in `crates/eonseal-cli/src/` (`prompt.rs`,
  `paths.rs`, `commands/`), `testdata/`, `deny.toml`, `.cargo/audit.toml`, `Cargo.toml` and `Cargo.lock`. If two
  maintainers exist, both review.
- **Dependency changes:** read the `Cargo.lock` diff. `cargo deny check` and `cargo audit` must pass. After an
  update, copy the new versions into `fuzz/Cargo.lock`, so that the fuzz build uses the same versions as the
  workspace.
- **Merging:** use "Squash and merge". Edit the squash message into the commit message style of CONTRIBUTING.md.
  GitHub appends the pull request number.

## 5. Dependencies

- Dependabot ([.github/dependabot.yml](../.github/dependabot.yml)) opens weekly pull requests for GitHub Actions
  and for crates that are not pinned. It skips the crates pinned by INTENT.md K4 (`age`, `age-core`,
  `aws-lc-rs`, `frodo-kem`) and `aws-lc-sys`, the C library under `aws-lc-rs`.
- Upgrade a pinned crate by hand only:
  1. Review the source diff between the two versions.
  2. Record the review in `cargo vet`.
  3. Run the KATs (T3), the test vectors (T4a, T4b) and T10.
  4. Update INTENT.md K4.
- When `cargo audit` reports an advisory on `main`, triage it the same day. An advisory is never ignored without a
  written reason in `deny.toml` or `.cargo/audit.toml` and the approval of a maintainer.
- The nightly workflow (`.github/workflows/nightly.yml`) runs on `main` only: T1 over 4 GiB and 30 minutes of
  fuzzing per target. Check its result every week.

## 6. Security reports

Reports arrive as draft advisories under Security → Advisories (private vulnerability reporting).

1. Confirm receipt within 7 days, as [SECURITY.md](../SECURITY.md) promises.
2. Assess the report with the reporter in the advisory. Agree a disclosure date: by default 90 days after the
   report, or earlier once the fix is released.
3. Fix the problem in the advisory's temporary private fork. Run the full checks there.
4. Merge the fix, publish the advisory, and request a CVE through GitHub if it applies. Credit the reporter
   unless they want to stay anonymous. Add a `Security` entry to CHANGELOG.md.
5. If the problem lies in `age`, `aws-lc-rs` or `frodo-kem`, report it to that project as well, following its
   security policy.

## 7. Where changes are recorded

| Record | What it holds |
|---|---|
| [CHANGELOG.md](../CHANGELOG.md) | Changes that users can notice, one line per pull request |
| [INTENT.md](../INTENT.md) Appendix B | Design decisions; every design change is a new INTENT.md version |
| [docs/BUILD_REPORT.md](BUILD_REPORT.md) | The report of the first build pass (milestones M0 to M4) |
| Git history | One squash commit per pull request, with the pull request number |
| GitHub issues, milestones and advisories | Open work, plans and security fixes |

## 8. Releases

The release process is not defined yet. Reproducible builds and release signing (M4) are still open
([docs/BUILD_REPORT.md](BUILD_REPORT.md) §6). The "beta" label depends on the acceptance tests in INTENT.md §8.
The "production" label depends on the external audit (M5). Until then, there are no tags or published packages,
and every crate keeps `publish = false`.

When a release process is decided, write its steps here. At a minimum, a release will:

1. move the `Unreleased` entries in CHANGELOG.md to a section with the version and date;
2. raise `version` in the root `Cargo.toml`;
3. create a signed tag `vX.Y.Z`.
