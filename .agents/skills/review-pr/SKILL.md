---
name: review-pr
description: "Review a jwt-allauth branch or PR against its base, read-only. Report regressions, consumer impact and any gaps in coverage."
---

# Review a branch

Review only. Leave edits, commits, publication and issue creation to a separate
request. Use the requested base, otherwise the PR's target when known, then
`develop`. For a branch name prefer the locally available `origin/<base>`
over the local branch. Honour explicit refs. Resolve the base and head to
commits and state whether freshness was verified. If a ref or common ancestor
is missing, explain what is needed. Never substitute a different target.

For a checked-out branch, use the [Git helper](../../../scripts/branch_context.py)
from the trusted checkout to list the committed range and pending paths
separately. Replace `develop` with the selected base. For a remote PR use the
actual PR head and base, which may differ from this checkout.

```bash
python scripts/branch_context.py review develop
```

Use `git diff --name-status -M BASE...HEAD`, `git diff BASE...HEAD` and
`git log --oneline BASE..HEAD` with the resolved commits. Include both sides
of renames and deletions. Report uncommitted changes separately. If asked
to review those, also inspect staged, unstaged and relevant untracked files.
An empty diff means no committed changes to review. Never approve pending
work on that basis. If the user's candidate is still uncommitted, review its
actual tracked and new files and label the result as a working-tree review.
Keep unrelated local changes outside the verdict.

## Cover the change

For each changed file, check correctness and follow the affected call sites,
including shared helpers and settings. Select applicable reviews by behaviour.

| Change | Review |
| --- | --- |
| Credentials, providers, permissions, session writers, cookies | [Security](../../rules/security.md) |
| Queries, locks, authentication cost, retention | [Efficiency](../../rules/efficiency.md) |
| Settings, endpoints, claims, models, builds, schema, documentation | [Public contracts](../../rules/surface.md) |
| Tests, transaction boundaries and failure paths | [Tests and concurrency](../../rules/testing.md) |

A new session issuer touches all four. For test-only changes, check whether the
assertions detect a real regression. For documentation, compare promises with
code. For tooling and workflows, inspect paths, permissions and validation.
Review unmatched files directly. Distinguish files outside the requested
scope from files left unchecked.

An independent review uses a fresh reader who did not implement the change.
Provide the request, revisions, relevant paths and the rules without prior
verdicts. If that is unavailable, label the result as self-review.

When delegation is requested and available, give each relevant specialist
the same resolved range and relevant paths. Claude definitions are
[security](../../../.claude/agents/jwt-allauth-security-reviewer.md),
[efficiency](../../../.claude/agents/jwt-allauth-efficiency-reviewer.md) and
[public contracts](../../../.claude/agents/jwt-allauth-surface-reviewer.md).
Otherwise apply the linked rules directly. Record the revision of any test evidence.
Do not run untrusted branch code as part of a read-only inspection.

## Report

Confirm each regression against the base. Separate pre-existing issues.
Combine duplicate findings by cause and retain distinct issues on one line.
Order by severity with path and line, evidence, user impact and a concrete
correction or regression test. Label estimates and missing verification.
Keep sensitive details private per [SECURITY.md](../../../SECURITY.md).

Give the range, checks run, skips and coverage gaps. For public changes, include
client, configuration, migration, documentation and release-note impact.
Use BLOCKING for critical issues, CHANGES REQUIRED for high severity,
APPROVED WITH COMMENTS for medium or low only, and APPROVED for a clean
review. With material gaps, report INCOMPLETE alongside any blocking findings.
