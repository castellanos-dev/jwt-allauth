---
name: merge-branch
description: "Preview or integrate a source branch into the current jwt-allauth branch. Check conflicts and interactions between both sides. Default to a report."
---

# Integrate a branch

The source comes **into the current branch**. Default source is `develop`.
A report needs no previous review, installed package or network access.
Do not start a PR review, commit, push or publish as a side effect.

## Preview

Use the trusted checkout's [Git helper](../../../scripts/branch_context.py)
at the repository root. Supply the source ref as one argument.

```bash
python scripts/branch_context.py merge develop --report
```

The helper prefers a locally available remote-tracking branch. Use
`refs/heads/NAME` for an explicit local branch. Record the source, destination,
both SHAs, common ancestor and pending changes. The report covers committed
trees only. A successful command can report conflicts. If the source is
already integrated, say so and stop. If Git lacks `merge-tree --write-tree`,
report the missing preview capability and inspect both diffs without merging.

Read `git diff -M MERGE_BASE HEAD_SHA` and `git diff -M MERGE_BASE SOURCE_SHA`
with the returned IDs. Investigate interactions introduced by the combination.

- Check conflicts and shared files first. For disjoint files, trace renamed
  symbols, callers, settings and consumers across the two sides. Check for
  competing implementations of the same behaviour.
- Follow session writers and [transaction boundaries](../../rules/testing.md)
  when one side changes state that the other issues, consumes or revokes.
- Check [public contracts](../../rules/surface.md) across settings, serializers,
  clients, optional extras, generated projects and consumer migrations.
  Check release metadata, docs and compiled translations when relevant.

Report each interaction with evidence from both sides, the affected contract
and a proposed resolution. Identify unverified areas. A clean textual merge
alone cannot confirm compatibility. Keep unrelated defects separate.

## Apply locally

Only for an explicit integration request. Confirm the requested destination
is checked out. Refresh the requested remote source before applying a remote
merge and repeat the preview if its tip moved. Preserve local changes. The
helper blocks paths in `ignored_collisions`, including file/directory collisions.
Keep ignored files intact and explain the overlap instead of forcing a merge. If a
resolution would change a public contract without a clear intent, leave that
decision open. Use the actual branch name and full SHAs from the preview.

```bash
python scripts/branch_context.py merge develop --apply BRANCH HEAD_SHA SOURCE_SHA
```

The helper starts a local merge without committing. A conflict can leave a
merge in progress. Inspect `git status` and `git ls-files -u` before proceeding.
Resolve only the merge you started. Preserve both sides' intended behaviour,
stage resolved paths individually and verify the combined diff with
`git diff --cached --check`. Run the affected tests per [AGENTS.md](../../../AGENTS.md).
Report unresolved conflicts, checks, the resulting Git state and any actions
still needed. Never retry by discarding changes or selecting an entire side.
