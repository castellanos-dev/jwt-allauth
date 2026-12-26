# django-jwt-allauth

This repository publishes a Django REST Framework library. Applications supply
their own settings, user model, migration history and clients. Check the
version in `pyproject.toml` and the branch under review before using a release
as a baseline. Use the source and tests at that revision. The generated
summaries and vector index under `.pydev/` can predate the code.

## Working on a change

Follow [CONTRIBUTING.md](CONTRIBUTING.md) for setup, package policy, docs and
translations. Use an isolated Python environment. Run `python runtests.py`
from the repository root for the suite. Pick the applicable environments in
[tox.ini](tox.ini) for dependency or Python compatibility.

Read only the guidance relevant to the change.

| Work | Reference |
| --- | --- |
| Sessions, permissions, cookies, MFA or account identity | [Authentication](.agents/rules/security.md) |
| State changes, transaction boundaries or regression tests | [Tests and concurrency](.agents/rules/testing.md) |
| Authentication cost, locks or token retention | [Efficiency](.agents/rules/efficiency.md) |
| Settings, API, dependencies, docs or packaging | [Public contracts](.agents/rules/surface.md) |
| Read-only branch review | [review-pr](.agents/skills/review-pr/SKILL.md) |
| Preview or integrate another branch into the current one | [merge-branch](.agents/skills/merge-branch/SKILL.md) |
| Testing an upgrade between installed versions | [check-upgrade](.agents/skills/check-upgrade/SKILL.md) |

Each skill runs independently. For independent assessments, give each reader
the requested scope and exact revisions without the other reports. Record
the checked revision in each result. Recheck affected conclusions after
a merge or fix changes the candidate. A clean merge, a code review and a
successful consumer upgrade answer different questions.

For a compatible patch, check an existing installation with the new options
omitted. Call out any changes to clients, settings, stored data or dependencies.
Distinguish protection applied on upgrade from protection requiring opt-in.
Report actual checks, skips and remaining uncertainty.

Keep security reports private under [SECURITY.md](SECURITY.md). Use synthetic
accounts. Redact tokens, secrets, cookies and confirmation links from evidence.

## Maintaining these instructions

Edit shared guidance here and in `.agents/`. Claude uses links to this file
and the skills, plus small specialist definitions under `.claude/agents/`.
Windsurf points here. After changing these files, run
`python scripts/check_agent_context.py` and exercise any changed helper. For Git workflows, run
`python -m unittest discover -s scripts -p "test_*.py"` in the repository root.
