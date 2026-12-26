---
name: check-upgrade
description: "Check whether existing django-jwt-allauth consumers can upgrade without changing clients or settings. Exercise old sessions against a candidate wheel."
---

# Check an installed upgrade

Identify the released baseline and the candidate commit or local changes.
Review [public contracts](../../rules/surface.md) for the affected features.
Use separate clean virtual environments with the same Python, Django and
resolved dependencies where possible. Record any differences. Install the
baseline distribution in one and a freshly built candidate wheel in the
other. Confirm both imports come from those environments. A build from a
working branch may still carry the baseline version number. Include
`cryptography` in both environments for RS256. The baseline generator may
use OpenSSL to create keys even when Python lacks RS256 support.

Run the [session check](scripts/session.py) from the repository root with
the two environment interpreters, baseline first.

```bash
python .agents/skills/check-upgrade/scripts/session.py "$BASE_PYTHON" "$CANDIDATE_PYTHON" \
  --baseline-version "$BASE_VERSION" --candidate-version "$CANDIDATE_VERSION"
```

Set the versions to the actual release targets. A same-version rehearsal
validates the procedure only. The helper rejects a shared import location.
The check uses a disposable generated project and SQLite. It creates local
migrations with the baseline and checks for pending model changes under the
candidate. It carries an existing login across processes using the original
project settings, keys and database. It covers the default refresh cookie and
explicit JSON delivery. The script starts no server and installs nothing.

For a new opt-in, also test the enabled path and consumer overrides. For
model changes, inspect the generated migration and old rows separately.
For concurrency, follow [the database guidance](../../rules/testing.md).
Report the exact baseline, candidate, checks run, skips and any required
frontend, backend or deployment action. The session check alone cannot
establish compatibility of every endpoint, provider or browser policy.
