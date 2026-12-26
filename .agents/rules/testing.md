# Regression tests and transactions

Use Django's test runner. The [runner](../../runtests.py) puts `tests/` on
the import path for `django_urls` and disables this app's migrations. To run
a subset with the same setup, replace the labels in this example.

```bash
python - <<'PY'
import django
import runtests

runtests.settings.MIGRATION_MODULES = {'jwt_allauth': None}
django.setup()
runner = runtests.get_runner(runtests.settings)(interactive=False)
raise SystemExit(bool(runner.run_tests(['tests.test_session_revocation'])))
PY
```

- Use `SimpleTestCase` for pure settings logic and `TestCase` for ordinary ORM
  work. [TestsMixin](../../tests/mixins.py) supplies the API client, credentials
  and URL helpers for endpoint cases. Call `self.init()` where its fixtures
  are needed. Use a CSRF-enforcing client for cookie checks.
- Exercise the observed contract and stored result. For a bug fix, show the
  assertion that failed on the baseline. For a new option, test omitted,
  explicitly off and on. Use fresh processes for values resolved in
  `AppConfig.ready()` or when URLs are imported.
- Use the local [social provider](../../tests/socialprovider) and in-memory
  mail. Keep network calls and real credentials out of fixtures.

## When requests can overlap

Trace every writer of the same state. For rotation or revocation, check
`user_sessions_lock`, lock ordering and the successor row after commit. For
single-use actions, distinguish validating a credential from atomically
consuming it. Check what remains after rollback and whether an external
effect such as email should wait for commit. Watch for failure counters or
revocations that need to survive a rejected request.

Use separate database connections and `TransactionTestCase` for real commits.
See [concurrency](../../tests/test_session_concurrency.py) and
[bookkeeping](../../tests/test_session_bookkeeping.py). SQLite skips the row
lock assertions. Report them as skipped until run on a backend supporting
`SELECT FOR UPDATE`. On PostgreSQL, use a disposable database and generate
the consumer's migrations before running the relevant tests.

For model or packaging changes also check the installed wheel in a generated
project. The suite cannot verify external migration history or wheel contents.
