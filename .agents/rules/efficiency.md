# Cost of authentication and renewal

Separate the cost per authenticated request, per rotation and per maintenance
run. Report query deltas, lock duration or work as a function of row count.
Label estimates. Use `assertNumQueries` or `CaptureQueriesContext` around the
actual operation, excluding fixtures and login.

- Count authentication and permission queries separately from the view's own
  queries. Preserve the default stateless path. Measure session-check and
  database authentication modes separately. Keep required authorization and
  ownership checks even when they cost a query.
- Inside `user_sessions_lock`, separate work needed to order writes from
  network calls and unrelated computation. Check [transaction guarantees](testing.md)
  before narrowing a lock or changing the order of writes. Account for other
  sessions of the same user waiting on this row.
- Match filters to [model indexes](../../jwt_allauth/tokens/models.py), including
  composite index order. Check actual evaluations of lazy querysets. Use
  `exists()` for existence, `count()` for cardinality and reuse already loaded
  rows where needed. Account for cascades, custom saves and signals when
  estimating bulk writes. Index changes require consumer migrations.
- Check [retention](../../jwt_allauth/tokens/purge.py) for each new stored
  purpose, including expiry and dry runs. Bound provider I/O and avoid
  repeated serialization, password verification or token creation on the
  same request.
- Prefer shared helpers for settings, claims and responses. Runtime reads
  can be intentional for overrides. Check callers before caching or removing
  a helper, including documented extension points and custom serializers.
