# Public contracts and upgrades

Review the package as used by an existing installation and a freshly
generated project. Match the baseline to the release a consumer has installed.
Use [check-upgrade](../skills/check-upgrade/SKILL.md) when testing continuity.

## Compatibility

- Trace a setting through [startup](../../jwt_allauth/apps.py), runtime reads,
  checks, [generated settings](../../jwt_allauth/bin/jwt_allauth.py) and docs.
  Test absent, explicit and legacy values, including partial `SIMPLE_JWT` or DRF
  configuration. Preserve existing aliases and custom adapter or serializer
  signatures. Give actionable startup diagnostics with stable IDs and no
  database dependency.
- Compare URL paths and names, methods, headers, request fields, statuses,
  response shapes, error codes, cookie attributes, redirects and JWT claims.
  Check the OpenAPI contract both with and without the schema extra. Flag any
  client change, including a new required header on an existing request.
- Inspect migration requirements for all model, index and constraint changes.
  Consumers generate migrations. Verify old rows and outstanding credentials
  remain readable under the agreed upgrade policy. Record any backfill,
  session invalidation or administrator action explicitly.
- Compare core and optional imports, routes and package metadata. Test an
  isolated installation without extras when changing feature detection.
  Follow [dependency policy](../../pyproject.toml) and flag raised floors or
  conflicts. Check the installed package outside the checkout.

## What users are promised

Settings belong in [configuration](../../docs/source/configuration.settings_py.rst)
and [release notes](../../docs/source/release_notes.rst). Update the relevant
feature page, [API reference](../../docs/source/api_endpoints.rst), examples
and generated project when affected. Distinguish changes that apply on
upgrade from new choices. Preserve historical notes and document corrections
in the current entry.

Cross-check claims and comparisons in [README](../../README.md) and the
[docs index](../../docs/source/index.rst). Cite external comparisons. Describe
installation with this package's extras. Ensure new pages are reachable and
old links keep working. Align release metadata with the docs. For changes to
translated text, follow the catalogue and packaging checks in
[CONTRIBUTING.md](../../CONTRIBUTING.md).
