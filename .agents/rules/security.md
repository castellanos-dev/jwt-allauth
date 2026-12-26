# Authentication and credential handling

Trace the affected path from the registered URL through permissions, serializer,
adapter, database state and response. Apply the relevant checks to every caller
of a changed helper. Use [SECURITY.md](../../SECURITY.md) for private reporting
and the project's documented trust boundaries.

## Session lifecycle

- Follow issuance through [RefreshToken.for_user](../../jwt_allauth/tokens/tokens.py).
  One successful login creates one whitelisted session. Include registration,
  invitations, social login and MFA completion where relevant. Check device
  metadata via `get_user_agent` and cookie/body delivery via `build_token_response`.
- Check account status, verification policy, MFA gate and disabled refresh rows
  before issuing active credentials. Preserve reserved claims, session identity
  and absolute deadlines during rotation. Refresh roles, verification and
  configured attributes from current state. Keep private data out of claims.
- Verify ownership on logout, isolation from other sessions and revocation on
  refresh reuse. Credential changes use
  [revoke_on_credential_change](../../jwt_allauth/revocation.py). Account for
  its opt-out and pending capabilities. Follow [transaction rules](testing.md).
- Distinguish the default stateless access lifetime from the optional
  per-request [session check](../../jwt_allauth/authentication.py). Verify
  which authentication class the consumer actually installed. Single-use
  credentials have their own validation and do not represent sessions.

## Identity and second factors

- Prefer allauth's public adapter and provider operations. Document any
  dependency on internal APIs. Preserve intentional differences such as
  issuing a JWT session without a second password login or Django redirect.
  Recheck the assumptions when dependencies or callers change.
- Compare the effective verification method at startup with the request path,
  including omitted settings, aliases and explicit values. Distinguish proof
  of mailbox control from ordinary account activity. Check invitation ownership,
  provider trust, MFA before durable linking and the last usable login method.
- For temporary credentials check user, purpose, expiration, storage, atomic
  consumption where single-use, and retention. Keep confirmation links that
  tolerate mail scanners distinct from the one-time action they authorize.
- For MFA check both enrollment and active authenticators, custom adapters,
  recovery, existing records and failure handling. Verify confidentiality
  separately from signing. Check both per-challenge and account-wide limits.

## HTTP and evidence

Verify which credential authorizes a request. For cookie-based flows, check
CSRF handling and the effective cookie attributes in both issue and renewal.
Preserve DRF project throttles via `ExtraThrottlesMixin`. Check actual rates,
scopes, cache and allauth limits before claiming a quota is active. Compare
public responses under the configured enumeration policy. Keep errors
translatable and diagnostics free of credentials.

For changes affecting authorization, cite the affected configuration,
expected state, observed state and the regression test. Distinguish a
documented trade-off from a change that weakens its guarantee.
