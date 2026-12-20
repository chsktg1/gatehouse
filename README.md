# gatehouse

Enterprise identity provisioning and authorization service: the identity
layer a B2B SaaS needs before an enterprise customer will sign. Python /
FastAPI / PostgreSQL 16.

## What it implements

- **SCIM 2.0 provisioning** (`/scim/v2/Users`, `/scim/v2/Groups`): create,
  filter (`userName eq "..."`), get, PatchOp replace/add/remove, delete,
  409 uniqueness errors in SCIM error format. This is the protocol Okta,
  Entra ID and Google Workspace use to push users and groups into an app.
- **Deprovisioning that actually cuts access**: SCIM `active=false`
  immediately revokes the user's API keys and makes every authorization
  check deny, in the same transaction as the audit event.
- **OIDC relying-party validation** (`POST /oidc/validate`, discovery at
  `/.well-known/openid-configuration`, JWKS at `/oidc/jwks.json`): RS256
  ID tokens verified against the trusted IdP's JWKS by `kid`, with issuer,
  audience and expiry checks, then resolved to the SCIM-provisioned user
  and their roles. A valid token for an unprovisioned user is a 403, not
  an auto-created account.
- **RBAC + ABAC authorization** (`POST /authz/check`): groups double as
  roles; policies bind role -> action/resource glob patterns with
  attribute conditions (`subject.department`, `context.network`, resource
  attributes; eq/in/prefix operators). Explicit deny wins; default is deny.
- **Scoped API keys**: `ghk_...` plaintext returned once, only the SHA-256
  hash stored, per-key scopes, optional expiry, revocation, last-used
  tracking.
- **Append-only audit log**: every provisioning, policy, key, authz and
  OIDC event recorded; a PostgreSQL trigger rejects UPDATE and DELETE on
  the audit table, so history cannot be quietly rewritten.

## Run it

```bash
docker compose up          # Postgres 16 + API on :8000
# or locally, with Postgres running:
pip install -r requirements.txt
python -c "from gatehouse import db; db.init_schema()"
uvicorn gatehouse.api:app --port 8000
python scripts/demo_seed.py   # provision a user/group/policy/key, run checks
```

Admin and SCIM endpoints require `X-Admin-Key` (`GATEHOUSE_ADMIN_KEY`,
default `dev-admin-key`). The trusted IdP is configured with
`GATEHOUSE_OIDC_ISSUER` and `GATEHOUSE_OIDC_JWKS_JSON` (the JWKS document
from the IdP's discovery endpoint).

## Tests

22 pytest integration tests against real PostgreSQL (dropped and recreated
per session, no mocks): SCIM CRUD/filter/conflicts/membership patching,
RBAC allow/default-deny, explicit-deny precedence, ABAC department and
network conditions, deactivation cut-off, API key hashing/scopes/expiry/
revocation/deprovision-revocation, OIDC valid/expired/wrong-issuer/
wrong-audience/tampered/unprovisioned tokens signed by a locally generated
RSA keypair standing in for the IdP, discovery/JWKS, and audit
append-only enforcement.

```bash
pip install -r requirements-dev.txt && pytest
```

## Honest limits

- OIDC validation is real (signature, iss, aud, exp against JWKS), but
  there is no browser authorization-code flow, no refresh tokens, and no
  SAML: SAML assertion handling is not implemented or claimed.
- The JWKS is injected by configuration rather than fetched and cached
  from the IdP's `jwks_uri` with key rotation handling.
- SCIM covers the core User/Group operations enterprise IdPs exercise;
  it is not the full RFC 7644 surface (no bulk, no complex filters, no
  ETags/versioning).
- The admin key is a shared secret seam where a production deployment
  would put the IdP's SCIM bearer token or mTLS.
- Single-tenant: no organization/workspace isolation yet.
