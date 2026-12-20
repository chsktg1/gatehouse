import psycopg
import pytest

from conftest import ADMIN, TEST_DSN, make_user, sign_token


def make_group(client, name, member_ids=()):
    r = client.post("/scim/v2/Groups", headers=ADMIN, json={
        "displayName": name, "members": [{"value": m} for m in member_ids]})
    assert r.status_code == 201, r.text
    return r.json()


def add_policy(client, role, effect, action, resource, conditions=None):
    r = client.post("/policies", headers=ADMIN, json={
        "role": role, "effect": effect, "action": action,
        "resource": resource, "conditions": conditions or {}})
    assert r.status_code == 201, r.text
    return r.json()


def check(client, user_id, action, resource, **kw):
    r = client.post("/authz/check", headers=ADMIN, json={
        "userId": user_id, "action": action, "resource": resource, **kw})
    assert r.status_code == 200, r.text
    return r.json()


# ---- SCIM provisioning ----
def test_scim_create_and_get_user(client):
    u = make_user(client, "grace@example.com")
    r = client.get(f"/scim/v2/Users/{u['id']}", headers=ADMIN)
    assert r.status_code == 200 and r.json()["userName"] == "grace@example.com"
    assert r.json()["active"] is True


def test_scim_duplicate_username_409(client):
    make_user(client, "dup@example.com")
    r = client.post("/scim/v2/Users", headers=ADMIN,
                    json={"userName": "dup@example.com"})
    assert r.status_code == 409 and r.json()["scimType"] == "uniqueness"


def test_scim_filter_by_username(client):
    make_user(client, "filterme@example.com")
    r = client.get("/scim/v2/Users", headers=ADMIN,
                   params={"filter": 'userName eq "filterme@example.com"'})
    body = r.json()
    assert body["totalResults"] == 1
    assert body["Resources"][0]["userName"] == "filterme@example.com"


def test_scim_requires_admin_key(client):
    assert client.get("/scim/v2/Users").status_code == 401
    assert client.post("/scim/v2/Users", json={"userName": "x@y.z"}).status_code == 401


def test_scim_group_membership_patch(client):
    u = make_user(client, "member@example.com")
    g = make_group(client, "engineers-a")
    r = client.patch(f"/scim/v2/Groups/{g['id']}", headers=ADMIN, json={
        "Operations": [{"op": "add", "path": "members",
                        "value": [{"value": u["id"]}]}]})
    assert [m["value"] for m in r.json()["members"]] == [u["id"]]
    r = client.patch(f"/scim/v2/Groups/{g['id']}", headers=ADMIN, json={
        "Operations": [{"op": "remove", "value": [{"value": u["id"]}]}]})
    assert r.json()["members"] == []


def test_scim_delete_user(client):
    u = make_user(client, "gone@example.com")
    assert client.delete(f"/scim/v2/Users/{u['id']}", headers=ADMIN).status_code == 204
    assert client.get(f"/scim/v2/Users/{u['id']}", headers=ADMIN).status_code == 404


# ---- RBAC / ABAC ----
def test_rbac_allow_and_default_deny(client):
    u = make_user(client, "rbac@example.com")
    make_group(client, "deployers", [u["id"]])
    add_policy(client, "deployers", "allow", "deploy:*", "service:api")
    assert check(client, u["id"], "deploy:prod", "service:api")["allowed"] is True
    denied = check(client, u["id"], "deploy:prod", "service:billing")
    assert denied["allowed"] is False and "default deny" in denied["reason"]


def test_explicit_deny_wins_over_allow(client):
    u = make_user(client, "deny@example.com")
    make_group(client, "admins-a", [u["id"]])
    add_policy(client, "admins-a", "allow", "*", "*")
    add_policy(client, "admins-a", "deny", "billing:delete", "*")
    assert check(client, u["id"], "billing:read", "x")["allowed"] is True
    r = check(client, u["id"], "billing:delete", "x")
    assert r["allowed"] is False and r["reason"] == "explicit deny"


def test_abac_department_and_context_conditions(client):
    eng = make_user(client, "eng@example.com", department="engineering")
    sales = make_user(client, "sales@example.com", department="sales")
    make_group(client, "data-readers", [eng["id"], sales["id"]])
    add_policy(client, "data-readers", "allow", "data:read", "dataset:*",
               {"subject.department": {"eq": "engineering"},
                "context.network": {"in": ["corp-vpn", "office"]}})
    ok = check(client, eng["id"], "data:read", "dataset:users",
               context={"network": "corp-vpn"})
    assert ok["allowed"] is True
    assert check(client, sales["id"], "data:read", "dataset:users",
                 context={"network": "corp-vpn"})["allowed"] is False
    assert check(client, eng["id"], "data:read", "dataset:users",
                 context={"network": "home"})["allowed"] is False


def test_deactivated_user_denied_everything(client):
    u = make_user(client, "offboard@example.com")
    make_group(client, "all-access", [u["id"]])
    add_policy(client, "all-access", "allow", "*", "*")
    assert check(client, u["id"], "anything", "x")["allowed"] is True
    client.patch(f"/scim/v2/Users/{u['id']}", headers=ADMIN, json={
        "Operations": [{"op": "replace", "value": {"active": False}}]})
    r = check(client, u["id"], "anything", "x")
    assert r["allowed"] is False and "deactivated" in r["reason"]


# ---- API keys ----
def make_key(client, user_id, scopes=("read",), ttl=None):
    r = client.post("/api-keys", headers=ADMIN, json={
        "userId": user_id, "name": "ci", "scopes": list(scopes), "ttlDays": ttl})
    assert r.status_code == 201, r.text
    return r.json()


def test_api_key_verify_and_scope(client):
    u = make_user(client, "keys@example.com")
    k = make_key(client, u["id"], scopes=("deploy:read",))
    ok = client.post("/api-keys/verify", json={
        "key": k["key"], "requiredScope": "deploy:read"}).json()
    assert ok["valid"] is True and ok["userName"] == "keys@example.com"
    bad = client.post("/api-keys/verify", json={
        "key": k["key"], "requiredScope": "deploy:write"}).json()
    assert bad["valid"] is False and "scope" in bad["reason"]
    assert client.post("/api-keys/verify",
                       json={"key": "ghk_forged"}).json()["valid"] is False


def test_api_key_stored_hashed_not_plaintext(client):
    u = make_user(client, "hash@example.com")
    k = make_key(client, u["id"])
    with psycopg.connect(TEST_DSN) as conn:
        row = conn.execute("SELECT key_hash FROM api_keys WHERE id=%s",
                           (k["id"],)).fetchone()
    assert k["key"] not in row[0] and len(row[0]) == 64


def test_api_key_revocation(client):
    u = make_user(client, "revoke@example.com")
    k = make_key(client, u["id"])
    assert client.delete(f"/api-keys/{k['id']}", headers=ADMIN).status_code == 200
    r = client.post("/api-keys/verify", json={"key": k["key"]}).json()
    assert r["valid"] is False and r["reason"] == "key revoked"


def test_api_key_expiry(client):
    u = make_user(client, "expiry@example.com")
    k = make_key(client, u["id"], ttl=30)
    with psycopg.connect(TEST_DSN, autocommit=True) as conn:
        conn.execute("UPDATE api_keys SET expires_at=now()-interval '1 day' WHERE id=%s",
                     (k["id"],))
    r = client.post("/api-keys/verify", json={"key": k["key"]}).json()
    assert r["valid"] is False and r["reason"] == "key expired"


def test_deprovisioning_revokes_keys(client):
    u = make_user(client, "leaver@example.com")
    k = make_key(client, u["id"])
    client.patch(f"/scim/v2/Users/{u['id']}", headers=ADMIN, json={
        "Operations": [{"op": "replace", "path": "active", "value": False}]})
    r = client.post("/api-keys/verify", json={"key": k["key"]}).json()
    assert r["valid"] is False
    events = client.get("/audit", headers=ADMIN,
                        params={"event": "user.deprovisioned"}).json()["events"]
    assert any(e["subject"] == u["id"] and e["detail"]["apiKeysRevoked"] == 1
               for e in events)


# ---- OIDC ----
def test_oidc_valid_token_resolves_provisioned_user(client):
    u = make_user(client, "ada@example.com")
    make_group(client, "engineers", [u["id"]])
    r = client.post("/oidc/validate", json={"idToken": sign_token()})
    assert r.status_code == 200, r.text
    assert r.json()["userId"] == u["id"] and "engineers" in r.json()["roles"]


def test_oidc_expired_token_rejected(client):
    r = client.post("/oidc/validate", json={"idToken": sign_token(exp_offset=-60)})
    assert r.status_code == 401


def test_oidc_wrong_issuer_and_audience_rejected(client):
    assert client.post("/oidc/validate", json={
        "idToken": sign_token(issuer="https://evil.example")}).status_code == 401
    assert client.post("/oidc/validate", json={
        "idToken": sign_token(audience="other-app")}).status_code == 401


def test_oidc_tampered_token_rejected(client):
    token = sign_token()
    head, payload, sig = token.split(".")
    forged = f"{head}.{payload[:-2]}xx.{sig}"
    assert client.post("/oidc/validate", json={"idToken": forged}).status_code == 401


def test_oidc_unprovisioned_user_forbidden(client):
    r = client.post("/oidc/validate",
                    json={"idToken": sign_token(email="stranger@example.com")})
    assert r.status_code == 403 and "not provisioned" in r.json()["detail"]


def test_oidc_discovery_and_jwks(client):
    doc = client.get("/.well-known/openid-configuration").json()
    assert doc["id_token_signing_alg_values_supported"] == ["RS256"]
    jwks = client.get("/oidc/jwks.json").json()
    assert jwks["keys"][0]["kid"] == "test-idp-1"


# ---- Audit ----
def test_audit_log_is_append_only(client):
    make_user(client, "audited@example.com")
    events = client.get("/audit", headers=ADMIN,
                        params={"event": "user.provisioned"}).json()["events"]
    assert events
    with psycopg.connect(TEST_DSN, autocommit=True) as conn:
        with pytest.raises(psycopg.errors.RaiseException):
            conn.execute("DELETE FROM audit_log WHERE id=%s", (events[0]["id"],))
        with pytest.raises(psycopg.errors.RaiseException):
            conn.execute("UPDATE audit_log SET event='x' WHERE id=%s",
                         (events[0]["id"],))
