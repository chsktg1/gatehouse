"""gatehouse API: SCIM 2.0 provisioning, OIDC token validation,
RBAC/ABAC authorization checks, scoped API keys, append-only audit.

Admin/SCIM endpoints require X-Admin-Key (in production this sits behind
the IdP's SCIM bearer token / mTLS; the header check is the seam).
"""
import hashlib
import json
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from . import config, db, oidc, policy

app = FastAPI(title="gatehouse", version="0.1.0")
SCIM_USER = "urn:ietf:params:scim:schemas:core:2.0:User"
SCIM_GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
SCIM_LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"


def require_admin(x_admin_key: str | None):
    if x_admin_key != config.ADMIN_KEY:
        raise HTTPException(401, "admin key required")


def user_resource(u):
    return {
        "schemas": [SCIM_USER], "id": u["id"], "userName": u["user_name"],
        "externalId": u["external_id"], "displayName": u["display_name"],
        "active": u["active"],
        "emails": [{"value": u["email"], "primary": True}] if u["email"] else [],
        "department": u["department"],
        "meta": {"resourceType": "User", "created": str(u["created_at"]),
                 "lastModified": str(u["updated_at"])},
    }


def group_resource(conn, g):
    members = conn.execute(
        "SELECT user_id FROM group_members WHERE group_id=%s", (g["id"],)).fetchall()
    return {"schemas": [SCIM_GROUP], "id": g["id"], "displayName": g["display_name"],
            "externalId": g["external_id"],
            "members": [{"value": m["user_id"]} for m in members],
            "meta": {"resourceType": "Group"}}


def parse_scim_user(body):
    emails = body.get("emails") or []
    email = next((e.get("value") for e in emails if e.get("primary")), None) or \
        (emails[0].get("value") if emails else None)
    return {
        "user_name": body.get("userName"), "external_id": body.get("externalId"),
        "display_name": body.get("displayName"), "email": email,
        "department": body.get("department"),
        "active": body.get("active", True),
    }


@app.get("/healthz")
def healthz():
    with db.connect() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok"}


# ---------------- SCIM Users ----------------
@app.post("/scim/v2/Users", status_code=201)
async def scim_create_user(request: Request, x_admin_key: str | None = Header(None)):
    require_admin(x_admin_key)
    f = parse_scim_user(await request.json())
    if not f["user_name"]:
        raise HTTPException(400, "userName is required")
    uid = str(uuid.uuid4())
    with db.connect() as conn:
        clash = conn.execute("SELECT id FROM users WHERE user_name=%s",
                             (f["user_name"],)).fetchone()
        if clash:
            return JSONResponse(status_code=409, content={
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
                "status": "409", "scimType": "uniqueness",
                "detail": "userName already exists"})
        row = conn.execute(
            """INSERT INTO users(id,user_name,external_id,display_name,email,department,active)
               VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
            (uid, f["user_name"], f["external_id"], f["display_name"],
             f["email"], f["department"], f["active"])).fetchone()
        db.audit(conn, "scim", "user.provisioned", uid, {"userName": f["user_name"]})
    return JSONResponse(status_code=201, content=user_resource(row),
                        media_type="application/scim+json")


@app.get("/scim/v2/Users")
def scim_list_users(filter: str | None = None, startIndex: int = 1, count: int = 100,
                    x_admin_key: str | None = Header(None)):
    require_admin(x_admin_key)
    where, params = "", []
    if filter:
        m = re.fullmatch(r'userName eq "([^"]+)"', filter.strip())
        if not m:
            raise HTTPException(400, 'only filter userName eq "..." is supported')
        where, params = "WHERE user_name=%s", [m.group(1)]
    with db.connect() as conn:
        total = conn.execute(f"SELECT count(*) c FROM users {where}", params).fetchone()["c"]
        rows = conn.execute(
            f"SELECT * FROM users {where} ORDER BY created_at LIMIT %s OFFSET %s",
            params + [count, max(startIndex - 1, 0)]).fetchall()
    return {"schemas": [SCIM_LIST], "totalResults": total, "startIndex": startIndex,
            "itemsPerPage": len(rows), "Resources": [user_resource(r) for r in rows]}


@app.get("/scim/v2/Users/{user_id}")
def scim_get_user(user_id: str, x_admin_key: str | None = Header(None)):
    require_admin(x_admin_key)
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE id=%s", (user_id,)).fetchone()
    if not row:
        raise HTTPException(404, "user not found")
    return user_resource(row)


@app.patch("/scim/v2/Users/{user_id}")
async def scim_patch_user(user_id: str, request: Request,
                          x_admin_key: str | None = Header(None)):
    """SCIM PatchOp: replace active/displayName/department. Deactivation
    (active=false) immediately revokes the user's API keys."""
    require_admin(x_admin_key)
    body = await request.json()
    updates = {}
    for op in body.get("Operations", []):
        if op.get("op", "").lower() != "replace":
            raise HTTPException(400, "only replace operations are supported")
        value = op.get("value") or {}
        if op.get("path"):
            value = {op["path"]: value}
        for k, v in value.items():
            if k in ("active", "displayName", "department"):
                updates[k] = v
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE id=%s", (user_id,)).fetchone()
        if not row:
            raise HTTPException(404, "user not found")
        if "active" in updates:
            conn.execute("UPDATE users SET active=%s, updated_at=now() WHERE id=%s",
                         (bool(updates["active"]), user_id))
            if not updates["active"]:
                revoked = conn.execute(
                    """UPDATE api_keys SET revoked_at=now()
                       WHERE user_id=%s AND revoked_at IS NULL RETURNING id""",
                    (user_id,)).fetchall()
                db.audit(conn, "scim", "user.deprovisioned", user_id,
                         {"apiKeysRevoked": len(revoked)})
        if "displayName" in updates:
            conn.execute("UPDATE users SET display_name=%s, updated_at=now() WHERE id=%s",
                         (updates["displayName"], user_id))
        if "department" in updates:
            conn.execute("UPDATE users SET department=%s, updated_at=now() WHERE id=%s",
                         (updates["department"], user_id))
        db.audit(conn, "scim", "user.updated", user_id, {"fields": sorted(updates)})
        row = conn.execute("SELECT * FROM users WHERE id=%s", (user_id,)).fetchone()
    return user_resource(row)


@app.delete("/scim/v2/Users/{user_id}", status_code=204)
def scim_delete_user(user_id: str, x_admin_key: str | None = Header(None)):
    require_admin(x_admin_key)
    with db.connect() as conn:
        gone = conn.execute("DELETE FROM users WHERE id=%s RETURNING id",
                            (user_id,)).fetchone()
        if not gone:
            raise HTTPException(404, "user not found")
        db.audit(conn, "scim", "user.deleted", user_id, {})
    return JSONResponse(status_code=204, content=None)


# ---------------- SCIM Groups (= RBAC roles) ----------------
@app.post("/scim/v2/Groups", status_code=201)
async def scim_create_group(request: Request, x_admin_key: str | None = Header(None)):
    require_admin(x_admin_key)
    body = await request.json()
    if not body.get("displayName"):
        raise HTTPException(400, "displayName is required")
    gid = str(uuid.uuid4())
    with db.connect() as conn:
        if conn.execute("SELECT id FROM groups WHERE display_name=%s",
                        (body["displayName"],)).fetchone():
            raise HTTPException(409, "group already exists")
        row = conn.execute(
            "INSERT INTO groups(id,display_name,external_id) VALUES (%s,%s,%s) RETURNING *",
            (gid, body["displayName"], body.get("externalId"))).fetchone()
        for m in body.get("members") or []:
            conn.execute("INSERT INTO group_members VALUES (%s,%s) ON CONFLICT DO NOTHING",
                         (gid, m["value"]))
        db.audit(conn, "scim", "group.provisioned", gid,
                 {"displayName": body["displayName"]})
        return JSONResponse(status_code=201, content=group_resource(conn, row),
                            media_type="application/scim+json")


@app.patch("/scim/v2/Groups/{group_id}")
async def scim_patch_group(group_id: str, request: Request,
                           x_admin_key: str | None = Header(None)):
    require_admin(x_admin_key)
    body = await request.json()
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM groups WHERE id=%s", (group_id,)).fetchone()
        if not row:
            raise HTTPException(404, "group not found")
        for op in body.get("Operations", []):
            kind = op.get("op", "").lower()
            raw = op.get("value") or []
            members = raw.get("members", []) if isinstance(raw, dict) else raw
            if isinstance(members, dict):
                members = [members]
            for m in members:
                uid = m.get("value")
                if kind == "add":
                    conn.execute(
                        "INSERT INTO group_members VALUES (%s,%s) ON CONFLICT DO NOTHING",
                        (group_id, uid))
                elif kind == "remove":
                    conn.execute(
                        "DELETE FROM group_members WHERE group_id=%s AND user_id=%s",
                        (group_id, uid))
                else:
                    raise HTTPException(400, f"unsupported op {kind}")
        db.audit(conn, "scim", "group.membership_updated", group_id, {})
        return group_resource(conn, row)


@app.get("/scim/v2/Groups/{group_id}")
def scim_get_group(group_id: str, x_admin_key: str | None = Header(None)):
    require_admin(x_admin_key)
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM groups WHERE id=%s", (group_id,)).fetchone()
        if not row:
            raise HTTPException(404, "group not found")
        return group_resource(conn, row)


# ---------------- Policies + authorization check ----------------
class PolicyIn(BaseModel):
    role: str
    effect: str
    action: str
    resource: str
    conditions: dict = {}


@app.post("/policies", status_code=201)
def create_policy(p: PolicyIn, x_admin_key: str | None = Header(None)):
    require_admin(x_admin_key)
    if p.effect not in ("allow", "deny"):
        raise HTTPException(422, "effect must be allow or deny")
    pid = str(uuid.uuid4())
    with db.connect() as conn:
        conn.execute(
            """INSERT INTO policies(id,role_name,effect,action,resource,conditions)
               VALUES (%s,%s,%s,%s,%s,%s::jsonb)""",
            (pid, p.role, p.effect, p.action, p.resource, json.dumps(p.conditions)))
        db.audit(conn, "admin", "policy.created", pid, p.model_dump())
    return {"id": pid, **p.model_dump()}


class CheckIn(BaseModel):
    userId: str
    action: str
    resource: str
    resourceAttrs: dict = {}
    context: dict = {}


@app.post("/authz/check")
def authz_check(c: CheckIn, x_admin_key: str | None = Header(None)):
    require_admin(x_admin_key)
    with db.connect() as conn:
        user = conn.execute("SELECT * FROM users WHERE id=%s", (c.userId,)).fetchone()
        if not user:
            raise HTTPException(404, "user not found")
        if not user["active"]:
            return {"allowed": False, "reason": "user is deactivated", "matchedPolicies": []}
        roles = [r["display_name"] for r in conn.execute(
            """SELECT g.display_name FROM groups g
               JOIN group_members m ON m.group_id=g.id WHERE m.user_id=%s""",
            (c.userId,)).fetchall()]
        policies = conn.execute("SELECT * FROM policies").fetchall()
        allowed, reason, matched = policy.evaluate(
            policies, roles, c.action, c.resource,
            {"department": user["department"], "userName": user["user_name"]},
            c.resourceAttrs, c.context)
        db.audit(conn, "authz", "authz.checked", c.userId,
                 {"action": c.action, "resource": c.resource, "allowed": allowed})
    return {"allowed": allowed, "reason": reason, "roles": roles,
            "matchedPolicies": matched}


# ---------------- Scoped API keys ----------------
class KeyIn(BaseModel):
    userId: str
    name: str
    scopes: list[str] = []
    ttlDays: int | None = None


@app.post("/api-keys", status_code=201)
def create_key(k: KeyIn, x_admin_key: str | None = Header(None)):
    require_admin(x_admin_key)
    plaintext = "ghk_" + secrets.token_urlsafe(32)
    prefix, digest = plaintext[:12], hashlib.sha256(plaintext.encode()).hexdigest()
    expires = (datetime.now(timezone.utc) + timedelta(days=k.ttlDays)) if k.ttlDays else None
    kid = str(uuid.uuid4())
    with db.connect() as conn:
        user = conn.execute("SELECT * FROM users WHERE id=%s", (k.userId,)).fetchone()
        if not user:
            raise HTTPException(404, "user not found")
        if not user["active"]:
            raise HTTPException(409, "cannot issue keys to a deactivated user")
        conn.execute(
            """INSERT INTO api_keys(id,user_id,name,key_prefix,key_hash,scopes,expires_at)
               VALUES (%s,%s,%s,%s,%s,%s,%s)""",
            (kid, k.userId, k.name, prefix, digest, k.scopes, expires))
        db.audit(conn, "admin", "api_key.created", kid,
                 {"userId": k.userId, "scopes": k.scopes})
    # Plaintext is returned exactly once; only its SHA-256 hash is stored.
    return {"id": kid, "key": plaintext, "prefix": prefix, "scopes": k.scopes,
            "expiresAt": str(expires) if expires else None}


class VerifyIn(BaseModel):
    key: str
    requiredScope: str | None = None


@app.post("/api-keys/verify")
def verify_key(v: VerifyIn):
    digest = hashlib.sha256(v.key.encode()).hexdigest()
    with db.connect() as conn:
        row = conn.execute(
            """SELECT k.*, u.active AS user_active, u.user_name FROM api_keys k
               JOIN users u ON u.id=k.user_id WHERE k.key_prefix=%s""",
            (v.key[:12],)).fetchone()
        def deny(reason):
            db.audit(conn, "api_key", "api_key.verify_failed",
                     row["id"] if row else None, {"reason": reason})
            return {"valid": False, "reason": reason}
        if not row or not secrets.compare_digest(row["key_hash"], digest):
            return deny("unknown key")
        if row["revoked_at"]:
            return deny("key revoked")
        if row["expires_at"] and row["expires_at"] < datetime.now(timezone.utc):
            return deny("key expired")
        if not row["user_active"]:
            return deny("user deactivated")
        if v.requiredScope and v.requiredScope not in row["scopes"] \
                and "*" not in row["scopes"]:
            return deny(f"missing scope {v.requiredScope}")
        conn.execute("UPDATE api_keys SET last_used_at=now() WHERE id=%s", (row["id"],))
        db.audit(conn, "api_key", "api_key.verified", row["id"],
                 {"scope": v.requiredScope})
    return {"valid": True, "userId": row["user_id"], "userName": row["user_name"],
            "scopes": row["scopes"]}


@app.delete("/api-keys/{key_id}")
def revoke_key(key_id: str, x_admin_key: str | None = Header(None)):
    require_admin(x_admin_key)
    with db.connect() as conn:
        row = conn.execute(
            """UPDATE api_keys SET revoked_at=now()
               WHERE id=%s AND revoked_at IS NULL RETURNING id""", (key_id,)).fetchone()
        if not row:
            raise HTTPException(404, "key not found or already revoked")
        db.audit(conn, "admin", "api_key.revoked", key_id, {})
    return {"revoked": True, "id": key_id}


# ---------------- OIDC ----------------
@app.get("/.well-known/openid-configuration")
def discovery(request: Request):
    return oidc.discovery_document(str(request.base_url).rstrip("/"))


@app.get("/oidc/jwks.json")
def jwks():
    if not config.OIDC_JWKS_JSON:
        raise HTTPException(404, "no trusted IdP JWKS configured")
    return json.loads(config.OIDC_JWKS_JSON)


class TokenIn(BaseModel):
    idToken: str


@app.post("/oidc/validate")
def validate_token(t: TokenIn):
    """Validate an IdP-issued ID token and resolve it to a provisioned
    user (by email), returning their roles. This is the SSO login seam:
    signature/issuer/audience/expiry are really verified against JWKS."""
    try:
        claims = oidc.validate_id_token(t.idToken)
    except oidc.OIDCError as e:
        with db.connect() as conn:
            db.audit(conn, "oidc", "oidc.token_rejected", None, {"error": str(e)})
        raise HTTPException(401, str(e))
    with db.connect() as conn:
        user = conn.execute("SELECT * FROM users WHERE email=%s",
                            (claims.get("email"),)).fetchone()
        if not user:
            db.audit(conn, "oidc", "oidc.unprovisioned_user", claims.get("sub"),
                     {"email": claims.get("email")})
            raise HTTPException(403, "user is not provisioned (SCIM) yet")
        if not user["active"]:
            raise HTTPException(403, "user is deactivated")
        roles = [r["display_name"] for r in conn.execute(
            """SELECT g.display_name FROM groups g
               JOIN group_members m ON m.group_id=g.id WHERE m.user_id=%s""",
            (user["id"],)).fetchall()]
        db.audit(conn, "oidc", "oidc.login", user["id"], {"sub": claims.get("sub")})
    return {"userId": user["id"], "userName": user["user_name"], "roles": roles,
            "claims": {"sub": claims.get("sub"), "iss": claims.get("iss"),
                       "groups": claims.get("groups", [])}}


# ---------------- Audit ----------------
@app.get("/audit")
def list_audit(limit: int = 100, event: str | None = None,
               x_admin_key: str | None = Header(None)):
    require_admin(x_admin_key)
    with db.connect() as conn:
        if event:
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE event=%s ORDER BY id DESC LIMIT %s",
                (event, limit)).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT %s", (limit,)).fetchall()
    return {"events": [{"id": r["id"], "actor": r["actor"], "event": r["event"],
                        "subject": r["subject"], "detail": r["detail"],
                        "createdAt": str(r["created_at"])} for r in rows]}
