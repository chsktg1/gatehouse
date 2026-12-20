"""Seed a demo tenant through the public API and run the identity story:
SCIM provision -> group/role -> policy -> authz check -> API key ->
deprovision and watch access die. Assumes the API is running on :8000."""
import httpx

BASE, H = "http://localhost:8000", {"X-Admin-Key": "dev-admin-key"}
c = httpx.Client(base_url=BASE, trust_env=False)

user = c.post("/scim/v2/Users", headers=H, json={
    "userName": "ada@example.com", "displayName": "Ada Lovelace",
    "department": "engineering",
    "emails": [{"value": "ada@example.com", "primary": True}]}).json()
group = c.post("/scim/v2/Groups", headers=H, json={
    "displayName": "deployers", "members": [{"value": user["id"]}]}).json()
c.post("/policies", headers=H, json={
    "role": "deployers", "effect": "allow", "action": "deploy:*",
    "resource": "service:*",
    "conditions": {"context.network": {"in": ["corp-vpn", "office"]}}})
print("authz from corp-vpn:", c.post("/authz/check", headers=H, json={
    "userId": user["id"], "action": "deploy:prod", "resource": "service:api",
    "context": {"network": "corp-vpn"}}).json()["allowed"])
print("authz from home:    ", c.post("/authz/check", headers=H, json={
    "userId": user["id"], "action": "deploy:prod", "resource": "service:api",
    "context": {"network": "home"}}).json()["allowed"])
key = c.post("/api-keys", headers=H, json={
    "userId": user["id"], "name": "ci", "scopes": ["deploy:read"]}).json()
print("key valid:", c.post("/api-keys/verify", json={
    "key": key["key"], "requiredScope": "deploy:read"}).json()["valid"])
c.patch(f"/scim/v2/Users/{user['id']}", headers=H, json={
    "Operations": [{"op": "replace", "value": {"active": False}}]})
print("key after SCIM deprovision:", c.post("/api-keys/verify", json={
    "key": key["key"]}).json())
