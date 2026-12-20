"""Integration fixtures: real PostgreSQL, dropped/recreated per session.
A locally generated RSA keypair stands in for the enterprise IdP: its
public half is published as JWKS, tests sign ID tokens with the private
half. No mocks of the database or the crypto."""
import base64
import json
import time

import jwt
import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from gatehouse import config, db
from gatehouse.api import app

ADMIN_DSN = "host=/var/run/postgresql dbname=postgres user=root"
TEST_DSN = "host=/var/run/postgresql dbname=gatehouse_test user=root"
ADMIN = {"X-Admin-Key": "dev-admin-key"}

_idp_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KID = "test-idp-1"


def _b64u(n):
    return base64.urlsafe_b64encode(
        n.to_bytes((n.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()


def jwks_json():
    pub = _idp_key.public_key().public_numbers()
    return json.dumps({"keys": [{"kty": "RSA", "kid": KID, "use": "sig",
                                 "alg": "RS256", "n": _b64u(pub.n), "e": _b64u(pub.e)}]})


def sign_token(email="ada@example.com", exp_offset=3600, issuer=None, audience=None, **extra):
    now = int(time.time())
    claims = {"sub": "idp-user-1", "email": email, "name": "Ada",
              "iss": issuer or config.OIDC_ISSUER,
              "aud": audience or config.OIDC_AUDIENCE,
              "iat": now, "exp": now + exp_offset,
              "groups": ["engineers"], **extra}
    return jwt.encode(claims, _idp_key, algorithm="RS256", headers={"kid": KID})


@pytest.fixture(scope="session", autouse=True)
def test_database():
    admin = psycopg.connect(ADMIN_DSN, autocommit=True)
    admin.execute("DROP DATABASE IF EXISTS gatehouse_test")
    admin.execute("CREATE DATABASE gatehouse_test")
    admin.close()
    db.init_schema(TEST_DSN)
    config.DSN = TEST_DSN
    config.OIDC_JWKS_JSON = jwks_json()
    yield


@pytest.fixture()
def client():
    return TestClient(app)


def make_user(client, user_name="ada@example.com", department="engineering"):
    r = client.post("/scim/v2/Users", headers=ADMIN, json={
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": user_name, "displayName": "Ada Lovelace",
        "externalId": f"ext-{user_name}", "department": department,
        "emails": [{"value": user_name, "primary": True}], "active": True})
    assert r.status_code == 201, r.text
    return r.json()
