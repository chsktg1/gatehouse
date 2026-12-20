"""OIDC relying-party validation against a trusted IdP JWKS.

Verifies RS256 ID tokens: signature via the IdP's published JWKS (kid
selection), issuer, audience and expiry. In production the JWKS JSON comes
from the IdP discovery document's jwks_uri; here it is injected via config
so tests can use a locally generated RSA keypair as a stand-in IdP. No
SAML support is claimed.
"""
import json
import jwt
from jwt.algorithms import RSAAlgorithm
from . import config

class OIDCError(Exception):
    pass

def _key_for_kid(jwks, kid):
    for k in jwks.get("keys", []):
        if k.get("kid") == kid:
            return RSAAlgorithm.from_jwk(json.dumps(k))
    raise OIDCError(f"unknown kid {kid!r}")

def validate_id_token(token, jwks_json=None, issuer=None, audience=None):
    raw = jwks_json if jwks_json is not None else config.OIDC_JWKS_JSON
    if not raw:
        raise OIDCError("no trusted IdP JWKS configured")
    jwks = json.loads(raw)
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as e:
        raise OIDCError(f"malformed token: {e}") from e
    if header.get("alg") != "RS256":
        raise OIDCError("only RS256 is accepted")
    key = _key_for_kid(jwks, header.get("kid"))
    try:
        claims = jwt.decode(
            token, key, algorithms=["RS256"],
            issuer=issuer or config.OIDC_ISSUER,
            audience=audience or config.OIDC_AUDIENCE,
        )
    except jwt.PyJWTError as e:
        raise OIDCError(str(e)) from e
    return claims

def discovery_document(base_url):
    return {
        "issuer": config.OIDC_ISSUER,
        "jwks_uri": f"{base_url}/oidc/jwks.json",
        "id_token_signing_alg_values_supported": ["RS256"],
        "response_types_supported": ["id_token"],
        "subject_types_supported": ["public"],
        "claims_supported": ["sub", "email", "name", "groups", "department"],
    }
