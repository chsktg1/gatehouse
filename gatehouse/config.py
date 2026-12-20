import os
DSN = os.environ.get("GATEHOUSE_DSN", "host=/var/run/postgresql dbname=gatehouse user=root")
ADMIN_KEY = os.environ.get("GATEHOUSE_ADMIN_KEY", "dev-admin-key")
# Trusted external IdP: issuer + JWKS document (JSON string) or URL.
# Tests inject a locally generated RSA keypair as a JWKS document, which is
# exactly how a real Okta/Entra/Google JWKS would be consumed.
OIDC_ISSUER = os.environ.get("GATEHOUSE_OIDC_ISSUER", "https://idp.example.test")
OIDC_JWKS_JSON = os.environ.get("GATEHOUSE_OIDC_JWKS_JSON", "")
OIDC_AUDIENCE = os.environ.get("GATEHOUSE_OIDC_AUDIENCE", "gatehouse")
