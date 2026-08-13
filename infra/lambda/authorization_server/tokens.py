"""Access token issuance and validation helpers for the demo Authorization
Server.

The AS signs its own access tokens with its own RSA key pair, stored in
Secrets Manager. This is an ordinary AS-operated signing key -- distinct
from, and unrelated to, the CIMD client-key restrictions in spec Section
4.1, which only govern keys published *by the client* in its own metadata
document. This demo's client is PKCE-only and holds no key at all.
"""
import base64
import json
import os
import time

import boto3
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

SIGNING_KEY_SECRET_ARN = os.environ["SIGNING_KEY_SECRET_ARN"]
ACCESS_TOKEN_TTL_SECONDS = 600
KEY_ID = "cimd-demo-as-key-1"

_secretsmanager = boto3.client("secretsmanager")
_cached_key = None


def get_signing_key():
    """Fetch (and lazily generate, on first invocation) the AS's RSA
    signing key from Secrets Manager. Cached per Lambda execution
    environment."""
    global _cached_key
    if _cached_key is not None:
        return _cached_key

    secret_value = _secretsmanager.get_secret_value(SecretId=SIGNING_KEY_SECRET_ARN)
    raw = secret_value.get("SecretString", "")

    try:
        private_key = serialization.load_pem_private_key(raw.encode(), password=None)
    except ValueError:
        # No valid PEM key has been generated yet -- CDK's Secret construct
        # provisions the secret with an auto-generated random placeholder
        # string (never an empty string, and never valid PEM), so we
        # detect "not yet initialized" by attempting to parse rather than
        # checking truthiness. Generate a real key now and persist it so
        # subsequent invocations (and JWKS lookups) are consistent.
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        _secretsmanager.put_secret_value(
            SecretId=SIGNING_KEY_SECRET_ARN, SecretString=pem.decode()
        )
        private_key = private_key

    _cached_key = private_key
    return private_key


def _b64url_uint(value: int) -> str:
    length = (value.bit_length() + 7) // 8
    return base64.urlsafe_b64encode(value.to_bytes(length, "big")).rstrip(b"=").decode()


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwks_document(private_key) -> dict:
    public_numbers = private_key.public_key().public_numbers()
    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": KEY_ID,
                "n": _b64url_uint(public_numbers.n),
                "e": _b64url_uint(public_numbers.e),
            }
        ]
    }


def issue_access_token(
    *, signing_key, issuer: str, client_id: str, username: str, scope: str,
    may_act: dict | None = None, act: dict | None = None, audience: str | None = None,
) -> str:
    """Mint a self-signed RS256 JWT access token.

    `iss` MUST match the `issuer` value in this AS's own RFC 8414 metadata
    document (`/.well-known/oauth-authorization-server`) -- a relying
    party that validates `iss` against the discoverable issuer URL would
    otherwise reject every token this AS issues.

    `sub` identifies the authenticated end user who completed the login
    step (see `handler.py`'s `/login`), not the client. Reusing `client_id`
    for `sub` would conflate "who is the resource owner" with "who is the
    client presenting the token" -- and would give every token issued to
    the same client an identical, non-unique subject.

    `may_act` (RFC 8693 Section 4.4) is an optional claim naming a party
    the subject has authorized to act on their behalf -- stamped on the
    *original* access token only when the resource owner explicitly
    consented to delegation on the consent page. Its presence is what a
    downstream token-exchange request is checked against before the AS
    will honor an `actor_token`-less delegation.

    `act` (RFC 8693 Section 4.1) is the complementary claim on an
    *exchanged* token: it identifies the current actor (e.g. the resource
    server) when this token was minted via token exchange rather than the
    original authorization grant. Mutually exclusive with `may_act` in
    this demo -- an original grant carries `may_act` (an authorization to
    delegate), an exchanged token carries `act` (a record that delegation
    happened).

    `audience` (`aud`) restricts a token to the resource server it was
    minted for. The original authorization_code/device_code grants set it
    to the Resource Server's own base URL; an exchanged token (see
    `_token_exchange` in handler.py) sets it to the downstream service's
    URL instead -- both hops are audience-restricted, not just the
    delegation hop, so a token issued for one resource can never be
    replayed at the other even though both are signed by the same AS.
    """
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT", "kid": KEY_ID}
    payload = {
        "iss": issuer,
        "sub": username,
        "client_id": client_id,
        "scope": scope,
        "iat": now,
        "exp": now + ACCESS_TOKEN_TTL_SECONDS,
    }
    if may_act is not None:
        payload["may_act"] = may_act
    if act is not None:
        payload["act"] = act
    if audience is not None:
        payload["aud"] = audience

    signing_input = f"{_b64url(json.dumps(header, separators=(',', ':')).encode())}." \
        f"{_b64url(json.dumps(payload, separators=(',', ':')).encode())}"

    signature = signing_key.sign(
        signing_input.encode(), padding.PKCS1v15(), hashes.SHA256()
    )

    return f"{signing_input}.{_b64url(signature)}"
