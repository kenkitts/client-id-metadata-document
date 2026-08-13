"""Downstream Service Lambda handler.

A stub backend service that the Resource Server calls on the user's
behalf using a token obtained via RFC 8693 token exchange -- this is the
"C" in the classic OBO/delegation shape "resource server A calls backend
service C on behalf of user B" (RFC 8693 Section 1.1).

  - GET /downstream (no/invalid Bearer token) -> 401
  - GET /downstream (valid Bearer token whose `aud` matches this
    service's own base URL) -> 200 + the decoded token claims, so the
    demo can show exactly what the downstream service sees: the original
    subject (`sub`), the actor who exchanged the token on their behalf
    (`act`), and the audience restriction that makes this token unusable
    anywhere else (`aud`)

Token validation fetches the AS's JWKS at request time (no caching, same
as the Resource Server) and verifies both the RS256 signature and the
`aud` claim -- checking `aud` is the entire point of RFC 8707/8693
audience restriction: a token legitimately issued for some other resource
must be rejected here even if its signature is perfectly valid, since a
valid signature alone only proves the AS issued *some* token, not that it
issued *this* token for *this* service.
"""
import base64
import json
import os
import time
import urllib.request

from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

AUTHORIZATION_SERVER_URL = os.environ["AUTHORIZATION_SERVER_URL"]


def handle(event, context):
    method = event["requestContext"]["http"]["method"]
    path = event["requestContext"]["http"]["path"]
    base_url = f"https://{event['requestContext']['domainName']}"

    if method == "GET" and path == "/downstream":
        return _downstream(event, base_url)

    return _json_response(404, {"error": "not_found"})


def _downstream(event, base_url):
    auth_header = (event.get("headers") or {}).get("authorization", "")
    if not auth_header.startswith("Bearer "):
        return _unauthorized()

    token = auth_header[len("Bearer "):]
    claims = _validate_token(token, expected_audience=base_url)
    if claims is None:
        return _unauthorized()

    return _json_response(
        200,
        {
            "message": "hello from the downstream service",
            "token_claims": claims,
        },
    )


def _unauthorized():
    return {
        "statusCode": 401,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps({"error": "unauthorized"}),
    }


def _validate_token(token: str, *, expected_audience: str):
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
    except ValueError:
        return None

    try:
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(sig_b64)
    except (ValueError, json.JSONDecodeError):
        return None

    jwk = _fetch_signing_key(header.get("kid"))
    if jwk is None:
        return None

    public_key = rsa.RSAPublicNumbers(
        e=_b64url_decode_int(jwk["e"]), n=_b64url_decode_int(jwk["n"])
    ).public_key()

    signing_input = f"{header_b64}.{payload_b64}".encode()
    try:
        public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return None

    if payload.get("exp", 0) < int(time.time()):
        return None

    # The audience check: this is what makes the exchange in
    # authorization_server/handler.py's _token_exchange meaningful. A
    # token minted for the Resource Server (no `aud`, or a different one)
    # must not be accepted here just because it carries a valid AS
    # signature -- only a token whose `aud` names this exact service was
    # actually intended to be presented here.
    if payload.get("aud") != expected_audience:
        return None

    return payload


def _fetch_signing_key(kid):
    jwks_url = f"{AUTHORIZATION_SERVER_URL}/.well-known/jwks.json"
    try:
        with urllib.request.urlopen(jwks_url, timeout=5) as response:
            jwks = json.loads(response.read())
    except Exception:
        return None

    for key in jwks.get("keys", []):
        if kid is None or key.get("kid") == kid:
            return key
    return None


def _b64url_decode(data: str) -> bytes:
    padded = data + "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(padded)


def _b64url_decode_int(data: str) -> int:
    return int.from_bytes(_b64url_decode(data), "big")


def _json_response(status_code, body):
    return {
        "statusCode": status_code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(body),
    }
