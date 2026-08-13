"""Resource Server Lambda handler.

Implements the RFC 9728 (OAuth 2.0 Protected Resource Metadata) side of
the demo:

  - GET /.well-known/oauth-protected-resource/data -> PRM document
  - GET /data (no/invalid Bearer token) -> 401 + WWW-Authenticate
  - GET /data (valid Bearer token, signed by the demo AS) -> 200 + a
    trivial payload plus the decoded token claims, plus (if the token's
    `may_act` claim authorizes this Resource Server) a `downstream`
    section demonstrating RFC 8693 delegation (OBO): this handler
    becomes an OAuth *client* of the demo AS, exchanging the inbound
    token for a new one audience-restricted to the Downstream Service,
    then calls that service and returns its response.

Token validation fetches the AS's JWKS at request time (no caching --
traffic volume in this demo never justifies it), verifies the RS256
signature and expiry, and checks the `aud` claim matches this Resource
Server's own base URL -- audience restriction (RFC 8707/8693) applies to
the original grant here, not just to the token exchanged for the
Downstream Service.
"""
import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

import boto3

AUTHORIZATION_SERVER_URL = os.environ["AUTHORIZATION_SERVER_URL"]
AUTHORIZATION_SERVER_TOKEN_ENDPOINT = os.environ["AUTHORIZATION_SERVER_TOKEN_ENDPOINT"]
RESOURCE_PATH = os.environ["RESOURCE_PATH"]
DOWNSTREAM_SERVICE_URL = os.environ["DOWNSTREAM_SERVICE_URL"]
RESOURCE_SERVER_CLIENT_ID = os.environ["RESOURCE_SERVER_CLIENT_ID"]
RESOURCE_SERVER_CLIENT_SECRET_ARN = os.environ["RESOURCE_SERVER_CLIENT_SECRET_ARN"]

_secretsmanager = boto3.client("secretsmanager")
_cached_client_secret = None


def handle(event, context):
    method = event["requestContext"]["http"]["method"]
    path = event["requestContext"]["http"]["path"]
    base_url = f"https://{event['requestContext']['domainName']}"

    if method == "GET" and path == f"/.well-known/oauth-protected-resource{RESOURCE_PATH}":
        return _prm_document(base_url)
    if method == "GET" and path == RESOURCE_PATH:
        return _data(event, base_url)

    return _json_response(404, {"error": "not_found"})


def _prm_document(base_url):
    return _json_response(
        200,
        {
            "resource": f"{base_url}{RESOURCE_PATH}",
            "authorization_servers": [AUTHORIZATION_SERVER_URL],
            "scopes_supported": ["read"],
        },
    )


def _data(event, base_url):
    auth_header = (event.get("headers") or {}).get("authorization", "")
    if not auth_header.startswith("Bearer "):
        return _unauthorized(base_url)

    token = auth_header[len("Bearer "):]
    claims = _validate_token(token, expected_audience=base_url)
    if claims is None:
        return _unauthorized(base_url)

    return _json_response(
        200,
        {
            "message": "hello from the CIMD demo resource server",
            "token_claims": claims,
            "downstream": _call_downstream_on_behalf_of(token, claims),
        },
    )


def _call_downstream_on_behalf_of(inbound_token, claims):
    """RFC 8693 delegation: if the inbound token's `may_act` claim names
    this Resource Server (i.e. the resource owner checked the consent
    page's delegation checkbox -- see authorization_server/handler.py's
    _consent_page/_may_act_claim), exchange it for a new token
    audience-restricted to the Downstream Service and call it. Returns a
    dict describing the outcome either way, so the demo can show both
    the delegated-success and delegation-not-authorized cases."""
    may_act = claims.get("may_act") or {}
    if may_act.get("client_id") != RESOURCE_SERVER_CLIENT_ID:
        return {
            "authorized": False,
            "message": (
                "The resource owner did not consent to delegation on the "
                "consent page (no may_act claim naming this Resource "
                "Server), so no downstream call was made."
            ),
        }

    exchanged_token, error_body = _exchange_token(inbound_token)
    if exchanged_token is None:
        return {"authorized": True, "error": error_body}

    status, body = _http_get(
        f"{DOWNSTREAM_SERVICE_URL}/downstream",
        headers={"Authorization": f"Bearer {exchanged_token}"},
    )
    if status != 200:
        return {"authorized": True, "error": json.loads(body)}

    return {"authorized": True, "response": json.loads(body)}


def _exchange_token(inbound_token):
    """POST to the AS's /token endpoint with the RFC 8693 token-exchange
    grant, authenticating as the confidential Resource Server client via
    HTTP Basic. Returns (access_token, None) on success or (None,
    decoded_error_body) on failure."""
    client_secret = _get_client_secret()
    credentials = base64.b64encode(
        f"{RESOURCE_SERVER_CLIENT_ID}:{client_secret}".encode()
    ).decode()

    body = urllib.parse.urlencode(
        {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": inbound_token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": DOWNSTREAM_SERVICE_URL,
        }
    ).encode()

    req = urllib.request.Request(
        AUTHORIZATION_SERVER_TOKEN_ENDPOINT,
        data=body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Authorization": f"Basic {credentials}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read())["access_token"], None
    except urllib.error.HTTPError as e:
        return None, json.loads(e.read())
    except Exception as e:
        return None, {"error": "token_exchange_failed", "error_description": str(e)}


def _get_client_secret():
    global _cached_client_secret
    if _cached_client_secret is None:
        _cached_client_secret = _secretsmanager.get_secret_value(
            SecretId=RESOURCE_SERVER_CLIENT_SECRET_ARN
        )["SecretString"]
    return _cached_client_secret


def _http_get(url, *, headers):
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _unauthorized(base_url):
    prm_url = f"{base_url}/.well-known/oauth-protected-resource{RESOURCE_PATH}"
    return {
        "statusCode": 401,
        "headers": {
            "WWW-Authenticate": f'Bearer resource_metadata="{prm_url}"',
            "Content-Type": "application/json",
        },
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

    # Audience restriction (RFC 8707/8693): a token signed by the AS but
    # minted for some other resource (or with no audience at all) must
    # not be accepted here just because the signature is valid -- a valid
    # signature only proves the AS issued *some* token, not that it
    # issued *this* token for *this* resource server. This mirrors the
    # same check the Downstream Service performs on the token it
    # receives via token exchange (see downstream_service/handler.py) --
    # both hops in this demo are audience-restricted, not just the
    # delegation hop.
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
