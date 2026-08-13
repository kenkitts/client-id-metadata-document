"""Authorization Server Lambda handler.

Implements a minimal OAuth 2.0 authorization_code + PKCE flow where the
client identifies itself via a Client ID Metadata Document (CIMD) instead
of pre-registration, per draft-ietf-oauth-client-id-metadata-document-02,
plus a simple resource-owner login step so the issued access token has a
real, unique `sub` (subject) claim distinct from `client_id`.

Routes (dispatched on rawPath/method -- see `handle`):
  GET  /.well-known/oauth-authorization-server
  GET  /.well-known/jwks.json
  POST /session      -> (authorization_code flow) validates the CIMD doc +
                         redirect_uri, starts a login session, and returns
                         a freshly generated one-time username/password
                         (this is what the CLI calls first and prints to
                         the terminal -- see cli/demo.py)
  POST /device_authorization -> (device flow, RFC 8628) validates the CIMD
                         doc (no redirect_uri -- device flow has none),
                         mints a device_code/user_code pair, and returns
                         them plus verification_uri/interval/expires_in
  GET  /device       -> renders the user_code entry form
  POST /device       -> validates the submitted user_code, looks up the
                         pending device_authorization record, and starts a
                         login session exactly like POST /session does,
                         tagged with the device_code so approval resolves
                         the device record instead of issuing a redirect
  GET  /login        -> renders the HTML login form for a session
  POST /login        -> validates the submitted username/password
  GET  /authorize     -> renders the consent page for an authenticated
                         session
  POST /authorize     -> handles the "Approve"/"Deny" form submission --
                         for an authorization_code-flow session, issues a
                         code and redirects; for a device-flow session,
                         marks the device_code record approved/denied and
                         renders a plain confirmation page (there is
                         nothing to redirect to -- the device is polling
                         /token on a separate connection)
  POST /token         -> PKCE-only authorization_code grant, the
                         device_code grant (RFC 8628 Section 3.4), and the
                         token-exchange grant (RFC 8693) used by the
                         Resource Server to obtain a downstream-audienced
                         token on the user's behalf (delegation/OBO)

Security checks against the fetched CIMD document (spec Section 8) are
isolated in `cimd.py` and each has an explicit, commented reason -- these
checks are the actual teaching content of this Lambda.

Session flow, and why it is split into /session + /login this way:
  The CLI (not the user's browser) is the only party that can print
  something to the terminal the human running the demo will see *before*
  they are asked to type it into a form. So the CLI calls POST /session
  (authorization_code flow) or POST /device_authorization (device flow)
  directly (no browser involved) to validate the client's CIMD document
  up front and obtain a one-time username/password pair, prints that pair
  to the terminal, and only then hands the user (or, in --auto-approve
  mode, submits itself) a /login URL (or /device URL, for device flow)
  carrying the session_id. This mirrors the "out-of-band user code" shape
  of device authorization grant (RFC 8628) -- a secret is minted
  server-side and relayed through a side channel the human can observe,
  then typed back into the interactive surface, as a simple stand-in for
  real user authentication. The device flow reuses this same login+consent
  machinery: entering the RFC 8628 user_code at /device simply starts a
  login session tagged with the pending device_code, so both flows share
  one authentication and consent implementation.
"""
import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import string
import time
import urllib.parse
import uuid

import boto3
from cryptography.exceptions import InvalidSignature as _InvalidSignature
from cryptography.hazmat.primitives import hashes as _hashes
from cryptography.hazmat.primitives.asymmetric import padding as _padding

from cimd import (
    CimdValidationError,
    fetch_and_validate_cimd_document,
)
from tokens import (
    get_signing_key,
    issue_access_token,
    jwks_document,
)

AUTH_CODES_TABLE_NAME = os.environ["AUTH_CODES_TABLE_NAME"]
LOGIN_SESSIONS_TABLE_NAME = os.environ["LOGIN_SESSIONS_TABLE_NAME"]
DEVICE_CODES_TABLE_NAME = os.environ["DEVICE_CODES_TABLE_NAME"]
SIGNING_KEY_SECRET_ARN = os.environ["SIGNING_KEY_SECRET_ARN"]
RESOURCE_SERVER_CLIENT_SECRET_ARN = os.environ["RESOURCE_SERVER_CLIENT_SECRET_ARN"]
DOWNSTREAM_SERVICE_URL = os.environ["DOWNSTREAM_SERVICE_URL"]
RESOURCE_SERVER_URL = os.environ["RESOURCE_SERVER_URL"]
AUTH_CODE_TTL_SECONDS = 300
LOGIN_SESSION_TTL_SECONDS = 300
DEVICE_CODE_TTL_SECONDS = 300
DEVICE_CODE_POLL_INTERVAL_SECONDS = 5
EXCHANGED_TOKEN_TTL_SECONDS = 120

# Fixed client_id the Resource Server authenticates as when performing RFC
# 8693 token exchange. See cimd_demo/constants.py -- this demo has exactly
# one confidential client, so a fixed identifier (rather than dynamic
# registration or a CIMD document) is sufficient.
RESOURCE_SERVER_CLIENT_ID = "resource-server"

_dynamodb = boto3.resource("dynamodb")
_auth_codes_table = _dynamodb.Table(AUTH_CODES_TABLE_NAME)
_login_sessions_table = _dynamodb.Table(LOGIN_SESSIONS_TABLE_NAME)
_device_codes_table = _dynamodb.Table(DEVICE_CODES_TABLE_NAME)
_secretsmanager = boto3.client("secretsmanager")


def handle(event, context):
    method = event["requestContext"]["http"]["method"]
    path = event["requestContext"]["http"]["path"]
    base_url = f"https://{event['requestContext']['domainName']}"

    if method == "GET" and path == "/.well-known/oauth-authorization-server":
        return _as_metadata(base_url)
    if method == "GET" and path == "/.well-known/jwks.json":
        return _jwks()
    if method == "POST" and path == "/session":
        return _create_session(event, base_url)
    if method == "POST" and path == "/device_authorization":
        return _device_authorization(event, base_url)
    if method == "GET" and path == "/device":
        return _device_get(event)
    if method == "POST" and path == "/device":
        return _device_post(event, base_url)
    if method == "GET" and path == "/login":
        return _login_get(event)
    if method == "POST" and path == "/login":
        return _login_post(event)
    if method == "GET" and path == "/authorize":
        return _authorize_get(event, base_url)
    if method == "POST" and path == "/authorize":
        return _authorize_post(event, base_url)
    if method == "POST" and path == "/token":
        return _token(event)

    return _json_response(404, {"error": "not_found"})


def _as_metadata(base_url):
    return _json_response(
        200,
        {
            "issuer": base_url,
            "authorization_endpoint": f"{base_url}/authorize",
            "token_endpoint": f"{base_url}/token",
            "jwks_uri": f"{base_url}/.well-known/jwks.json",
            "device_authorization_endpoint": f"{base_url}/device_authorization",
            "response_types_supported": ["code"],
            "grant_types_supported": [
                "authorization_code",
                "urn:ietf:params:oauth:grant-type:device_code",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            # This is the flag the CIMD spec (Section 6) defines for an AS
            # to advertise support, so clients can avoid redirecting users
            # to an AS that would reject their CIMD client_id.
            "client_id_metadata_document_supported": True,
        },
    )


def _jwks():
    return _json_response(200, jwks_document(get_signing_key()))


def _generate_credential_char_set():
    # Excludes visually ambiguous characters (0/O, 1/l/I) since a human
    # reads this off a terminal and re-types it into a browser form.
    return "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"


def _validate_client_and_fetch_document(client_id):
    """Shared CIMD document fetch/validation used by both /session
    (authorization_code flow) and /device_authorization (device flow).
    Returns the parsed document, or raises CimdValidationError."""
    return fetch_and_validate_cimd_document(client_id)


def _create_login_session(
    *, client_id, document, scope, ttl_seconds, redirect_uri=None, state=None,
    code_challenge=None, device_code=None, username=None, password=None,
):
    """Creates a LoginSessions row and returns (session_id, username,
    password). Shared by the authorization_code flow's /session and the
    device flow's /device (after user_code verification) -- both need the
    same one-time-credential-then-login-then-consent sequence, differing
    only in what "approval" does at the end (redirect with a code, vs.
    marking a device_code record approved).

    If username/password are given (device flow: the credential was
    already minted and handed to the CLI by /device_authorization, since
    the polling device -- not this browser-facing endpoint -- is the only
    thing able to print it to a terminal), reuse them rather than minting
    a second, different credential the human was never shown.
    """
    session_id = base64.urlsafe_b64encode(uuid.uuid4().bytes).rstrip(b"=").decode()
    if username is None or password is None:
        chars = _generate_credential_char_set()
        username = "user-" + "".join(secrets.choice(chars) for _ in range(6))
        password = "".join(secrets.choice(chars) for _ in range(10))
    now = int(time.time())

    item = {
        "session_id": session_id,
        "username": username,
        "password": password,
        "authenticated": False,
        "client_id": client_id,
        "scope": scope,
        "client_name": document.get("client_name", urllib.parse.urlparse(client_id).hostname),
        "logo_uri": document.get("logo_uri", ""),
        "ttl": now + ttl_seconds,
    }
    # authorization_code-flow fields vs. device-flow marker: exactly one of
    # (redirect_uri/state/code_challenge) or device_code is ever set, and
    # _issue_code_and_redirect / _authorize_post below branch on which.
    if device_code is not None:
        item["device_code"] = device_code
    else:
        item["redirect_uri"] = redirect_uri
        item["state"] = state or ""
        item["code_challenge"] = code_challenge

    _login_sessions_table.put_item(Item=item)
    return session_id, username, password


def _create_session(event, base_url):
    """POST /session

    Called directly by the CLI, never by a browser. Performs the same CIMD
    document + redirect_uri validation that /authorize used to do
    up front, before any credential is minted or shown to anyone, then
    creates a login session and returns a one-time username/password.
    """
    try:
        params = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _json_response(400, {"error": "invalid_request", "error_description": "body must be JSON"})

    client_id = params.get("client_id", "")
    redirect_uri = params.get("redirect_uri", "")
    state = params.get("state", "")
    code_challenge = params.get("code_challenge", "")
    code_challenge_method = params.get("code_challenge_method", "")
    scope = params.get("scope", "")

    if not (client_id and redirect_uri and code_challenge):
        return _json_response(
            400, {"error": "invalid_request", "error_description": "missing required parameter"}
        )
    if code_challenge_method != "S256":
        return _json_response(
            400,
            {
                "error": "invalid_request",
                "error_description": "code_challenge_method must be S256",
            },
        )

    try:
        document = _validate_client_and_fetch_document(client_id)
    except CimdValidationError as e:
        # Per spec Section 5.1, the AS SHOULD abort the authorization
        # request if fetching/validating the CIMD document fails.
        return _json_response(400, {"error": "invalid_client", "error_description": str(e)})

    if redirect_uri not in document.get("redirect_uris", []):
        # Exact-match redirect_uri check (spec Section 4.2 / RFC 9700).
        # This is one of the two negative demos: sending a redirect_uri
        # that doesn't exactly match what's published in the CIMD document
        # is rejected here, before any credential is issued.
        return _json_response(
            400,
            {
                "error": "invalid_redirect_uri",
                "error_description": (
                    f"redirect_uri {redirect_uri!r} is not registered in the "
                    f"client's metadata document"
                ),
            },
        )

    session_id, username, password = _create_login_session(
        client_id=client_id,
        document=document,
        scope=scope,
        ttl_seconds=LOGIN_SESSION_TTL_SECONDS,
        redirect_uri=redirect_uri,
        state=state,
        code_challenge=code_challenge,
    )

    return _json_response(
        200,
        {
            "session_id": session_id,
            "username": username,
            "password": password,
            "login_url": f"{base_url}/login?session_id={urllib.parse.quote(session_id)}",
        },
    )


def _generate_user_code():
    # RFC 8628 Section 5.1: short, human-typeable, limited-entropy is
    # acceptable given rate-limiting and a short TTL. Base20-ish alphabet
    # (uppercase, digits, no ambiguous characters), grouped like the
    # spec's own example ("WDJB-MJHT") for easier manual transcription.
    alphabet = "BCDFGHJKLMNPQRSTVWXYZ0123456789"
    code = "".join(secrets.choice(alphabet) for _ in range(8))
    return f"{code[:4]}-{code[4:]}"


def _device_authorization(event, base_url):
    """POST /device_authorization (RFC 8628 Section 3.1/3.2).

    Device flow has no redirect_uri -- the device polling /token has no
    browser of its own -- so this validates the CIMD document exactly like
    /session does, minus the redirect_uri check, then mints a device_code
    (for the polling device) and user_code (for the human on a separate
    browser) pair.

    Unlike RFC 8628's own response shape, this also mints and returns the
    one-time username/password immediately (rather than waiting for the
    human to enter user_code at /device) -- because the device calling
    this endpoint has no other channel to receive that credential. In a
    real device flow the human authenticates on whatever screen they're
    already using; here, this demo's CLI is the only thing that can print
    a credential to a terminal, so it must be handed back at this step.
    """
    form = _form_body(event)
    get1 = lambda k: (form.get(k) or [""])[0]

    client_id = get1("client_id")
    scope = get1("scope")

    if not client_id:
        return _json_response(
            400, {"error": "invalid_request", "error_description": "missing client_id"}
        )

    try:
        document = _validate_client_and_fetch_document(client_id)
    except CimdValidationError as e:
        # Per spec Section 5.1, the AS SHOULD abort the authorization
        # request if fetching/validating the CIMD document fails -- same
        # rule applies here even though this isn't /session/authorize.
        return _json_response(400, {"error": "invalid_client", "error_description": str(e)})

    device_code = base64.urlsafe_b64encode(uuid.uuid4().bytes + uuid.uuid4().bytes).rstrip(b"=").decode()
    user_code = _generate_user_code()
    chars = _generate_credential_char_set()
    username = "user-" + "".join(secrets.choice(chars) for _ in range(6))
    password = "".join(secrets.choice(chars) for _ in range(10))
    now = int(time.time())

    _device_codes_table.put_item(
        Item={
            "device_code": device_code,
            "user_code": user_code,
            "status": "pending",
            "client_id": client_id,
            "scope": scope,
            "username": username,
            "password": password,
            "client_name": document.get("client_name", urllib.parse.urlparse(client_id).hostname),
            "logo_uri": document.get("logo_uri", ""),
            "ttl": now + DEVICE_CODE_TTL_SECONDS,
        }
    )

    verification_uri = f"{base_url}/device"
    return _json_response(
        200,
        {
            "device_code": device_code,
            "user_code": user_code,
            "verification_uri": verification_uri,
            "verification_uri_complete": f"{verification_uri}?user_code={urllib.parse.quote(user_code)}",
            "expires_in": DEVICE_CODE_TTL_SECONDS,
            "interval": DEVICE_CODE_POLL_INTERVAL_SECONDS,
            "username": username,
            "password": password,
        },
    )


def _device_get(event):
    """GET /device -- the RFC 8628 Section 3.3 verification page. Renders
    a form asking for the user_code (pre-filled if the human arrived via
    verification_uri_complete)."""
    params = event.get("queryStringParameters") or {}
    return _device_page(user_code=params.get("user_code", ""))


def _device_page(*, user_code, error_message=None):
    error_html = (
        f'<p style="color: #b00020">{html.escape(error_message)}</p>' if error_message else ""
    )
    body = f"""<!DOCTYPE html>
<html><head><title>Device sign-in</title></head>
<body style="font-family: sans-serif; max-width: 480px; margin: 40px auto;">
  <h2>Enter the code shown on your device</h2>
  {error_html}
  <form method="POST" action="/device">
    <p><label>Code<br /><input type="text" name="user_code" value="{html.escape(user_code)}"
       autocomplete="off" style="text-transform:uppercase" /></label></p>
    <button type="submit">Continue</button>
  </form>
</body></html>"""
    return {
        "statusCode": 200,
        "headers": {"Content-Type": "text/html; charset=utf-8"},
        "body": body,
    }


def _device_post(event, base_url):
    """POST /device -- verifies the submitted user_code against a pending
    device_authorization record, then starts a login session tagged with
    that device_code, exactly like /session does for the authorization_code
    flow. From here the human goes through the same /login + /authorize
    steps; approval resolves the device_code record instead of redirecting."""
    form = _form_body(event)
    get1 = lambda k: (form.get(k) or [""])[0]
    user_code = get1("user_code").strip().upper()

    result = _device_codes_table.query(
        IndexName="user_code-index",
        KeyConditionExpression="user_code = :uc",
        ExpressionAttributeValues={":uc": user_code},
    )
    items = result.get("Items", [])
    if not items or items[0].get("status") != "pending":
        return _device_page(
            user_code="",
            error_message="That code is invalid or has expired. Please check your device and try again.",
        )

    device_record = items[0]
    device_code = device_record["device_code"]

    try:
        document = _validate_client_and_fetch_document(device_record["client_id"])
    except CimdValidationError as e:
        return _json_response(400, {"error": "invalid_client", "error_description": str(e)})

    session_id, username, password = _create_login_session(
        client_id=device_record["client_id"],
        document=document,
        scope=device_record.get("scope", ""),
        ttl_seconds=LOGIN_SESSION_TTL_SECONDS,
        device_code=device_code,
        username=device_record.get("username"),
        password=device_record.get("password"),
    )

    # Unlike /session's JSON response (read by the CLI before any browser
    # is involved), this is a browser-facing endpoint -- the CLI already
    # printed the username/password when it called /device_authorization,
    # so redirect straight into the same /login page the auth code flow
    # uses.
    return {
        "statusCode": 302,
        "headers": {"Location": f"{base_url}/login?session_id={urllib.parse.quote(session_id)}"},
    }


def _get_session(session_id):
    if not session_id:
        return None
    return _login_sessions_table.get_item(Key={"session_id": session_id}).get("Item")


def _login_get(event):
    params = event.get("queryStringParameters") or {}
    session_id = params.get("session_id", "")
    session = _get_session(session_id)
    if session is None:
        return _json_response(400, {"error": "invalid_request", "error_description": "unknown or expired session"})

    return _login_page(session_id=session_id, client_name=session.get("client_name", ""))


def _login_page(*, session_id, client_name, error_message=None):
    error_html = (
        f'<p style="color: #b00020">{html.escape(error_message)}</p>' if error_message else ""
    )
    body = f"""<!DOCTYPE html>
<html><head><title>Sign in</title></head>
<body style="font-family: sans-serif; max-width: 480px; margin: 40px auto;">
  <h2>Sign in to continue</h2>
  <p>{html.escape(client_name)} wants to access your data. Enter the
  username and password printed to your terminal by the demo CLI.</p>
  {error_html}
  <form method="POST" action="/login">
    <input type="hidden" name="session_id" value="{html.escape(session_id)}" />
    <p><label>Username<br /><input type="text" name="username" autocomplete="off" /></label></p>
    <p><label>Password<br /><input type="password" name="password" autocomplete="off" /></label></p>
    <button type="submit">Sign in</button>
  </form>
</body></html>"""
    return {
        "statusCode": 200,
        "headers": {"Content-Type": "text/html; charset=utf-8"},
        "body": body,
    }


def _login_post(event):
    form = _form_body(event)
    get1 = lambda k: (form.get(k) or [""])[0]

    session_id = get1("session_id")
    username = get1("username")
    password = get1("password")

    session = _get_session(session_id)
    if session is None:
        return _json_response(400, {"error": "invalid_request", "error_description": "unknown or expired session"})

    # Constant-time-ish comparison isn't the point of this demo (the
    # credential is single-use and freshly generated per session), but
    # secrets.compare_digest costs nothing and avoids modeling a timing
    # side channel incorrectly in a teaching artifact.
    if not (
        secrets.compare_digest(username, session["username"])
        and secrets.compare_digest(password, session["password"])
    ):
        return _login_page(
            session_id=session_id,
            client_name=session.get("client_name", ""),
            error_message="Incorrect username or password.",
        )

    _login_sessions_table.update_item(
        Key={"session_id": session_id},
        UpdateExpression="SET authenticated = :true",
        ExpressionAttributeValues={":true": True},
    )

    return {
        "statusCode": 302,
        "headers": {"Location": f"/authorize?session_id={urllib.parse.quote(session_id)}"},
    }


def _authorize_get(event, base_url):
    params = event.get("queryStringParameters") or {}
    session_id = params.get("session_id", "")
    session = _get_session(session_id)
    if session is None:
        return _json_response(400, {"error": "invalid_request", "error_description": "unknown or expired session"})
    if not session.get("authenticated"):
        return _login_page(session_id=session_id, client_name=session.get("client_name", ""))

    return _consent_page(session_id=session_id, session=session)


def _consent_page(*, session_id, session):
    client_id = session["client_id"]
    hostname = urllib.parse.urlparse(client_id).hostname
    client_name = html.escape(session.get("client_name") or hostname)
    logo_uri = session.get("logo_uri")
    logo_html = (
        f'<img src="{html.escape(logo_uri)}" alt="" style="max-height:48px" />'
        if logo_uri
        else ""
    )

    # Per spec Section 8.5: the AS SHOULD display the client_id hostname on
    # the consent screen regardless of whether the fetched metadata is
    # available, since the hostname is the one piece of information the
    # user can trust came from a domain the client actually controls.
    #
    # The delegation checkbox below has no CIMD or RFC 8693 counterpart --
    # it is this demo's own explicit UI for the resource-owner decision
    # that RFC 8693's `may_act` claim (Section 4.4) is meant to express.
    # Leaving it unchecked means the issued token carries no `may_act`,
    # and the resource server's later token-exchange attempt (see
    # _token_exchange) will be rejected -- delegation must be a visible,
    # separate choice, not implied by approving the request at all.
    body = f"""<!DOCTYPE html>
<html><head><title>Authorize {client_name}</title></head>
<body style="font-family: sans-serif; max-width: 480px; margin: 40px auto;">
  {logo_html}
  <h2>{client_name}</h2>
  <p>wants to access your data as <code>{html.escape(session["username"])}</code>.</p>
  <p style="color: #555">Client identity (hostname): <code>{html.escape(hostname)}</code></p>
  <p style="color: #555">Scope requested: <code>{html.escape(session.get("scope", "")) or '(none)'}</code></p>
  <form method="POST" action="/authorize">
    <input type="hidden" name="session_id" value="{html.escape(session_id)}" />
    <p>
      <label>
        <input type="checkbox" name="delegation_consent" value="1" />
        Also allow <code>{RESOURCE_SERVER_CLIENT_ID}</code> to act on your
        behalf when calling other services downstream on your behalf
      </label>
    </p>
    <button type="submit" name="decision" value="approve">Approve</button>
    <button type="submit" name="decision" value="deny">Deny</button>
  </form>
</body></html>"""

    return {
        "statusCode": 200,
        "headers": {"Content-Type": "text/html; charset=utf-8"},
        "body": body,
    }


def _form_body(event) -> dict:
    """Decode an application/x-www-form-urlencoded request body.

    API Gateway HTTP API (v2 payload format) base64-encodes the body
    whenever isBase64Encoded is true -- which it frequently is for
    form-urlencoded POSTs -- so this must be checked rather than assuming
    event["body"] is already plain text.
    """
    raw = event.get("body") or ""
    if event.get("isBase64Encoded"):
        raw = base64.b64decode(raw).decode()
    return urllib.parse.parse_qs(raw)


def _authorize_post(event, base_url):
    form = _form_body(event)
    get1 = lambda k: (form.get(k) or [""])[0]

    session_id = get1("session_id")
    session = _get_session(session_id)
    if session is None:
        return _json_response(400, {"error": "invalid_request", "error_description": "unknown or expired session"})
    if not session.get("authenticated"):
        return _json_response(400, {"error": "login_required", "error_description": "session is not authenticated"})

    approved = get1("decision") == "approve"
    delegation_consent = get1("delegation_consent") == "1"

    if session.get("device_code"):
        return _resolve_device_session(session, approved=approved, delegation_consent=delegation_consent)

    if not approved:
        return _json_response(400, {"error": "access_denied"})
    return _issue_code_and_redirect(session, delegation_consent=delegation_consent)


def _resolve_device_session(session, *, approved, delegation_consent):
    """Device flow's consent resolution (RFC 8628 Section 3.3): there is no
    redirect_uri to send the browser to -- the device is polling /token on
    a separate connection -- so this just marks the device_code record
    approved/denied (with the authenticated username, for approved) and
    shows the human a plain confirmation page.

    `delegation_consent` (this demo's own concept, see _consent_page) is
    stored on the device_code record so _token_device_code can stamp
    `may_act` on the issued token exactly like the authorization_code
    flow's _issue_code_and_redirect does."""
    _device_codes_table.update_item(
        Key={"device_code": session["device_code"]},
        UpdateExpression="SET #status = :status, username = :username, delegation_consent = :dc",
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={
            ":status": "approved" if approved else "denied",
            ":username": session["username"] if approved else "",
            ":dc": approved and delegation_consent,
        },
    )

    message = (
        "You may close this tab and return to your other device."
        if approved
        else "Request denied. You may close this tab."
    )
    return {
        "statusCode": 200,
        "headers": {"Content-Type": "text/html; charset=utf-8"},
        "body": f"<!DOCTYPE html><html><body style='font-family: sans-serif; max-width: 480px; margin: 40px auto;'><h3>{html.escape(message)}</h3></body></html>",
    }


def _issue_code_and_redirect(session, *, delegation_consent):
    code = base64.urlsafe_b64encode(uuid.uuid4().bytes).rstrip(b"=").decode()
    now = int(time.time())

    _auth_codes_table.put_item(
        Item={
            "code": code,
            "client_id": session["client_id"],
            "redirect_uri": session["redirect_uri"],
            "code_challenge": session["code_challenge"],
            "scope": session.get("scope", ""),
            "username": session["username"],
            "delegation_consent": delegation_consent,
            "ttl": now + AUTH_CODE_TTL_SECONDS,
        }
    )

    query = urllib.parse.urlencode({"code": code, "state": session.get("state", "")})
    return {
        "statusCode": 302,
        "headers": {"Location": f"{session['redirect_uri']}?{query}"},
    }


def _token(event):
    form = _form_body(event)
    get1 = lambda k: (form.get(k) or [""])[0]

    grant_type = get1("grant_type")
    if grant_type == "authorization_code":
        return _token_authorization_code(event, get1)
    if grant_type == "urn:ietf:params:oauth:grant-type:device_code":
        return _token_device_code(event, get1)
    if grant_type == "urn:ietf:params:oauth:grant-type:token-exchange":
        return _token_exchange(event, get1)
    return _json_response(400, {"error": "unsupported_grant_type"})


def _token_authorization_code(event, get1):
    code = get1("code")
    code_verifier = get1("code_verifier")
    client_id = get1("client_id")
    redirect_uri = get1("redirect_uri")

    item = _auth_codes_table.get_item(Key={"code": code}).get("Item")
    if item is None:
        return _json_response(400, {"error": "invalid_grant", "error_description": "unknown or expired code"})

    # Single-use: delete immediately on redemption attempt, regardless of
    # outcome, so a leaked/replayed code can never be redeemed twice.
    _auth_codes_table.delete_item(Key={"code": code})

    if item["client_id"] != client_id or item["redirect_uri"] != redirect_uri:
        return _json_response(400, {"error": "invalid_grant", "error_description": "client_id/redirect_uri mismatch"})

    expected_challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    if expected_challenge != item["code_challenge"]:
        return _json_response(400, {"error": "invalid_grant", "error_description": "PKCE verification failed"})

    base_url = f"https://{event['requestContext']['domainName']}"
    access_token = issue_access_token(
        signing_key=get_signing_key(),
        issuer=base_url,
        client_id=client_id,
        username=item["username"],
        scope=item.get("scope", ""),
        may_act=_may_act_claim() if item.get("delegation_consent") else None,
        audience=RESOURCE_SERVER_URL,
    )

    return _json_response(
        200,
        {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 600,
            "scope": item.get("scope", ""),
        },
    )


def _may_act_claim():
    """RFC 8693 Section 4.4 `may_act` claim value naming the resource
    server as the party the resource owner has authorized to act on their
    behalf. Only stamped onto an issued token when the consent page's
    delegation checkbox (see _consent_page) was checked."""
    return {"client_id": RESOURCE_SERVER_CLIENT_ID}


def _token_device_code(event, get1):
    """RFC 8628 Section 3.4/3.5: the device polls this repeatedly with the
    same device_code until the human completes /device + /login +
    /authorize (or the code expires). Unlike the authorization_code grant,
    a "not yet" response (authorization_pending/slow_down) is a normal,
    expected outcome, not an error the client should stop on."""
    device_code = get1("device_code")
    client_id = get1("client_id")

    item = _device_codes_table.get_item(Key={"device_code": device_code}).get("Item")
    if item is None:
        return _json_response(
            400, {"error": "expired_token", "error_description": "unknown or expired device_code"}
        )

    if client_id and item["client_id"] != client_id:
        return _json_response(
            400, {"error": "invalid_grant", "error_description": "client_id mismatch"}
        )

    status = item.get("status", "pending")
    if status == "pending":
        return _json_response(400, {"error": "authorization_pending"})
    if status == "denied":
        _device_codes_table.delete_item(Key={"device_code": device_code})
        return _json_response(400, {"error": "access_denied"})
    if status != "approved":
        return _json_response(400, {"error": "expired_token"})

    # Single-use: delete immediately on redemption, same rationale as the
    # authorization_code grant's single-use auth code.
    _device_codes_table.delete_item(Key={"device_code": device_code})

    base_url = f"https://{event['requestContext']['domainName']}"
    access_token = issue_access_token(
        signing_key=get_signing_key(),
        issuer=base_url,
        client_id=item["client_id"],
        username=item["username"],
        scope=item.get("scope", ""),
        may_act=_may_act_claim() if item.get("delegation_consent") else None,
        audience=RESOURCE_SERVER_URL,
    )

    return _json_response(
        200,
        {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 600,
            "scope": item.get("scope", ""),
        },
    )


def _validate_bearer_jwt(token: str):
    """Verify an RS256 JWT signed by this AS's own signing key and return
    its decoded payload, or None if invalid/expired. Used by the token
    exchange grant to validate the inbound `subject_token` -- unlike the
    other grants, this one receives a *token this AS itself issued* as an
    input, so verification reuses the AS's own key rather than fetching a
    JWKS document over the network the way a resource server would."""
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
    except ValueError:
        return None

    try:
        payload = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(sig_b64)
    except (ValueError, json.JSONDecodeError):
        return None

    signing_key = get_signing_key()
    signing_input = f"{header_b64}.{payload_b64}".encode()
    try:
        signing_key.public_key().verify(
            signature, signing_input, _padding.PKCS1v15(), _hashes.SHA256()
        )
    except _InvalidSignature:
        return None

    if payload.get("exp", 0) < int(time.time()):
        return None

    return payload


def _b64url_decode(data: str) -> bytes:
    padded = data + "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(padded)


def _authenticate_confidential_client(event):
    """HTTP Basic client authentication (RFC 6749 Section 2.3.1) for the
    resource server's confidential client, used only by the token exchange
    grant. Unlike the demo's public CIMD client (which never has a
    secret), the resource server pre-registers as a fixed confidential
    client with a secret provisioned via Secrets Manager at deploy time.
    Returns the authenticated client_id, or None if authentication fails."""
    auth_header = (event.get("headers") or {}).get("authorization", "")
    if not auth_header.startswith("Basic "):
        return None

    try:
        decoded = base64.b64decode(auth_header[len("Basic "):]).decode()
        client_id, client_secret = decoded.split(":", 1)
    except (ValueError, UnicodeDecodeError):
        return None

    if client_id != RESOURCE_SERVER_CLIENT_ID:
        return None

    expected_secret = _secretsmanager.get_secret_value(
        SecretId=RESOURCE_SERVER_CLIENT_SECRET_ARN
    ).get("SecretString", "")

    if not hmac.compare_digest(client_secret, expected_secret):
        return None

    return client_id


def _token_exchange(event, get1):
    """RFC 8693 Section 2.1: OAuth 2.0 Token Exchange, delegation semantics
    only (this demo issues a composite token with an `act` claim whenever
    a subject_token/actor pair is exchanged -- it never implements bare
    impersonation with no actor).

    The only client permitted to use this grant is the resource server,
    authenticating as a confidential client via HTTP Basic (see
    _authenticate_confidential_client). This mirrors RFC 8693 Section 2.1's
    own worked example, where a resource server assumes the role of client
    during token exchange in order to call a downstream backend service.
    """
    client_id = _authenticate_confidential_client(event)
    if client_id is None:
        return _json_response(
            401, {"error": "invalid_client", "error_description": "client authentication failed"}
        )

    subject_token = get1("subject_token")
    subject_token_type = get1("subject_token_type")
    resource = get1("resource")

    if subject_token_type and subject_token_type != "urn:ietf:params:oauth:token-type:access_token":
        return _json_response(
            400, {"error": "invalid_request", "error_description": "unsupported subject_token_type"}
        )

    subject_claims = _validate_bearer_jwt(subject_token)
    if subject_claims is None:
        return _json_response(
            400, {"error": "invalid_request", "error_description": "subject_token is invalid or expired"}
        )

    # The subject must have explicitly authorized this client to act on
    # their behalf (RFC 8693 Section 4.4's may_act claim, stamped at
    # original-grant time only when the consent page's delegation
    # checkbox was checked -- see _consent_page/_may_act_claim). Without
    # this check, any confidential client that ever legitimately received
    # a token could exchange it for a differently-audienced one, silently
    # expanding what that token can be used for beyond what the user saw
    # on the consent screen.
    may_act = subject_claims.get("may_act") or {}
    if may_act.get("client_id") != client_id:
        return _json_response(
            400,
            {
                "error": "invalid_grant",
                "error_description": (
                    "subject_token does not authorize this client to act on "
                    "the subject's behalf (no matching may_act claim)"
                ),
            },
        )

    if not resource:
        return _json_response(
            400, {"error": "invalid_target", "error_description": "missing resource parameter"}
        )
    if resource != DOWNSTREAM_SERVICE_URL:
        # This demo has exactly one recognized downstream resource; any
        # other value is exactly the case RFC 8693 Section 2.1.1's
        # invalid_target error code exists for -- the AS is unwilling or
        # unable to issue a token for that target service.
        return _json_response(
            400,
            {
                "error": "invalid_target",
                "error_description": f"resource {resource!r} is not a recognized downstream service",
            },
        )

    base_url = f"https://{event['requestContext']['domainName']}"
    access_token = issue_access_token(
        signing_key=get_signing_key(),
        issuer=base_url,
        client_id=subject_claims.get("client_id", ""),
        username=subject_claims["sub"],
        scope=subject_claims.get("scope", ""),
        act={"client_id": client_id},
        audience=resource,
    )

    return _json_response(
        200,
        {
            "access_token": access_token,
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "token_type": "Bearer",
            "expires_in": EXCHANGED_TOKEN_TTL_SECONDS,
            "scope": subject_claims.get("scope", ""),
        },
    )


def _json_response(status_code, body):
    return {
        "statusCode": status_code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(body),
    }
