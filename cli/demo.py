#!/usr/bin/env python3
"""CLI client driving the CIMD educational demo end to end.

Plays the role of an OAuth client that identifies itself to the
Authorization Server via a Client ID Metadata Document (CIMD) rather than
pre-registration. Walks through the full RFC 9728 discovery + CIMD
authorization sequence with verbose, paced tracing intended for live
teaching (see DESIGN.md).

Usage:
    python3 demo.py                       # full happy-path walkthrough
    python3 demo.py --auto-approve        # skip the manual consent click
    python3 demo.py --device-flow         # use the device authorization
                                           # grant (RFC 8628) instead of
                                           # authorization_code + PKCE
    python3 demo.py --no-delegation-consent  # decline the delegation
                                              # checkbox -- resource server
                                              # can't call downstream (RFC 8693)
    python3 demo.py --demo-redirect-mismatch
    python3 demo.py --demo-ssrf
"""
import argparse
import base64
import hashlib
import http.server
import json
import secrets
import threading
import time
import urllib.parse
import urllib.request
import webbrowser

from config import load_config
from trace import emit, error, json_block, phase, request, response, set_paced


class _NoRedirectHandler(urllib.request.HTTPErrorProcessor):
    """Suppresses automatic redirect following so the CLI can read the
    Location header itself, rather than urllib silently chasing the
    redirect to a loopback URL nothing may be listening on yet."""

    def http_response(self, request, response):
        return response

    https_response = http_response


_no_redirect_opener = urllib.request.build_opener(_NoRedirectHandler)


def http_get(url, headers=None, follow_redirects=True):
    req = urllib.request.Request(url, headers=headers or {"Accept": "application/json"})
    opener = urllib.request.urlopen if follow_redirects else _no_redirect_opener.open
    try:
        with opener(req) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def http_post_form(url, data, follow_redirects=True):
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    opener = urllib.request.urlopen if follow_redirects else _no_redirect_opener.open
    try:
        with opener(req) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def http_post_json(url, data):
    body = json.dumps(data).encode()
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json", "Accept": "application/json"}
    )
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def new_pkce():
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(64)).rstrip(b"=").decode()
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    return verifier, challenge


def decode_jwt(token: str) -> dict:
    header_b64, payload_b64, _ = token.split(".")
    pad = lambda s: s + "=" * (-len(s) % 4)
    header = json.loads(base64.urlsafe_b64decode(pad(header_b64)))
    payload = json.loads(base64.urlsafe_b64decode(pad(payload_b64)))
    return {"header": header, "payload": payload}


class _CallbackServer:
    """Temporary loopback HTTP server catching the OAuth redirect.

    The demo client is a CLI script, not a browser -- to receive the
    authorization code, it must present a real redirect_uri that a browser
    can navigate to. This mirrors how CLI-based OAuth clients (aws sso
    login, gh auth login, etc.) integrate with browser-based consent.
    """

    def __init__(self, port: int):
        self.port = port
        self.result = {}
        self._event = threading.Event()
        handler_cls = self._make_handler()
        self._server = http.server.HTTPServer(("localhost", port), handler_cls)

    def _make_handler(self):
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                parsed = urllib.parse.urlparse(self.path)
                params = urllib.parse.parse_qs(parsed.query)
                outer.result["code"] = (params.get("code") or [None])[0]
                outer.result["state"] = (params.get("state") or [None])[0]
                outer.result["error"] = (params.get("error") or [None])[0]
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(
                    b"<html><body><h3>You may close this tab and return to the terminal.</h3></body></html>"
                )
                outer._event.set()

            def log_message(self, fmt, *args):
                pass  # silence default request logging; the CLI does its own tracing

        return Handler

    def start(self):
        """Start listening in a background thread immediately. Must be
        called before the browser can possibly reach the point of being
        redirected here -- i.e. before opening /login, not after -- so
        there is no race between the human completing login+consent and
        this server being ready to receive the callback. handle_request()
        blocks until exactly one request arrives, so this thread runs
        until (and only until) the redirect lands."""
        self._thread = threading.Thread(target=self._server.handle_request, daemon=True)
        self._thread.start()

    def wait_for_callback(self, timeout=120):
        if not self._event.wait(timeout=timeout):
            raise TimeoutError("Timed out waiting for the OAuth redirect callback")
        self._server.server_close()
        return self.result


def discover_resource_server(config):
    phase("Step 1: probe the Resource Server without a token")
    url = f"{config.resource_server_url}/data"
    request("GET", url)
    status, headers, body = http_get(url)
    response(status, **{"WWW-Authenticate": headers.get("WWW-Authenticate", "(missing)")})
    if status != 401:
        raise RuntimeError(f"expected 401, got {status}: {body}")

    www_auth = headers.get("WWW-Authenticate", "")
    prm_url = www_auth.split('resource_metadata="')[1].split('"')[0]

    phase("Step 2: fetch Protected Resource Metadata (RFC 9728)")
    request("GET", prm_url)
    status, _, body = http_get(prm_url)
    prm = json.loads(body)
    response(status)
    json_block("Protected Resource Metadata", prm)

    authorization_server_url = prm["authorization_servers"][0]

    phase("Step 3: fetch Authorization Server Metadata (RFC 8414)")
    as_metadata_url = f"{authorization_server_url}/.well-known/oauth-authorization-server"
    request("GET", as_metadata_url)
    status, _, body = http_get(as_metadata_url)
    as_metadata = json.loads(body)
    response(status)
    json_block("Authorization Server Metadata", as_metadata)

    if not as_metadata.get("client_id_metadata_document_supported"):
        error(
            "This authorization server does not advertise "
            "client_id_metadata_document_supported -- a real client would "
            "stop here rather than redirect the user to a dead end."
        )

    return as_metadata


def run_authorization_code_flow(
    config, as_metadata, *, auto_approve, redirect_uri_override=None, delegation_consent=True,
):
    verifier, challenge = new_pkce()
    state = secrets.token_urlsafe(16)
    redirect_uri = redirect_uri_override or f"http://localhost:{config.callback_port}/callback"

    phase("Step 4: start a login session using the CIMD URL as client_id")
    emit(f"  client_id (Client Identifier URL): {config.client_metadata_url}")
    emit(f"  redirect_uri: {redirect_uri}")
    emit("  This client presents no pre-registered credential -- its entire")
    emit("  identity is the CIMD document hosted at client_id.")
    emit("  The Authorization Server will fetch and validate that document")
    emit("  before issuing a login session.")

    session_request = {
        "client_id": config.client_metadata_url,
        "redirect_uri": redirect_uri,
        "scope": "read",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    as_base = as_metadata["authorization_endpoint"].rsplit("/authorize", 1)[0]
    session_url = f"{as_base}/session"
    request("POST", session_url)
    status, _, body = http_post_json(session_url, session_request)
    response(status)
    if status != 200:
        error(f"failed to start login session: {body}")
        return None

    session = json.loads(body)
    session_id = session["session_id"]
    username = session["username"]
    password = session["password"]
    login_url = f"{as_base}/login?session_id={urllib.parse.quote(session_id)}"

    phase("Step 5: sign in as the resource owner")
    emit("  The Authorization Server generated a one-time username and")
    emit("  password for this session -- this stands in for a real")
    emit("  authentication step (e.g. a password or passkey prompt).")
    emit("")
    emit(f"    username: {username}")
    emit(f"    password: {password}")
    emit("")

    # Started before the browser is ever pointed at /login (not at Step 6,
    # after the operator's pause) -- the human may sign in and approve
    # consent within that pause, before the operator presses Enter to
    # advance, and the AS's redirect to localhost:<port>/callback must
    # land on a listener that is already up. Starting it any later loses
    # this race in exactly that manual-mode scenario.
    server = None if auto_approve else _CallbackServer(config.callback_port)
    if server is not None:
        server.start()

    if auto_approve:
        emit("  --auto-approve: submitting these credentials automatically.")
        status, headers, body = http_post_form(
            f"{as_base}/login",
            {"session_id": session_id, "username": username, "password": password},
            follow_redirects=False,
        )
        response(status)
        if status != 302:
            error(f"login failed: {body}")
            return None
    else:
        emit(f"  Opening your browser to sign in:\n\n    {login_url}\n")
        emit("  Enter the credentials printed above.")
        webbrowser.open(login_url)

    phase("Step 6: approve the consent screen")

    if auto_approve:
        # The consent page itself is HTML meant for a browser to render;
        # the CLI drives the same decision a form submission would make
        # by POSTing directly to /authorize. delegation_consent=1 checks
        # this demo's delegation checkbox (see authorization_server's
        # _consent_page) so the issued token carries a may_act claim and
        # the resource server's later token-exchange call to the
        # downstream service succeeds -- see call_protected_resource.
        status, headers, body = http_post_form(
            f"{as_base}/authorize",
            {
                "session_id": session_id,
                "decision": "approve",
                "delegation_consent": "1" if delegation_consent else "",
            },
            follow_redirects=False,
        )
        response(status)
        if status != 302:
            error(f"expected a redirect, got {status}: {body}")
            return None
        location = headers["Location"]
        code = None
    else:
        emit("  After signing in, approve the consent screen shown in your browser.")
        emit("  Check the delegation checkbox too, if you want the resource server")
        emit("  to be able to call the downstream service on your behalf.")
        emit(f"  Waiting for the redirect to http://localhost:{config.callback_port}/callback ...")
        result = server.wait_for_callback()
        if result.get("error"):
            error(f"authorization server returned error: {result['error']}")
            return None
        location = None
        code = result["code"]
        response(302, code=code, state=result.get("state"))

    if location is not None:
        parsed = urllib.parse.urlparse(location)
        code = urllib.parse.parse_qs(parsed.query).get("code", [None])[0]
        emit(f"  Redirected to: {location}")

    if not code:
        error("no authorization code received")
        return None

    phase("Step 7: exchange the authorization code for a token (PKCE)")
    token_url = as_metadata["token_endpoint"]
    token_request = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": config.client_metadata_url,
        "code_verifier": verifier,
    }
    request("POST", token_url, code_verifier=f"{verifier[:12]}...(PKCE proof of possession)")
    status, _, body = http_post_form(token_url, token_request)
    response(status)

    if status != 200:
        error(f"token exchange failed: {body}")
        return None

    token_response = json.loads(body)
    json_block("Token response", token_response)

    decoded = decode_jwt(token_response["access_token"])
    json_block("Decoded access token", decoded)

    return token_response["access_token"]


def run_device_flow(config, as_metadata, *, auto_approve, delegation_consent=True):
    """RFC 8628 Device Authorization Grant, using the CIMD URL as client_id
    exactly like the authorization_code flow -- device flow only changes
    *how* the token is obtained (no redirect, a polled token endpoint, and
    a human completing the grant on what is conceptually a separate
    device), not how the client identifies itself."""
    device_authorization_endpoint = as_metadata.get("device_authorization_endpoint")
    if not device_authorization_endpoint:
        error(
            "This authorization server does not advertise a "
            "device_authorization_endpoint -- it may not support RFC 8628."
        )
        return None

    phase("Step 4: start a device authorization request using the CIMD URL as client_id")
    emit(f"  client_id (Client Identifier URL): {config.client_metadata_url}")
    emit("  This client presents no pre-registered credential -- its entire")
    emit("  identity is the CIMD document hosted at client_id.")
    emit("  Unlike the authorization_code flow, there is no redirect_uri:")
    emit("  the device polling for a token has no browser of its own.")

    request("POST", device_authorization_endpoint)
    status, _, body = http_post_form(
        device_authorization_endpoint,
        {"client_id": config.client_metadata_url, "scope": "read"},
    )
    response(status)
    if status != 200:
        error(f"failed to start device authorization: {body}")
        return None

    device_auth = json.loads(body)
    json_block("Device authorization response", device_auth)

    device_code = device_auth["device_code"]
    user_code = device_auth["user_code"]
    verification_uri = device_auth["verification_uri"]
    interval = device_auth.get("interval", 5)
    expires_in = device_auth.get("expires_in", 300)
    username = device_auth["username"]
    password = device_auth["password"]

    phase("Step 5: sign in on a separate device/browser")
    emit("  In a real device flow, the code below is shown on a device with")
    emit("  no browser of its own (a TV, a CLI, an IoT device) and the user")
    emit("  completes sign-in on a second device -- a phone or laptop.")
    emit("  The Authorization Server also generated a one-time username and")
    emit("  password for this session, standing in for real authentication.")
    emit("")
    emit(f"    Visit: {verification_uri}")
    emit(f"    Enter code: {user_code}")
    emit("")
    emit(f"    username: {username}")
    emit(f"    password: {password}")
    emit("")

    if auto_approve:
        emit("  --auto-approve: completing the verification steps automatically")
        emit("  (in a real device flow, a human would do this on their own device).")
        as_base = as_metadata["authorization_endpoint"].rsplit("/authorize", 1)[0]

        status, headers, body = http_post_form(
            f"{as_base}/device", {"user_code": user_code}, follow_redirects=False
        )
        if status != 302:
            error(f"device verification failed: {body}")
            return None
        login_url = headers["Location"]
        if login_url.startswith("/"):
            login_url = f"{as_base}{login_url}"
        session_id = urllib.parse.parse_qs(urllib.parse.urlparse(login_url).query)["session_id"][0]

        status, headers, body = http_post_form(
            f"{as_base}/login",
            {"session_id": session_id, "username": username, "password": password},
            follow_redirects=False,
        )
        if status != 302:
            error(f"login failed: {body}")
            return None

        status, headers, body = http_post_form(
            f"{as_base}/authorize",
            {
                "session_id": session_id,
                "decision": "approve",
                "delegation_consent": "1" if delegation_consent else "",
            },
            follow_redirects=False,
        )
        if status != 200:
            error(f"consent approval failed: {body}")
            return None
    else:
        emit("  (Per --device-flow design: the URL above is printed, not opened")
        emit("   automatically -- this mirrors how device flow is actually used.)")
        emit("  Complete sign-in and consent at that URL, then return here --")
        emit("  the CLI is now polling for the token. Check the delegation")
        emit("  checkbox on the consent page to allow the resource server to")
        emit("  call the downstream service on your behalf.")

    phase("Step 6: poll the token endpoint until the human completes sign-in")
    token_url = as_metadata["token_endpoint"]
    token_request = {
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
        "device_code": device_code,
        "client_id": config.client_metadata_url,
    }

    deadline = time.time() + expires_in
    while True:
        if time.time() > deadline:
            error("device_code expired before authorization completed")
            return None

        request("POST", token_url, device_code=f"{device_code[:12]}...", grant_type="device_code")
        status, _, body = http_post_form(token_url, token_request)
        result = json.loads(body)

        if status == 200:
            response(status)
            json_block("Token response", result)
            decoded = decode_jwt(result["access_token"])
            json_block("Decoded access token", decoded)
            return result["access_token"]

        error_code = result.get("error")
        if error_code == "authorization_pending":
            emit(f"  <- 400 authorization_pending (waiting {interval}s before polling again)")
            time.sleep(interval)
            continue
        if error_code == "slow_down":
            interval += 5
            emit(f"  <- 400 slow_down (increasing poll interval to {interval}s)")
            time.sleep(interval)
            continue

        response(status)
        json_block("Authorization Server response", result)
        error(f"device flow did not complete: {error_code}")
        return None


def call_protected_resource(config, access_token):
    phase("Call the protected resource with the issued token")
    url = f"{config.resource_server_url}/data"
    request("GET", url, Authorization="Bearer <access_token>")
    status, _, body = http_get(url, headers={"Authorization": f"Bearer {access_token}"})
    response(status)
    data = json.loads(body)
    json_block("Resource server response", data)

    # RFC 8693 delegation (OBO): the resource server, acting as an OAuth
    # client, exchanges this token for one audience-restricted to the
    # downstream service and calls it -- see resource_server/handler.py's
    # _call_downstream_on_behalf_of. Surface that outcome explicitly
    # rather than leaving it buried in the raw JSON block above.
    downstream = data.get("downstream") or {}
    phase("Delegation (OBO): what the resource server did on your behalf")
    if not downstream.get("authorized"):
        emit("  Delegation was not authorized -- the consent page's delegation")
        emit("  checkbox was not checked, so the issued token carried no")
        emit("  may_act claim and the resource server made no downstream call.")
    elif downstream.get("error"):
        error(f"resource server's token exchange/downstream call failed: {downstream['error']}")
    else:
        emit("  The resource server exchanged your token (RFC 8693 token")
        emit("  exchange) for a new one audience-restricted to the downstream")
        emit("  service, then called it on your behalf. Downstream's view:")
        json_block("Downstream service response", downstream["response"])


def demo_redirect_mismatch(config, as_metadata):
    phase("NEGATIVE DEMO: redirect_uri mismatch")
    emit("  Requesting a login session with a redirect_uri that does NOT")
    emit("  match anything in the CIMD document's redirect_uris.")
    emit("  Expected: the Authorization Server rejects this before any")
    emit("  credential is issued (spec Section 4.2 / RFC 9700 exact-match rule).")

    _, challenge = new_pkce()
    as_base = as_metadata["authorization_endpoint"].rsplit("/authorize", 1)[0]
    session_request = {
        "client_id": config.client_metadata_url,
        "redirect_uri": "http://localhost:9999/not-the-registered-callback",
        "scope": "read",
        "state": secrets.token_urlsafe(8),
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    url = f"{as_base}/session"
    request("POST", url)
    status, _, body = http_post_json(url, session_request)
    response(status)
    json_block("Authorization Server response", json.loads(body))
    if status == 400:
        emit("  Result: rejected as expected.")
    else:
        error(f"expected a 400 rejection, got {status}")


def demo_ssrf(config, as_metadata):
    phase("NEGATIVE DEMO: SSRF-blocked CIMD URL")
    emit("  Requesting a login session with a client_id that resolves to a")
    emit("  loopback address.")
    emit("  Expected: the Authorization Server's SSRF guard refuses to")
    emit("  fetch it at all (spec Section 8.6), before any request is made.")

    _, challenge = new_pkce()
    as_base = as_metadata["authorization_endpoint"].rsplit("/authorize", 1)[0]
    malicious_client_id = "https://localhost/client-metadata.json"
    session_request = {
        "client_id": malicious_client_id,
        "redirect_uri": f"http://localhost:{config.callback_port}/callback",
        "scope": "read",
        "state": secrets.token_urlsafe(8),
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    url = f"{as_base}/session"
    request("POST", url, client_id=malicious_client_id)
    status, _, body = http_post_json(url, session_request)
    response(status)
    json_block("Authorization Server response", json.loads(body))
    if status == 400:
        emit("  Result: rejected as expected.")
    else:
        error(f"expected a 400 rejection, got {status}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--auto-approve",
        action="store_true",
        help="Skip the manual consent click (adds auto_approve=1 to /authorize)",
    )
    parser.add_argument(
        "--no-pause",
        action="store_true",
        help="Don't wait for Enter between phases",
    )
    parser.add_argument(
        "--device-flow",
        action="store_true",
        help="Use the device authorization grant (RFC 8628) instead of authorization_code + PKCE",
    )
    parser.add_argument(
        "--no-delegation-consent",
        action="store_true",
        help=(
            "Decline the consent page's delegation checkbox (in --auto-approve mode), "
            "so the issued token carries no may_act claim and the resource server "
            "cannot call the downstream service on your behalf -- demonstrates the "
            "no-consent case of RFC 8693 delegation."
        ),
    )
    parser.add_argument("--demo-redirect-mismatch", action="store_true")
    parser.add_argument("--demo-ssrf", action="store_true")
    args = parser.parse_args()

    set_paced(not args.no_pause)

    config = load_config()
    as_metadata = discover_resource_server(config)

    if args.demo_redirect_mismatch:
        demo_redirect_mismatch(config, as_metadata)
        return
    if args.demo_ssrf:
        demo_ssrf(config, as_metadata)
        return

    delegation_consent = not args.no_delegation_consent
    if args.device_flow:
        access_token = run_device_flow(
            config, as_metadata, auto_approve=args.auto_approve, delegation_consent=delegation_consent
        )
    else:
        access_token = run_authorization_code_flow(
            config, as_metadata, auto_approve=args.auto_approve, delegation_consent=delegation_consent
        )
    if access_token is None:
        error("flow did not complete successfully")
        return

    call_protected_resource(config, access_token)

    phase("Done")
    emit("  The client authenticated and accessed a protected resource")
    emit("  without ever being pre-registered with the Authorization Server.")


if __name__ == "__main__":
    main()
