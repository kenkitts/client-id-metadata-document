"""CIMD document fetching and validation.

Implements the checks a spec-compliant Authorization Server must perform
against a Client ID Metadata Document (CIMD), per
draft-ietf-oauth-client-id-metadata-document-02 Sections 3, 4, 5, and 8.

Each check below is deliberately explicit and commented with the spec
section it enforces -- this module is the primary teaching content of the
demo's Authorization Server.
"""
import ipaddress
import json
import socket
import urllib.parse
import urllib.request

MAX_CIMD_DOCUMENT_BYTES = 5 * 1024  # Section 8.7: recommended max read size
FETCH_TIMEOUT_SECONDS = 5

# Section 4.1: these fields all rely on a shared symmetric secret, which is
# incompatible with CIMD's trust model (no pre-shared-secret channel exists
# between an AS and an unregistered client). A CIMD document declaring any
# of these MUST be rejected.
FORBIDDEN_AUTH_METHODS = {
    "client_secret_post",
    "client_secret_basic",
    "client_secret_jwt",
}
FORBIDDEN_FIELDS = {"client_secret", "client_secret_expires_at"}


class CimdValidationError(Exception):
    """Raised whenever a CIMD document fails discovery or validation."""


def fetch_and_validate_cimd_document(client_id_url: str) -> dict:
    """Fetch, validate, and return the Client ID Metadata Document at the
    given Client Identifier URL. Raises CimdValidationError on any
    violation, per Section 5.1: the AS SHOULD abort the authorization
    request on any discovery/validation failure."""

    _validate_client_identifier_url(client_id_url)
    _guard_against_ssrf(client_id_url)

    raw = _fetch_with_size_cap(client_id_url)

    try:
        document = json.loads(raw)
    except json.JSONDecodeError as e:
        raise CimdValidationError(f"CIMD document is not valid JSON: {e}") from e

    _validate_client_id_match(document, client_id_url)
    _validate_no_shared_secrets(document)

    return document


def _validate_client_identifier_url(url: str) -> None:
    """Section 3: structural requirements on the Client Identifier URL
    itself, independent of what it serves."""
    parsed = urllib.parse.urlparse(url)

    if parsed.scheme != "https":
        raise CimdValidationError("Client Identifier URL must use the https scheme")
    if parsed.username or parsed.password:
        raise CimdValidationError("Client Identifier URL must not contain a userinfo component")
    if not parsed.path or parsed.path == "/":
        raise CimdValidationError("Client Identifier URL must contain a path component")
    if ".." in parsed.path.split("/") or "." in parsed.path.split("/"):
        raise CimdValidationError(
            "Client Identifier URL must not contain single-dot or double-dot path components"
        )
    if parsed.fragment:
        raise CimdValidationError("Client Identifier URL must not contain a fragment component")


def _guard_against_ssrf(url: str) -> None:
    """Section 8.6: the AS must not fetch a CIMD URL that resolves to a
    special-use or loopback address. This is the demo's second negative
    scenario -- pointing client_id at a URL that resolves to a blocked
    target is rejected here, before any network request is made."""
    hostname = urllib.parse.urlparse(url).hostname
    if hostname is None:
        raise CimdValidationError("Client Identifier URL has no resolvable hostname")

    try:
        resolved_addrs = {info[4][0] for info in socket.getaddrinfo(hostname, None)}
    except socket.gaierror as e:
        raise CimdValidationError(f"could not resolve hostname {hostname!r}: {e}") from e

    for addr in resolved_addrs:
        ip = ipaddress.ip_address(addr)
        if (
            ip.is_loopback
            or ip.is_link_local
            or ip.is_private
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        ):
            raise CimdValidationError(
                f"refusing to fetch CIMD document: {hostname} resolves to "
                f"special-use address {addr} (SSRF guard, spec Section 8.6)"
            )


class _NoRedirectHandler(urllib.request.HTTPErrorProcessor):
    """Disables automatic redirect following.

    Section 5 of the spec is explicit: 'The authorization server MUST NOT
    automatically follow HTTP redirects when fetching the Client ID
    Metadata Document.' urllib.request follows 3xx redirects by default,
    so we must override that behavior rather than assume it.
    """

    def http_response(self, request, response):
        # Treat every response -- including 3xx -- as final by skipping
        # urllib's default redirect handling. The caller inspects
        # response.status itself and rejects anything other than 200.
        return response

    https_response = http_response


_opener = urllib.request.build_opener(_NoRedirectHandler)


def _fetch_with_size_cap(url: str) -> bytes:
    """Section 8.7: read at most MAX_CIMD_DOCUMENT_BYTES; treat exceeding
    the cap, a non-200 status, or a redirect as an error (Section 5:
    'MUST NOT automatically follow HTTP redirects')."""
    request = urllib.request.Request(url, headers={"Accept": "application/json"})

    try:
        response = _opener.open(request, timeout=FETCH_TIMEOUT_SECONDS)
    except urllib.error.HTTPError as e:
        raise CimdValidationError(f"CIMD document fetch failed with HTTP {e.code}") from e
    except urllib.error.URLError as e:
        raise CimdValidationError(f"CIMD document fetch failed: {e.reason}") from e

    with response:
        if response.status != 200:
            raise CimdValidationError(
                f"CIMD document fetch returned HTTP {response.status}, expected 200 "
                f"(redirects are not followed, per spec Section 5)"
            )
        data = response.read(MAX_CIMD_DOCUMENT_BYTES + 1)
        if len(data) > MAX_CIMD_DOCUMENT_BYTES:
            raise CimdValidationError(
                f"CIMD document exceeds the {MAX_CIMD_DOCUMENT_BYTES}-byte read cap "
                f"(spec Section 8.7)"
            )
        return data


def _validate_client_id_match(document: dict, client_id_url: str) -> None:
    """Section 4: the document's own client_id field MUST match the URL it
    was fetched from, via simple string comparison."""
    declared = document.get("client_id")
    if declared != client_id_url:
        raise CimdValidationError(
            f"CIMD document's client_id ({declared!r}) does not match the "
            f"fetched URL ({client_id_url!r})"
        )


def _validate_no_shared_secrets(document: dict) -> None:
    """Section 4.1: reject any document that declares shared-secret-based
    client authentication or includes secret material -- CIMD provides no
    channel for establishing a pre-shared secret, so a document containing
    one is malformed or malicious."""
    auth_method = document.get("token_endpoint_auth_method")
    if auth_method in FORBIDDEN_AUTH_METHODS:
        raise CimdValidationError(
            f"CIMD document declares token_endpoint_auth_method={auth_method!r}, "
            f"which relies on a shared secret and is forbidden by spec Section 4.1"
        )

    present_forbidden = FORBIDDEN_FIELDS & document.keys()
    if present_forbidden:
        raise CimdValidationError(
            f"CIMD document contains forbidden field(s) {sorted(present_forbidden)} "
            f"(spec Section 4.1: private/shared secret material MUST NOT appear "
            f"in a CIMD document)"
        )
