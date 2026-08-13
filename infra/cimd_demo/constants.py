# Fixed loopback port the CLI client listens on for the OAuth redirect.
# Baked into the CIMD document's redirect_uris at synth time.
CALLBACK_PORT = 8765
CALLBACK_PATH = "/callback"

# Path the Resource Server exposes for the protected demo resource.
RESOURCE_PATH = "/data"

# TTL (seconds) for authorization codes stored in DynamoDB.
AUTH_CODE_TTL_SECONDS = 300

# TTL (seconds) and poll interval for device authorization grant (RFC 8628)
# device_code/user_code pairs.
DEVICE_CODE_TTL_SECONDS = 300
DEVICE_CODE_POLL_INTERVAL_SECONDS = 5

# Max bytes the Authorization Server will read when fetching a
# Client ID Metadata Document (spec Section 8.7 recommends 5 KB).
MAX_CIMD_DOCUMENT_BYTES = 5 * 1024

# Access token lifetime, in seconds.
ACCESS_TOKEN_TTL_SECONDS = 600

# Lifetime, in seconds, of a token minted via RFC 8693 token exchange.
# Deliberately shorter than ACCESS_TOKEN_TTL_SECONDS: an exchanged token is
# narrowly audience-restricted to one downstream service and is only ever
# used for the single, immediate downstream call the resource server makes
# on the user's behalf, so it does not need the full lifetime of the
# original grant.
EXCHANGED_TOKEN_TTL_SECONDS = 120

# Fixed client_id the Resource Server authenticates as when it acts as a
# confidential OAuth client performing RFC 8693 token exchange. Unlike the
# CIMD-identified public client (the demo CLI), this is a pre-registered
# confidential client with a client secret provisioned via Secrets Manager
# -- there is exactly one such client in this demo, so a fixed identifier
# is sufficient (no CIMD document, no dynamic registration).
RESOURCE_SERVER_CLIENT_ID = "resource-server"
