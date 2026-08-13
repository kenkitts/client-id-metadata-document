# CIMD Educational Demo

An end-to-end, deployable demonstration of the OAuth **Client ID Metadata
Document (CIMD)** flow — `draft-ietf-oauth-client-id-metadata-document-02`
— combined with RFC 9728 (Protected Resource Metadata) and RFC 8414
(Authorization Server Metadata) discovery.

See [`DESIGN.md`](./DESIGN.md) for the full architecture, sequence
diagram, and the reasoning behind every design decision.

## What this demonstrates

A CLI-driven OAuth client authenticates to a protected resource **without
ever being pre-registered** with the authorization server. Instead, the
client publishes a JSON metadata document at a stable HTTPS URL it
controls, and uses that URL itself as its `client_id`. The authorization
server fetches and validates that document live, at request time.

The demo walks through:

1. Probing a protected resource with no token → `401` challenge
2. RFC 9728 discovery of the trusted authorization server
3. RFC 8414 discovery of the authorization/token endpoints
4. Building an `/authorize` request using the CIMD URL as `client_id`
5. The authorization server fetching, validating (SSRF guard, size cap,
   shared-secret rejection, exact `client_id`/`redirect_uri` matching),
   and rendering a real consent page from the fetched CIMD document
6. A PKCE-only authorization code exchange (no client secret, no
   pre-shared key — just proof of possession of the original PKCE
   verifier)
7. Calling the protected resource with the issued token

Plus two **negative demos** showing the authorization server's defenses
actually reject an attack/misconfiguration:

- A `redirect_uri` that doesn't match the CIMD document's registered
  `redirect_uris`
- A `client_id` that resolves to a blocked (loopback) address — the
  server-side request forgery (SSRF) guard

## Prerequisites

- Python 3.12+
- AWS CDK CLI (`npm install -g aws-cdk`, or use `npx cdk`)
- Docker (used at `cdk synth`/`cdk deploy` time to bundle the `cryptography`
  dependency into the Lambda functions)
- AWS credentials for the account/region you want to deploy into

## Deploy

```bash
cd infra
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cdk bootstrap   # only needed once per account/region
cdk deploy --outputs-file outputs.json
```

`--outputs-file outputs.json` writes the deployed endpoint URLs and the
fixed callback port to `infra/outputs.json`, which the CLI reads
automatically.

## Run the demo

From the repo root (no virtualenv or dependencies needed — the CLI is
pure Python standard library):

```bash
python3 cli/demo.py
```

This walks through the full flow, pausing between each phase (press Enter
to continue) so an instructor can narrate each step. When it reaches the
consent step, it prints a URL — open that in a browser, click **Approve**,
and the CLI will pick up the redirect automatically.

### Useful flags

```bash
# Skip the manual browser/consent step, for fast iteration:
python3 cli/demo.py --auto-approve

# Don't pause between phases:
python3 cli/demo.py --no-pause

# Run the negative demos instead of the happy path:
python3 cli/demo.py --demo-redirect-mismatch
python3 cli/demo.py --demo-ssrf
```

## Teardown

```bash
cd infra
source .venv/bin/activate
cdk destroy
```

This is a single stack with no cross-stack references, so `cdk destroy`
removes everything — the S3 bucket/CloudFront distribution, both Lambda
functions and API Gateways, and the DynamoDB table.

## Repository layout

```
infra/           CDK app (Python) — see DESIGN.md for construct details
  cimd_demo/     the three constructs + the stack that wires them together
  lambda/        Authorization Server and Resource Server Lambda source
cli/             the CLI client that drives the flow (stdlib only)
DESIGN.md        full design document
```

## Known simplifications (see DESIGN.md "Non-goals")

- The demo client is a **public client using PKCE only** — it does not
  demonstrate `private_key_jwt`/`jwks` client authentication.
- No HTTP cache-header-aware metadata caching; each run performs a fresh
  fetch of the CIMD document.
- The CIMD document has no `logo_uri` (no image asset is bundled).
