# CIMD Educational Demo — Design Document

## Purpose

Deploy a small, self-contained AWS stack that demonstrates the OAuth **Client ID
Metadata Document (CIMD)** flow (`draft-ietf-oauth-client-id-metadata-document-02`)
end to end, for teaching purposes. A learner (or an instructor running a live
session) deploys the stack, runs a CLI script, and watches — in verbose,
paused, step-by-step output — a client authenticate to a resource server
*without ever pre-registering* with the authorization server, using only a
self-hosted JSON metadata document as its identity.

The demo also deliberately exercises the spec's security-relevant validation
(SSRF guard, response size cap, redirect_uri exact-match, rejection of
shared-secret fields) and includes two scripted **negative demos** showing
those defenses reject an attack/misconfiguration.

Beyond the core CIMD flow, the demo also covers two extensions layered on
top of the same Authorization Server: the **device authorization grant**
(RFC 8628), and **RFC 8693 OAuth 2.0 Token Exchange** used to demonstrate
delegation / on-behalf-of (OBO) calls from the Resource Server to a
downstream backend service.

## Non-goals

- Not a production-ready AS or resource server. Simplifications are called
  out explicitly below.
- Not a general-purpose OAuth/MCP toolkit. Scope is limited to illustrating
  CIMD specifically, plus the two token-exchange-adjacent extensions above.
- Not implementing `private_key_jwt` client authentication for the CIMD
  client. The demo's CIMD-identified client is a **public client** using
  PKCE only (`token_endpoint_auth_method: "none"`). This means the demo
  does not illustrate CIMD's `jwks`/key-restriction story (Sections 4.1,
  8.2) — a documented, deliberate scope cut. (The Resource Server, by
  contrast, *is* a confidential client when it authenticates to the AS for
  token exchange — see "RFC 8693 Token Exchange" below. That client
  authenticates with a plain client secret, not CIMD or `private_key_jwt`.)
- Not implementing HTTP cache-header-aware metadata caching (Section 5.2).
  Each CLI run is a fresh flow; caching semantics matter under repeated/
  concurrent load, which this demo doesn't generate.
- Not implementing RFC 8693's impersonation semantics (an exchanged token
  with no `act` claim, silently substituting one identity for another).
  Only delegation is implemented: every exchanged token carries an `act`
  claim recording who performed the exchange, and exchange is only ever
  permitted when the original token's `may_act` claim named that party.
- Not implementing nested/chained delegation (an exchanged token itself
  being exchanged again, producing nested `act` claims). This demo has
  exactly one delegation hop: Resource Server → Downstream Service.

## Reference

- IETF draft: `draft-ietf-oauth-client-id-metadata-document-02` (OAuth WG,
  Parecki/Smith)
- RFC 8414 — OAuth 2.0 Authorization Server Metadata
- RFC 9728 — OAuth 2.0 Protected Resource Metadata
- RFC 7636 — PKCE
- RFC 8628 — OAuth 2.0 Device Authorization Grant
- RFC 8693 — OAuth 2.0 Token Exchange (`may_act`/`act` claims, delegation,
  `resource`/`audience` parameters, `invalid_target` error)
- RFC 8707 — Resource Indicators for OAuth 2.0 (the `aud` audience
  restriction pattern this demo applies to *every* issued token, not just
  exchanged ones — see "Audience restriction" below)
- Internal precedent: `CreatorCraftChainlitApplication`
  (`src/amzn_creator_craft_chainlit_application/oauth_cimd.py`) — verbose
  `→`/`←` trace logging pattern, discovery-via-401 pattern, adapted here for
  the CLI's teaching output style (this demo differs by using PKCE-only
  instead of KMS-backed `private_key_jwt`).

## Architecture

Single CDK app, single `Stack`, four `Construct`s, plus a local CLI client
that is **not** deployed — it runs on the learner's machine and drives the
flow against the deployed endpoints.

```
                                   ┌─────────────────────────────┐
                                   │   ClientMetadataConstruct    │
                                   │   S3 (private) + CloudFront  │
                                   │   → static client-metadata   │
                                   │     .json  (the CIMD doc)    │
                                   └──────────────┬────────────────┘
                                                  │ (2) AS fetches this URL
                                                  │     to validate the client
┌────────────────┐   (1) authorize/token   ┌──────▼──────────────────┐
│   CLI Client    │ ───────────────────────▶│ AuthorizationServer      │
│  (cli/, local)   │◀─────────────────────── │ Construct                │
│  loopback :PORT  │   redirect + tokens     │ Lambda + API Gateway     │
└───────┬─────────┘                          │ + DynamoDB (auth codes,  │
        │ (3) Bearer token                   │   login sessions,       │
        │     (aud = Resource Server)         │   device codes)         │
        ▼                                     │ + Secret (RS client     │
┌──────────────────┐  (0) 401 + WWW-Authenticate│   secret)              │
│   CLI Client      │◀───────────────────────│└──────┬───────────────────┘
│  probes /data     │──────────────────────▶ │       │ (5) RFC 8693 token
└──────────────────┘  GET /data (with token)  │      │     exchange (RS is
                            │                  │      │     a confidential
                            │ (4) RS validates │      │     client here)
                            ▼                  │      ▼
                     ┌──────────────────────┐  │┌────────────────────────┐
                     │ ResourceServer        │◀─┘│ (issues downstream-    │
                     │ Construct              │  │  audienced token)     │
                     │ Lambda + API Gateway   │  └────────────────────────┘
                     └───────────┬────────────┘
                                 │ (6) call on user's behalf, with the
                                 │     downstream-audienced token
                                 ▼
                     ┌──────────────────────────┐
                     │ DownstreamServiceConstruct │
                     │ Lambda + API Gateway       │
                     │ (validates aud == its own  │
                     │  base URL, echoes claims)  │
                     └──────────────────────────┘
```

### Full sequence (happy path — authorization_code + PKCE)

This mirrors RFC 9728 discovery + CIMD authorization, as previously walked
through in conversation:

1. CLI calls `GET /data` on the Resource Server with no token → `401` +
   `WWW-Authenticate: Bearer resource_metadata="<PRM URL>"`.
2. CLI fetches the PRM document (`/.well-known/oauth-protected-resource/...`)
   → learns the trusted `authorization_servers` list and `scopes_supported`.
3. CLI fetches the AS's metadata (`/.well-known/oauth-authorization-server`)
   → learns `authorization_endpoint`, `token_endpoint`,
   `device_authorization_endpoint`, `grant_types_supported` (includes
   `authorization_code`, the device_code grant, and the token-exchange
   grant), `client_id_metadata_document_supported: true`.
4. CLI starts a local loopback HTTP server on a fixed port
   (`http://localhost:<PORT>/callback`).
5. CLI calls `POST /session` directly (no browser) with the CIMD URL as
   `client_id`, PKCE `code_challenge`/`code_challenge_method=S256`,
   `redirect_uri`, and `scope`. The AS fetches and validates the CIMD
   document at this point (see step 6) and, on success, mints a one-time
   username/password pair and a `session_id`, returning them as JSON. The
   CLI prints the username/password to the terminal — this stands in for
   a real resource-owner authentication factor the human would already
   have (password, passkey, etc.), relayed through a side channel the CLI
   controls, in the same spirit as RFC 8628's out-of-band user code.
6. AS's `/session` handler, before minting anything:
   - Fetches the `client_id` URL (the CIMD document), enforcing:
     - SSRF guard (reject special-use/loopback IP targets)
     - 5 KB read cap
     - Must be `200 OK`
     - Reject if document contains `client_secret`, `client_secret_post`,
       `client_secret_basic`, `client_secret_jwt`, or any shared-secret
       field (Section 4.1) — this demo's CIMD client is PKCE-only, so any
       such field indicates a malformed/malicious document
   - Confirms the document's own `client_id` field matches the fetched URL
     (simple string comparison)
   - Confirms the request's `redirect_uri` exactly matches one of the
     document's `redirect_uris`
7. CLI opens (or, in `--auto-approve` mode, submits itself) `GET /login`
   with the `session_id`, entering the printed username/password. On
   success, the AS redirects to `GET /authorize`, which renders an HTML
   consent page showing the fetched `client_name`, `logo_uri`, the
   `client_id` hostname, the requested scope, and an independent
   **delegation checkbox** (see "RFC 8693 Token Exchange" below) — unless
   auto-approve is set, for fast dev iteration.
8. On `POST /authorize` approval, AS writes an authorization code record to
   DynamoDB (`code`, `client_id`, `code_challenge`, `redirect_uri`, `scope`,
   `username`, `delegation_consent`, TTL) and redirects the browser to
   `http://localhost:<PORT>/callback?code=...&state=...`.
9. CLI's loopback server captures the code, then POSTs to `/token` with
   `grant_type=authorization_code`, `code`, `code_verifier`, `client_id`,
   `redirect_uri`.
10. AS's `/token` handler validates `code_verifier` against the stored
    `code_challenge` (S256), deletes the code record (single-use), and
    mints a self-signed JWT access token (signed with the AS's own key —
    an ordinary AS signing key, unrelated to CIMD's client-key
    restrictions). The token's claims include `sub` (the resource owner's
    generated username), `client_id` (the CIMD URL), `scope`, `iat`/`exp`,
    an `aud` claim set to the Resource Server's own base URL (see
    "Audience restriction" below), and — only if the delegation checkbox
    was checked — a `may_act` claim naming the Resource Server.
11. CLI calls `GET /data` again, this time with `Authorization: Bearer
    <jwt>`.
12. Resource Server validates the JWT against the AS's published JWKS
    (`/.well-known/jwks.json`), checks expiry, and checks `aud` matches its
    own base URL. On success it returns a trivial payload plus the decoded
    token claims, plus (see next section) an OBO delegation result —
    closing the loop by showing the token is real, usable, and correctly
    scoped to this specific resource server.

Steps 5–10 are the CIMD-specific core; steps 1–3 and 11–12 are the RFC 9728
context that makes the demo feel like "connecting to a real resource," per
an earlier explicit choice to implement the full discovery dance rather
than stopping at the token response.

### Device flow (RFC 8628, `--device-flow`)

An alternative to the browser-redirect authorization_code flow above, for
input-constrained devices with no browser of their own (or, here, to
demonstrate the grant type):

1. CLI calls `POST /device_authorization` with the CIMD `client_id` and
   `scope`. The AS validates the CIMD document exactly as in step 6 above
   (minus the `redirect_uri` check — device flow has none), then mints a
   `device_code`/`user_code` pair *and* a one-time username/password (this
   demo's CLI has no separate channel to receive that credential later, so
   it's minted and returned here rather than at `/device` time). Response
   includes `verification_uri`, `verification_uri_complete`, `expires_in`,
   `interval`.
2. CLI prints the `user_code` and username/password, and (in
   `--auto-approve` mode) drives the verification itself; otherwise a human
   opens `verification_uri_complete` in a browser.
3. `GET /device` renders a form for the `user_code`; `POST /device`
   verifies it against the pending `device_code` record, then starts a
   login session tagged with that `device_code` — reusing the exact same
   `/login` + `/authorize` machinery as the authorization_code flow. The
   consent page's delegation checkbox behaves identically.
4. Meanwhile, the CLI polls `POST /token` with
   `grant_type=urn:ietf:params:oauth:grant-type:device_code` and the
   `device_code`. While the record's status is `pending`, the AS returns
   `authorization_pending` (not an error the client should stop on). Once
   the human approves at `/authorize`, the next poll gets back the same
   token shape as the authorization_code flow — same `aud`, same
   conditional `may_act`.

### RFC 8693 Token Exchange (delegation / OBO)

Demonstrates the classic delegation shape from RFC 8693 Section 1.1:
"resource server A calls backend service C on behalf of user B." Here, the
Resource Server (A) is the Downstream Service's (C) caller, acting on
behalf of whichever resource owner (B) authorized it via the consent
page's delegation checkbox.

This demo implements **delegation only**, not bare impersonation: every
exchanged token carries an `act` claim (RFC 8693 §4.1) naming the party
that performed the exchange, and the AS only permits an exchange when the
presented token's `may_act` claim (§4.4) already named that same party.
`may_act` is stamped onto the *original* grant at issuance time — as an
explicit, resource-owner-visible choice on the consent page — and `act` is
stamped onto the *new*, exchanged token at exchange time. There is no CIMD
or RFC 8693 counterpart to the consent page's delegation checkbox itself;
it is this demo's own invented UX for surfacing the resource owner's
decision.

Sequence, continuing from step 12 above:

1. Resource Server's `_data` handler inspects the inbound token's `claims`.
   If `may_act.client_id` does not name the Resource Server's own
   confidential client_id (`resource-server`, a fixed constant — this demo
   has exactly one such client, so no CIMD document or dynamic
   registration is used for it), it returns `{"authorized": false, ...}`
   under a `"downstream"` key and makes no exchange attempt. This is the
   `--no-delegation-consent` path.
2. Otherwise, the Resource Server becomes an OAuth *client* of the AS: it
   authenticates via HTTP Basic (its fixed `client_id` + a secret fetched
   from Secrets Manager, provisioned at deploy time — the one confidential
   client in this demo, hence a plain shared secret rather than
   `private_key_jwt` or CIMD) and `POST`s to `/token` with:
   - `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`
   - `subject_token` = the inbound access token
   - `subject_token_type=urn:ietf:params:oauth:token-type:access_token`
   - `resource` = the Downstream Service's base URL
3. The AS's `_token_exchange` handler:
   - Authenticates the confidential client (else `invalid_client`, 401)
   - Validates `subject_token_type` if present (else `invalid_request`)
   - Verifies `subject_token`'s signature and expiry using the AS's own
     signing key directly (not a JWKS fetch — this token was minted by
     the AS itself, so there's no need to round-trip through its own
     public JWKS endpoint) (else `invalid_request`)
   - Confirms `subject_token`'s `may_act.client_id` matches the
     authenticated client (else `invalid_grant`) — the actual delegation
     authorization check
   - Confirms `resource` is present and matches the one recognized
     downstream service (else `invalid_target` — RFC 8693 §2.1.1's error
     for "AS is unwilling or unable to issue a token for that target")
   - Issues a new JWT: `sub`/`client_id`/`scope` copied from the subject
     token, `act={"client_id": "resource-server"}`, and `aud` set to the
     requested `resource` (the Downstream Service's base URL) — a shorter
     `expires_in` (120s, vs. 600s for the original grant), since this
     token is single-purpose
   - Response shape matches RFC 8693 §2.2.1: `access_token`,
     `issued_token_type`, `token_type`, `expires_in`, `scope`
4. Resource Server calls `GET /downstream` on the Downstream Service with
   `Authorization: Bearer <exchanged token>`.
5. Downstream Service validates the token (JWKS fetch against the AS,
   signature, expiry, and — critically — `aud` must equal its own base
   URL, exactly mirroring the Resource Server's own audience check) and
   echoes back a trivial payload plus the decoded claims (showing `act`,
   the downstream `aud`, and the original `sub` unchanged).
6. Resource Server merges the Downstream Service's response under the
   `"downstream"` key of its own `/data` response, so the CLI can display
   both the original resource-server-scoped claims and the
   downstream-scoped delegation result in one trace.

The CLI's `call_protected_resource` phase renders this outcome distinctly:
authorized=false → explains no consent was given; authorized=true+error →
shows the AS/downstream error; authorized=true+success → shows the
downstream service's decoded response via `json_block`.

**Deliberate scope cut**: there is no CLI-side demo of the `invalid_target`
error path. Exercising it legitimately requires the Resource Server's
confidential client secret, which the CLI (playing the end-user role) has
no legitimate way to obtain without either adding a new dependency
(`boto3`) that would break the CLI's stdlib-only design constraint, or
echoing the secret into a plaintext CloudFormation output (defeating the
purpose of having a secret at all). `invalid_target` is implemented and
was verified directly (via `curl` with deploy-time AWS credentials, not
through the CLI) rather than demoed through the teaching script.

### Audience restriction (`aud`, RFC 8707/8693)

Every access token this AS issues — from either grant that produces an
*original* grant (authorization_code, device_code) as well as the
token-exchange grant — carries an `aud` claim restricting it to one
specific resource:

- Authorization_code and device_code grants: `aud` = the Resource
  Server's own base URL (a CDK-wired env var, `RESOURCE_SERVER_URL`,
  resolved at deploy time — see "Open implementation decisions" below for
  the construct-ordering mechanism this required).
- Token-exchange grant: `aud` = the requested `resource` parameter (the
  Downstream Service's base URL).

Both the Resource Server and the Downstream Service enforce this on
inbound tokens: each rejects (401) a token whose `aud` does not exactly
match its own base URL, even if the token's signature and expiry are
otherwise valid. This closes a specific gap where a downstream-audienced
token — deliberately narrow-purpose and short-lived (120s) — could
otherwise be replayed against the Resource Server itself, or vice versa.
This was verified directly: a legitimately-issued, downstream-audienced
token is rejected (401) by the Resource Server's `/data` while the same
token is accepted (200) by the Downstream Service it was actually minted
for.

### Negative demos (flag-selectable, same verbose/paced CLI style)

- **Redirect URI mismatch**: CLI sends a `/session` request with a
  `redirect_uri` that doesn't match the CIMD document's `redirect_uris`.
  AS rejects before ever minting a session or showing consent.
  Demonstrates Section 4.2 / RFC 9700 exact-match enforcement.
- **SSRF-blocked CIMD URL**: CLI points `client_id` at a URL that resolves
  to a blocked target (e.g., a loopback/link-local address). AS's fetch
  guard rejects it before attempting the request. Demonstrates
  Section 8.6.

## Components in detail

### 1. `ClientMetadataConstruct`

- S3 bucket (private, no public access) + CloudFront distribution with
  Origin Access Control, serving one static object: `client-metadata.json`.
- Content (uploaded via CDK `BucketDeployment`):
  ```json
  {
    "client_id": "https://<cloudfront-domain>/client-metadata.json",
    "client_name": "CIMD Demo CLI Client",
    "redirect_uris": ["http://localhost:<FIXED_PORT>/callback"],
    "token_endpoint_auth_method": "none",
    "grant_types": ["authorization_code"],
    "response_types": ["code"]
  }
  ```
- No compute, no logic — the point is that CIMD documents are just static
  files.

### 2. `AuthorizationServerConstruct`

- One Lambda function (Python), one API Gateway (HTTP API), internal path
  routing on `event["requestContext"]["http"]["path"]` / method.
- Routes:
  - `GET /.well-known/oauth-authorization-server`
  - `GET /.well-known/jwks.json`
  - `POST /session` (authorization_code flow: validates the CIMD document
    + redirect_uri, starts a login session, mints one-time credentials)
  - `POST /device_authorization` (device flow: same CIMD validation minus
    redirect_uri, mints device_code/user_code + one-time credentials)
  - `GET /device` / `POST /device` (user_code entry, starts a login
    session tagged with the device_code)
  - `GET /login` / `POST /login`
  - `GET /authorize` / `POST /authorize` (consent page, including the
    delegation checkbox; approval issues a code+redirect for the
    authorization_code flow, or marks the device_code record
    approved/denied for the device flow)
  - `POST /token` — dispatches on `grant_type` to the authorization_code
    grant, the device_code grant, or the token-exchange grant
- DynamoDB tables:
  - `AuthCodes` — partition key `code`, TTL, holds `client_id`,
    `code_challenge`, `redirect_uri`, `scope`, `username`,
    `delegation_consent`.
  - `LoginSessions` — partition key `session_id`, TTL, holds the one-time
    username/password, `authenticated` flag, and either the
    authorization_code-flow fields (`redirect_uri`/`state`/
    `code_challenge`) or a `device_code` marker.
  - `DeviceCodes` — partition key `device_code`, secondary index on
    `user_code`, TTL, holds `status` (`pending`/`approved`/`denied`),
    `client_id`, `scope`, one-time credentials, `delegation_consent`.
- Secret (Secrets Manager): the Resource Server's confidential-client
  secret, auto-generated at deploy time, read-granted only to the AS
  handler (to verify it during token exchange) and the Resource Server
  handler (to present it during token exchange).
- Signing key: AS's own key pair (Secrets Manager) for minting access
  tokens, and for directly verifying `subject_token`s during token
  exchange (no CIMD constraint applies to the *AS's* key, only to the
  CIMD *client's*).
- CDK outputs: AS base URL. Lambda environment carries the Downstream
  Service's and Resource Server's base URLs (needed to set `aud` at
  issuance time and to recognize valid `resource` values during
  exchange) — see "Open implementation decisions."

### 3. `ResourceServerConstruct`

- One Lambda function (Python), one API Gateway (HTTP API), internal
  routing.
- Routes:
  - `GET /data` — unauthenticated → `401` + `WWW-Authenticate`;
    authenticated (valid Bearer JWT, correct `aud`) → `200` with a trivial
    payload, the decoded claims, and (if `may_act` authorizes it) the
    delegation/OBO result of calling the Downstream Service on the user's
    behalf
  - `GET /.well-known/oauth-protected-resource/data` — PRM document
    listing the AS as trusted, `scopes_supported`
- Validates JWTs by fetching the AS's JWKS at request time (no caching
  needed at this scale/traffic), checking signature, expiry, and `aud`.
- Acts as a confidential OAuth client of the AS (fixed `client_id`,
  Secrets-Manager-provisioned secret) when performing token exchange.
- CDK outputs: Resource Server base URL.

### 4. `DownstreamServiceConstruct`

- One Lambda function (Python), one API Gateway (HTTP API).
- Route: `GET /downstream` — validates the inbound JWT (JWKS fetch,
  signature, expiry, and `aud` equal to its own base URL) and echoes back
  a trivial payload plus the decoded claims (showing the delegation `act`
  claim and the original user's unchanged `sub`).
- Deliberately minimal — a stub standing in for "some other backend
  service," mirroring the Resource Server's own JWT validation pattern.
- CDK outputs: Downstream Service base URL.

### 5. CLI client (`cli/`, not deployed)

- Python script, reads a config file/env populated from CDK `CfnOutput`s
  (AS URL, Resource Server URL, Downstream Service URL, CloudFront domain,
  fixed callback port).
- Runs the full sequence above, printing every HTTP request/response and
  every decoded JWT (`→`/`←` style trace, per the CreatorCraft precedent),
  pausing (waiting on Enter) between major phases: discovery → session/
  login → consent → token exchange → resource call → delegation result.
- Flags:
  - `--auto-approve` — skip the manual consent click for fast iteration
  - `--device-flow` — use the device authorization grant instead of
    authorization_code + PKCE
  - `--no-delegation-consent` — leave the consent page's delegation
    checkbox unchecked, so the Resource Server cannot exchange the token
  - `--demo-redirect-mismatch` — run the redirect_uri negative demo
  - `--demo-ssrf` — run the SSRF negative demo
  - `--no-pause` — don't wait for Enter between phases
- Runs a temporary `http.server`-based loopback listener on the fixed port
  to catch the OAuth redirect (authorization_code flow only).
- Remains stdlib-only (no third-party dependencies) — a deliberate
  constraint that shaped the "no CLI-side `invalid_target` demo" decision
  above.

## Repository layout

```
client-id-metadata-document/
├── DESIGN.md
├── infra/
│   ├── app.py                          # CDK app entrypoint
│   ├── cimd_demo/
│   │   ├── stack.py                    # single Stack, instantiates 4 constructs
│   │   ├── client_metadata.py          # ClientMetadataConstruct
│   │   ├── authorization_server.py     # AuthorizationServerConstruct
│   │   ├── resource_server.py          # ResourceServerConstruct
│   │   ├── downstream_service.py       # DownstreamServiceConstruct
│   │   └── constants.py                # shared literals (also duplicated
│   │                                    # into Lambda handlers, since
│   │                                    # Lambda code is deployed standalone
│   │                                    # and does not import CDK modules)
│   ├── lambda/
│   │   ├── authorization_server/handler.py, tokens.py, cimd.py
│   │   ├── resource_server/handler.py
│   │   └── downstream_service/handler.py
│   ├── assets/
│   │   └── client-metadata.json
│   ├── requirements.txt
│   └── cdk.json
├── cli/
│   ├── demo.py                         # main entrypoint
│   ├── trace.py                        # verbose →/← logging helpers
│   └── config.py                       # reads CDK outputs
└── README.md                           # setup + run instructions
```

## Open implementation decisions (resolved during build)

- **`/authorize` GET/POST split**: implemented as separate routes (render
  consent vs. handle Approve/Deny submission), each dispatched explicitly
  in `handle()` rather than branching on method within one function.
- **AS signing key storage**: Secrets Manager (not a KMS asymmetric key) —
  simplest option, and no CIMD constraint applies to the AS's own key.
- **JWT handling**: no third-party JWT library. Both the AS and the
  Resource/Downstream Services parse/verify JWTs manually using
  `cryptography`'s RSA primitives directly (`base64`, `json`, and
  `cryptography.hazmat.primitives.asymmetric`) — avoids adding a
  dependency for a format simple enough to implement directly, and makes
  the signature/claim verification steps fully visible as teaching
  content rather than hidden inside a library call.
- **Consent HTML**: rendered inline as an f-string in the Lambda handler,
  not a separate template file — consistent with every other HTML page
  this demo serves (login, device entry).
- **CDK construct-ordering for cross-referencing base URLs**: several
  constructs need each other's base URLs, but the constructs must be
  instantiated in some fixed order and CloudFormation resource creation
  is not actually circular here — only the *Python object construction
  order* is constrained. Resolved with a placeholder-then-overwrite
  pattern: `AuthorizationServerConstruct` is instantiated first, with
  `downstream_service_url=""` and `resource_server_url=""` placeholders;
  `DownstreamServiceConstruct` and `ResourceServerConstruct` are
  instantiated next (each needs the AS's `base_url`, which is already a
  resolvable `Fn::GetAtt` token at this point); then
  `authorization_server.handler.add_environment(...)` is called twice to
  overwrite both placeholders with the real, now-available base URLs
  before synth completes. This same pattern would generalize to any
  future construct needing a forward reference to something created
  after it.
- **Resource Server confidential client identity**: a single fixed
  `client_id` (`"resource-server"`) and Secrets-Manager-provisioned
  secret, rather than dynamic registration or a CIMD document — this demo
  has exactly one such client, so a fixed identifier is sufficient.

## Teardown

Single stack → `cdk destroy` removes everything (S3/CloudFront, all four
Lambdas/API Gateways, all three DynamoDB tables, both Secrets Manager
secrets). No cross-stack references, no manual cleanup steps, consistent
with the "spin up and tear down repeatedly for teaching" requirement.
