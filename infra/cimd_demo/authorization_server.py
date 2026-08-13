"""AuthorizationServerConstruct.

A deliberately minimal OAuth Authorization Server used to teach the CIMD
flow. It implements:

  - RFC 8414 Authorization Server Metadata (advertising
    `client_id_metadata_document_supported: true`)
  - a JWKS endpoint for its own token-signing key
  - `/authorize`: fetches and validates the client's CIMD document per
    draft-ietf-oauth-client-id-metadata-document-02 Section 4-5 and the
    Section 8 security considerations (SSRF guard, size cap, shared-secret
    rejection, exact redirect_uri match), then renders an HTML consent page
  - `/session` + `/login`: a minimal resource-owner login step (one-time,
    server-generated username/password) so issued access tokens carry a
    real `sub` claim distinct from `client_id`
  - `/token`: PKCE-only authorization_code grant, plus the device_code
    grant (RFC 8628), issuing a self-signed JWT
  - `/device_authorization` + `/device`: the Device Authorization Grant
    (RFC 8628) -- a device polls /device_authorization for a device_code
    /user_code pair, a human visits /device on a separate browser, enters
    the user_code, signs in (same /login step as the auth code flow), and
    approves consent; the device's poll of /token then succeeds
  - `/token`'s token-exchange grant (RFC 8693): lets the Resource Server,
    authenticating as a confidential client with a Secrets Manager-backed
    client secret, exchange a user's access token (if the user consented
    to delegation on the consent page) for a new, downstream-audienced
    token -- the delegation/OBO demonstration

Everything lives in one Lambda with internal routing, by design (see
DESIGN.md) — this is meant to be read start to finish as a teaching
artifact, not a production AS.
"""
from aws_cdk import (
    Duration,
    RemovalPolicy,
    Stack,
    aws_dynamodb as dynamodb,
    aws_lambda as lambda_,
    aws_secretsmanager as secretsmanager,
)
from aws_cdk.aws_apigatewayv2 import HttpApi, HttpMethod
from aws_cdk.aws_apigatewayv2_integrations import HttpLambdaIntegration
from aws_cdk.aws_lambda_python_alpha import PythonFunction
from constructs import Construct


class AuthorizationServerConstruct(Construct):
    """Lambda + API Gateway (HTTP API) + DynamoDB authorization server."""

    def __init__(
        self, scope: Construct, construct_id: str, *, downstream_service_url: str, resource_server_url: str
    ) -> None:
        super().__init__(scope, construct_id)

        # Authorization codes: single-use, TTL-expired, keyed by code value.
        # Holds the PKCE code_challenge and the client/redirect_uri bound to
        # this code so /token can validate against exactly what /authorize
        # approved.
        self.auth_codes_table = dynamodb.Table(
            self,
            "AuthCodes",
            partition_key=dynamodb.Attribute(
                name="code", type=dynamodb.AttributeType.STRING
            ),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            time_to_live_attribute="ttl",
            removal_policy=RemovalPolicy.DESTROY,
        )

        # Login sessions: created by POST /session (called directly by the
        # CLI, before any browser interaction) and hold the one-time
        # username/password the CLI prints to the terminal, plus the OAuth
        # request parameters carried through the login + consent steps.
        # Keyed by session_id, TTL-expired like auth codes.
        self.login_sessions_table = dynamodb.Table(
            self,
            "LoginSessions",
            partition_key=dynamodb.Attribute(
                name="session_id", type=dynamodb.AttributeType.STRING
            ),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            time_to_live_attribute="ttl",
            removal_policy=RemovalPolicy.DESTROY,
        )

        # Device authorization grant (RFC 8628) codes: created by
        # POST /device_authorization, keyed by device_code (what the
        # polling device holds) with a GSI on user_code (what the human
        # types into the /device verification page, on a possibly
        # different device). status transitions pending -> approved/denied
        # as the human completes the /device + login + consent steps;
        # POST /token's device_code grant polls this row.
        self.device_codes_table = dynamodb.Table(
            self,
            "DeviceCodes",
            partition_key=dynamodb.Attribute(
                name="device_code", type=dynamodb.AttributeType.STRING
            ),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            time_to_live_attribute="ttl",
            removal_policy=RemovalPolicy.DESTROY,
        )
        self.device_codes_table.add_global_secondary_index(
            index_name="user_code-index",
            partition_key=dynamodb.Attribute(
                name="user_code", type=dynamodb.AttributeType.STRING
            ),
        )

        # The AS's own signing key for minting access tokens. This is an
        # ordinary AS-operated secret — unrelated to CIMD's restriction on
        # *client* credentials (Section 4.1), which does not apply to the
        # AS's own keys.
        self.signing_key_secret = secretsmanager.Secret(
            self,
            "SigningKey",
            description="RSA private key (PEM) the demo AS uses to sign access tokens",
            removal_policy=RemovalPolicy.DESTROY,
        )

        # The Resource Server's client secret, used only for the RFC 8693
        # token-exchange grant (the RS authenticates to /token as a
        # confidential client via HTTP Basic when exchanging a user's
        # token for a downstream-audienced one). Auto-generated random
        # value; both this Lambda and the Resource Server's Lambda read
        # the same secret to authenticate/be authenticated.
        self.resource_server_client_secret = secretsmanager.Secret(
            self,
            "ResourceServerClientSecret",
            description="Client secret the Resource Server uses to authenticate to /token for RFC 8693 token exchange",
            removal_policy=RemovalPolicy.DESTROY,
        )

        self.handler = PythonFunction(
            self,
            "Handler",
            entry="lambda/authorization_server",
            index="handler.py",
            handler="handle",
            runtime=lambda_.Runtime.PYTHON_3_12,
            timeout=Duration.seconds(10),
            memory_size=256,
            environment={
                "AUTH_CODES_TABLE_NAME": self.auth_codes_table.table_name,
                "LOGIN_SESSIONS_TABLE_NAME": self.login_sessions_table.table_name,
                "DEVICE_CODES_TABLE_NAME": self.device_codes_table.table_name,
                "SIGNING_KEY_SECRET_ARN": self.signing_key_secret.secret_arn,
                "RESOURCE_SERVER_CLIENT_SECRET_ARN": self.resource_server_client_secret.secret_arn,
                "DOWNSTREAM_SERVICE_URL": downstream_service_url,
                "RESOURCE_SERVER_URL": resource_server_url,
            },
        )

        self.auth_codes_table.grant_read_write_data(self.handler)
        self.login_sessions_table.grant_read_write_data(self.handler)
        self.device_codes_table.grant_read_write_data(self.handler)
        self.signing_key_secret.grant_read(self.handler)
        self.signing_key_secret.grant_write(self.handler)
        self.resource_server_client_secret.grant_read(self.handler)

        self.http_api = HttpApi(
            self,
            "Api",
            api_name="cimd-demo-authorization-server",
        )

        integration = HttpLambdaIntegration("AsIntegration", self.handler)

        for path, methods in (
            ("/.well-known/oauth-authorization-server", [HttpMethod.GET]),
            ("/.well-known/jwks.json", [HttpMethod.GET]),
            ("/session", [HttpMethod.POST]),
            ("/login", [HttpMethod.GET, HttpMethod.POST]),
            ("/authorize", [HttpMethod.GET, HttpMethod.POST]),
            ("/token", [HttpMethod.POST]),
            ("/device_authorization", [HttpMethod.POST]),
            ("/device", [HttpMethod.GET, HttpMethod.POST]),
        ):
            self.http_api.add_routes(
                path=path, methods=methods, integration=integration
            )

        self.base_url = self.http_api.api_endpoint
