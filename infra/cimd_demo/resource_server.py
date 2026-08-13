"""ResourceServerConstruct.

A minimal OAuth-protected resource server used to close the loop on the
CIMD demo. Implements:

  - RFC 9728 Protected Resource Metadata, pointing at the demo
    Authorization Server
  - `GET /data`: returns 401 + WWW-Authenticate when no/invalid Bearer
    token is present, or 200 + a trivial payload (plus decoded token
    claims) when a valid token from the demo AS is presented. If the
    presented token's `may_act` claim authorizes this Resource Server to
    act on the user's behalf (RFC 8693 Section 4.4 -- the user opted in
    via the consent page's delegation checkbox), this also performs an
    RFC 8693 token exchange to obtain a downstream-audienced token and
    calls the Downstream Service with it, merging its response in --
    this is the delegation/OBO demonstration.

Deliberately does not implement scope enforcement — the point of this
construct is to drive the RFC 9728 discovery sequence and the token
exchange/delegation flow, not to be an interesting API.
"""
from aws_cdk import Duration, aws_lambda as lambda_, aws_secretsmanager as secretsmanager
from aws_cdk.aws_apigatewayv2 import HttpApi, HttpMethod
from aws_cdk.aws_apigatewayv2_integrations import HttpLambdaIntegration
from aws_cdk.aws_lambda_python_alpha import PythonFunction
from constructs import Construct

from cimd_demo.constants import RESOURCE_PATH, RESOURCE_SERVER_CLIENT_ID


class ResourceServerConstruct(Construct):
    """Lambda + API Gateway (HTTP API) resource server."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        authorization_server_url: str,
        authorization_server_token_endpoint: str,
        downstream_service_url: str,
        resource_server_client_secret: secretsmanager.ISecret,
    ) -> None:
        super().__init__(scope, construct_id)

        self.handler = PythonFunction(
            self,
            "Handler",
            entry="lambda/resource_server",
            index="handler.py",
            handler="handle",
            runtime=lambda_.Runtime.PYTHON_3_12,
            timeout=Duration.seconds(10),
            memory_size=256,
            environment={
                "AUTHORIZATION_SERVER_URL": authorization_server_url,
                "AUTHORIZATION_SERVER_TOKEN_ENDPOINT": authorization_server_token_endpoint,
                "RESOURCE_PATH": RESOURCE_PATH,
                "DOWNSTREAM_SERVICE_URL": downstream_service_url,
                "RESOURCE_SERVER_CLIENT_ID": RESOURCE_SERVER_CLIENT_ID,
                "RESOURCE_SERVER_CLIENT_SECRET_ARN": resource_server_client_secret.secret_arn,
            },
        )

        resource_server_client_secret.grant_read(self.handler)

        self.http_api = HttpApi(
            self,
            "Api",
            api_name="cimd-demo-resource-server",
        )

        integration = HttpLambdaIntegration("RsIntegration", self.handler)

        for path, methods in (
            (RESOURCE_PATH, [HttpMethod.GET]),
            (
                f"/.well-known/oauth-protected-resource{RESOURCE_PATH}",
                [HttpMethod.GET],
            ),
        ):
            self.http_api.add_routes(
                path=path, methods=methods, integration=integration
            )

        self.base_url = self.http_api.api_endpoint
