"""DownstreamServiceConstruct.

A stub backend service that the Resource Server calls on the user's
behalf, using a token obtained via RFC 8693 token exchange, to demonstrate
delegation (OBO). This is the "backend service C" in the classic
delegation shape: "resource server A calls backend service C on behalf of
user B" (RFC 8693 Section 1.1).

Deliberately minimal, mirroring ResourceServerConstruct -- the only
teaching content here is the `aud` audience-restriction check in the
Lambda handler; everything else is a stub.
"""
from aws_cdk import Duration, aws_lambda as lambda_
from aws_cdk.aws_apigatewayv2 import HttpApi, HttpMethod
from aws_cdk.aws_apigatewayv2_integrations import HttpLambdaIntegration
from aws_cdk.aws_lambda_python_alpha import PythonFunction
from constructs import Construct


class DownstreamServiceConstruct(Construct):
    """Lambda + API Gateway (HTTP API) downstream service."""

    def __init__(
        self, scope: Construct, construct_id: str, *, authorization_server_url: str
    ) -> None:
        super().__init__(scope, construct_id)

        self.handler = PythonFunction(
            self,
            "Handler",
            entry="lambda/downstream_service",
            index="handler.py",
            handler="handle",
            runtime=lambda_.Runtime.PYTHON_3_12,
            timeout=Duration.seconds(10),
            memory_size=256,
            environment={
                "AUTHORIZATION_SERVER_URL": authorization_server_url,
            },
        )

        self.http_api = HttpApi(
            self,
            "Api",
            api_name="cimd-demo-downstream-service",
        )

        integration = HttpLambdaIntegration("DownstreamIntegration", self.handler)

        self.http_api.add_routes(
            path="/downstream", methods=[HttpMethod.GET], integration=integration
        )

        self.base_url = self.http_api.api_endpoint
