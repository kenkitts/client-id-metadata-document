"""CimdDemoStack — single stack instantiating all four CIMD demo
constructs: the client's metadata host, the authorization server, the
resource server, and the downstream service used to demonstrate RFC 8693
delegation (OBO). See DESIGN.md for the full architecture and rationale."""
from aws_cdk import CfnOutput, Stack, Tags
from constructs import Construct

from cimd_demo.authorization_server import AuthorizationServerConstruct
from cimd_demo.client_metadata import ClientMetadataConstruct
from cimd_demo.constants import CALLBACK_PORT
from cimd_demo.downstream_service import DownstreamServiceConstruct
from cimd_demo.resource_server import ResourceServerConstruct


class CimdDemoStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # Applied to every taggable resource in this stack's construct
        # tree -- flags this as demo/educational infrastructure that
        # should not be auto-deleted by fleet-wide cleanup tooling, and
        # attributes cost/resources to the cimd project.
        Tags.of(self).add("auto-delete", "no")
        Tags.of(self).add("project", "cimd")

        client_metadata = ClientMetadataConstruct(self, "ClientMetadata")

        # DownstreamServiceConstruct only needs the AS's base URL (to
        # fetch its JWKS for token validation), so it can be created
        # before AuthorizationServerConstruct even though the AS's Lambda
        # env needs the downstream service's URL in turn -- there is no
        # real cycle here, just two constructs that each need one output
        # of the other. CDK constructs are Python objects: base_url is
        # just a CloudFormation-resolved Fn::GetAtt token string, valid to
        # reference before the other construct instantiates it further.
        # What *does* need instantiation order is AuthorizationServer's
        # resource_server_client_secret, which ResourceServerConstruct
        # consumes -- so AuthorizationServerConstruct must exist before
        # ResourceServerConstruct.
        authorization_server = AuthorizationServerConstruct(
            self,
            "AuthorizationServer",
            downstream_service_url="",  # placeholder, set below
            resource_server_url="",  # placeholder, set below
        )

        downstream_service = DownstreamServiceConstruct(
            self,
            "DownstreamService",
            authorization_server_url=authorization_server.base_url,
        )

        resource_server = ResourceServerConstruct(
            self,
            "ResourceServer",
            authorization_server_url=authorization_server.base_url,
            authorization_server_token_endpoint=f"{authorization_server.base_url}/token",
            downstream_service_url=downstream_service.base_url,
            resource_server_client_secret=authorization_server.resource_server_client_secret,
        )

        # DOWNSTREAM_SERVICE_URL and RESOURCE_SERVER_URL are both read once
        # at Lambda cold start (see authorization_server/handler.py's
        # module-level os.environ[...]), so the AS's Lambda environment
        # must carry the real values -- the placeholders above only exist
        # to break the construct instantiation ordering (both
        # DownstreamServiceConstruct and ResourceServerConstruct need the
        # AS's base_url, so they must be created after it, even though the
        # AS's own Lambda env needs both of their URLs in turn); overwrite
        # both now that both constructs exist.
        authorization_server.handler.add_environment(
            "DOWNSTREAM_SERVICE_URL", downstream_service.base_url
        )
        authorization_server.handler.add_environment(
            "RESOURCE_SERVER_URL", resource_server.base_url
        )

        CfnOutput(
            self,
            "ClientMetadataUrl",
            value=client_metadata.metadata_url,
            description="The Client Identifier URL (CIMD document) the CLI uses as its client_id",
        )
        CfnOutput(
            self,
            "AuthorizationServerUrl",
            value=authorization_server.base_url,
            description="Base URL of the demo Authorization Server",
        )
        CfnOutput(
            self,
            "ResourceServerUrl",
            value=resource_server.base_url,
            description="Base URL of the demo Resource Server",
        )
        CfnOutput(
            self,
            "DownstreamServiceUrl",
            value=downstream_service.base_url,
            description="Base URL of the demo Downstream Service (called via RFC 8693 token exchange)",
        )
        CfnOutput(
            self,
            "CallbackPort",
            value=str(CALLBACK_PORT),
            description="Fixed local port the CLI's loopback server listens on",
        )
