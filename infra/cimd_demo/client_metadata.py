"""ClientMetadataConstruct.

Hosts a Client ID Metadata Document (CIMD) as a static JSON file served over
HTTPS via CloudFront, backed by a private S3 bucket.

This construct deliberately contains no compute and no server-side logic —
that is the point of a CIMD: it is a fact about the client, published as a
plain file the client controls, not a service the client runs.

Chicken-and-egg note: the CIMD document's own `client_id` field must equal
the exact URL it is served from (per spec Section 4), but that URL depends
on the CloudFront distribution's generated domain name, which isn't known
until the distribution is created. We resolve this by building the JSON
content in CDK *after* the distribution exists (so we can reference its
domain name) and uploading it via BucketDeployment's `Source.data(...)`
rather than a static asset file checked into the repo.
"""
import json

from aws_cdk import (
    RemovalPolicy,
    aws_cloudfront as cloudfront,
    aws_cloudfront_origins as origins,
    aws_s3 as s3,
    aws_s3_deployment as s3_deployment,
)
from constructs import Construct

from cimd_demo.constants import CALLBACK_PATH, CALLBACK_PORT

METADATA_DOCUMENT_KEY = "client-metadata.json"


class ClientMetadataConstruct(Construct):
    """S3 + CloudFront hosting of a static Client ID Metadata Document."""

    def __init__(self, scope: Construct, construct_id: str) -> None:
        super().__init__(scope, construct_id)

        bucket = s3.Bucket(
            self,
            "MetadataBucket",
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            removal_policy=RemovalPolicy.DESTROY,
            auto_delete_objects=True,
            enforce_ssl=True,
        )

        distribution = cloudfront.Distribution(
            self,
            "MetadataDistribution",
            default_behavior=cloudfront.BehaviorOptions(
                origin=origins.S3BucketOrigin.with_origin_access_control(bucket),
                viewer_protocol_policy=cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
                cache_policy=cloudfront.CachePolicy.CACHING_OPTIMIZED,
            ),
            comment="CIMD demo: client-hosted Client ID Metadata Document",
        )

        self.domain_name = distribution.distribution_domain_name
        self.metadata_url = f"https://{self.domain_name}/{METADATA_DOCUMENT_KEY}"

        # The document's own `client_id` must exactly match the URL it is
        # fetched from (spec Section 4). Since redirect_uris must also be
        # fixed at deploy time for the CLI's loopback callback, both are
        # baked in here.
        document = {
            "client_id": self.metadata_url,
            "client_name": "CIMD Demo CLI Client",
            "client_uri": f"https://{self.domain_name}/",
            "redirect_uris": [f"http://localhost:{CALLBACK_PORT}{CALLBACK_PATH}"],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
        }

        s3_deployment.BucketDeployment(
            self,
            "DeployMetadataDocument",
            sources=[
                s3_deployment.Source.data(
                    METADATA_DOCUMENT_KEY, json.dumps(document, indent=2)
                )
            ],
            destination_bucket=bucket,
            distribution=distribution,
            distribution_paths=[f"/{METADATA_DOCUMENT_KEY}"],
        )
