#!/usr/bin/env python3
"""CDK app entrypoint for the CIMD educational demo."""
import aws_cdk as cdk

from cimd_demo.stack import CimdDemoStack

app = cdk.App()

CimdDemoStack(
    app,
    "CimdDemoStack",
    description="Educational demo of the OAuth Client ID Metadata Document (CIMD) flow",
)

app.synth()
