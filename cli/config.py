"""Reads deployed stack configuration for the CLI client.

Configuration is sourced from the CDK stack's CfnOutputs. Rather than
requiring the learner to hand-copy values, `cdk deploy --outputs-file` can
write them to a JSON file this module reads directly; that path is checked
first, with environment variables as an override/fallback for manual runs.
"""
import json
import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_OUTPUTS_FILE = Path(__file__).resolve().parent.parent / "infra" / "outputs.json"
STACK_NAME = "CimdDemoStack"


@dataclass(frozen=True)
class DemoConfig:
    client_metadata_url: str
    authorization_server_url: str
    resource_server_url: str
    callback_port: int


def load_config(outputs_file: Path = DEFAULT_OUTPUTS_FILE) -> DemoConfig:
    values = {}

    if outputs_file.exists():
        data = json.loads(outputs_file.read_text())
        values = data.get(STACK_NAME, {})

    def get(key: str, env_var: str) -> str:
        value = os.environ.get(env_var) or values.get(key)
        if not value:
            raise RuntimeError(
                f"Missing config value for {key!r}. Deploy the stack with "
                f"`cdk deploy --outputs-file {outputs_file}` or set the "
                f"{env_var} environment variable."
            )
        return value

    return DemoConfig(
        client_metadata_url=get("ClientMetadataUrl", "CIMD_CLIENT_METADATA_URL"),
        authorization_server_url=get(
            "AuthorizationServerUrl", "CIMD_AUTHORIZATION_SERVER_URL"
        ),
        resource_server_url=get("ResourceServerUrl", "CIMD_RESOURCE_SERVER_URL"),
        callback_port=int(get("CallbackPort", "CIMD_CALLBACK_PORT")),
    )
