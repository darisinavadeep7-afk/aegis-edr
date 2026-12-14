"""Command-line interface for AegisEDR endpoint agent enrollment, execution, and removal."""

import argparse
from pathlib import Path
import shutil
import sys

from aegis_agent.agent_runner import AegisAgentRunner
from aegis_agent.config import AgentConfig
from aegis_agent.storage import AgentCredentials


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aegis-agent", description="AegisEDR Endpoint Agent")
    parser.add_argument("--state-dir", type=Path, default=None, help="Override agent state dir")
    sub = parser.add_subparsers(dest="command", required=True)

    enroll_p = sub.add_parser("enroll", help="Enroll endpoint with AegisEDR control plane")
    enroll_p.add_argument("--server-url", required=True, help="Control plane API base URL")
    enroll_p.add_argument("--enrollment-key", required=True, help="Tenant enrollment API key")
    enroll_p.add_argument("--ca-bundle", default=None, help="Path to custom CA certificate")
    enroll_p.add_argument(
        "--insecure-skip-tls-verify",
        action="store_true",
        help="Disable TLS verification (local development only)",
    )

    sub.add_parser("run", help="Run endpoint monitoring daemon")
    sub.add_parser("status", help="Display local enrollment and buffer status")
    sub.add_parser("uninstall", help="Remove local credentials and offline telemetry buffer")

    args = parser.parse_args(argv)
    config = AgentConfig.load(args.state_dir)

    if args.command == "enroll":
        config.server_url = args.server_url
        config.ca_bundle_path = args.ca_bundle
        config.verify_tls = not args.insecure_skip_tls_verify
        runner = AegisAgentRunner(config)
        creds = runner.enroll(args.enrollment_key)
        print(f"Enrolled endpoint_id={creds.endpoint_id} org={creds.organization_id}")
        return 0

    if args.command == "status":
        creds = AgentCredentials.load(config.credentials_path)
        print(f"Server URL: {config.server_url}")
        print(f"Enrolled: {'Yes (' + creds.endpoint_id + ')' if creds else 'No'}")
        return 0

    if args.command == "uninstall":
        if config.state_dir.exists():
            shutil.rmtree(config.state_dir, ignore_errors=True)
        print(f"Cleared agent state directory: {config.state_dir}")
        return 0

    if args.command == "run":
        runner = AegisAgentRunner(config)
        runner.run_forever()
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
