"""aiwaf-telemetry status | enable [--yes] | disable | example"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Sequence

from . import consent
from .client import TelemetryClient
from .sanitize import RULES, sanitize

PROMPT = "Send anonymous AIWAF crash and coverage reports to bouvane.com? [y/N] "


def _status(client: TelemetryClient) -> int:
    info = client.status()
    print(f"mode: {info['mode']} ({info['reason']})")
    print(f"endpoint: {info['endpoint'] or 'invalid AIWAF_TELEMETRY_ENDPOINT'}")
    print(f"config: {info['config_path']}")
    saved = consent.install_id(consent.read_config(client.config_path))
    print(f"install ID: {saved or 'none saved (a new random one for each process)'}")
    print(f"privacy: {RULES['privacy_url']}")
    return 0


def _enable(client: TelemetryClient, assume_yes: bool) -> int:
    print("\n".join(RULES["disclosure"]))
    print()
    if not assume_yes:
        if not sys.stdin.isatty():
            print("Not enabled: run in a terminal to answer, or pass --yes.", file=sys.stderr)
            return 1
        if input(PROMPT).strip().lower() not in ("y", "yes"):
            print("Not enabled.")
            return 0
    consent.write_config(client.config_path, True)
    print(f"Enabled. Saved to {client.config_path}.")
    mode, reason = consent.resolve_mode(os.environ, {"enabled": True})
    if mode == "off":
        print(f"Note: it stays off here because of {reason} (see `aiwaf-telemetry status`).")
    return 0


def _disable(client: TelemetryClient) -> int:
    consent.write_config(client.config_path, False)
    print(f"Disabled. Saved to {client.config_path}.")
    return 0


def _example(client: TelemetryClient) -> int:
    runtime = {"language": "python", **{k: v for k, v in client._runtime_copy().items() if k != "language"}}
    examples = [
        {"type": "crash", "runtime": runtime, "exception": "KeyError",
         "frames": [{"module": "myapp.views"}, {"module": "aiwaf.middleware", "function": "process_request", "line": 42}]},
        {"type": "coverage", "runtime": runtime, "code": "init_no_app", "reason": "no_export", "count": 1},
        {"type": "rule_counts", "runtime": runtime, "period_start": "2026-12-02", "mode": "block",
         "counts": {"sql_injection": 12, "path_probe": 40}, "exemptions_added": 1},
    ]
    events = [client._envelope(body) for body in map(sanitize, examples) if body is not None]
    print(json.dumps({"schema_version": RULES["schema_version"], "events": events}, indent=2))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aiwaf-telemetry", description="Opt-in AIWAF telemetry.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status", help="show whether telemetry is on, and why")
    enable = commands.add_parser("enable", help="show what is sent and ask to turn it on")
    enable.add_argument("--yes", action="store_true", help="turn it on without asking")
    commands.add_parser("disable", help="turn it off")
    commands.add_parser("example", help="print example events, as they would be sent")
    args = parser.parse_args(argv)
    client = TelemetryClient(background=False)
    if args.command == "status":
        return _status(client)
    if args.command == "enable":
        return _enable(client, args.yes)
    if args.command == "disable":
        return _disable(client)
    return _example(client)
