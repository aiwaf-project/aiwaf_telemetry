"""Opt-in, anonymous crash and coverage telemetry for AIWAF.

Off unless the operator turns it on (``aiwaf-telemetry enable`` or ``AIWAF_TELEMETRY=on``).
It never sends request data, IP addresses, paths, hosts, headers or exception messages: see
README.md for exactly what each event holds. Every function here is safe to call when
telemetry is off, and none of them raises.
"""

from __future__ import annotations

import sys
import threading
from typing import Any, Callable, Mapping, Optional

from ._version import __version__
from .client import TelemetryClient
from .sanitize import sanitize

__all__ = [
    "__version__",
    "TelemetryClient",
    "add_exemptions",
    "ask_consent",
    "configure",
    "count_rule",
    "flush",
    "get_client",
    "report_coverage",
    "report_exception",
    "report_init",
    "sanitize",
    "status",
]

_client: TelemetryClient | None = None
_lock = threading.Lock()


def get_client() -> TelemetryClient:
    """The process-wide client, created on first use from the environment and config file."""
    global _client
    if _client is None:
        with _lock:
            if _client is None:
                _client = TelemetryClient()
    return _client


def configure(*, aiwaf_version: str | None = None, framework: str | None = None,
              framework_version: str | None = None, aiwaf_mode: str | None = None,
              storage_backend: str | None = None) -> None:
    """Sets the AIWAF version and framework reported with every event."""
    get_client().configure(aiwaf_version=aiwaf_version, framework=framework,
                           framework_version=framework_version, aiwaf_mode=aiwaf_mode,
                           storage_backend=storage_backend)


def report_exception(exc: BaseException) -> None:
    """Reports an exception's type and AIWAF's own stack frames, never its message."""
    get_client().report_exception(exc)


def report_coverage(code: str, reason: str | None = None, count: int = 1) -> None:
    """Reports a coverage gap, such as ``init_no_app`` with reason ``esm_app``."""
    get_client().report_coverage(code, reason, count)


def count_rule(rule: str, count: int = 1, mode: str = "block") -> None:
    """Adds to today's count for a rule; counts are sent as daily totals."""
    get_client().count_rule(rule, count, mode)


def add_exemptions(count: int = 1, mode: str = "block") -> None:
    """Adds to today's count of exemptions or allow-list entries added."""
    get_client().add_exemptions(count, mode)


def report_init(command: str, outcome: str, failure: Optional[str] = None, route_count: int = 0,
                incomplete_routes: int = 0, incomplete_reasons: Optional[Mapping[str, int]] = None) -> None:
    """Reports one `aiwaf init` run: its outcome, failing step, routes and incomplete-input reason codes."""
    get_client().report_init(command, outcome, failure, route_count, incomplete_routes, incomplete_reasons)


def ask_consent(ask: Callable[[str], str] = input, out: Callable[[str], None] = print,
                interactive: Optional[bool] = None) -> bool:
    """Asks once whether to send telemetry, if nothing has decided yet and someone can answer.

    Saves the answer either way, so it isn't asked again. Returns whether telemetry is on now.
    Never raises.
    """
    global _client
    try:
        client = get_client()
        if interactive is None:
            interactive = sys.stdin.isatty()
        if not interactive or not client.needs_consent():
            return client.enabled
        from . import consent
        from .cli import PROMPT
        from .sanitize import RULES

        out("\n".join(RULES["disclosure"]))
        answer = ask(PROMPT).strip().lower() in ("y", "yes")
        consent.write_config(client.config_path, answer)
        with _lock:
            _client = None
        return get_client().enabled
    except (Exception, KeyboardInterrupt, EOFError):
        return False


def flush() -> None:
    get_client().flush()


def status() -> dict[str, Any]:
    return get_client().status()
