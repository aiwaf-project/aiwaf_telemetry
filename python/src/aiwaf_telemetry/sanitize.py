"""The allowlist every event passes through before it is queued.

Anything not named here is dropped: unknown keys, exception messages, local variables, paths,
hosts, request data. Values that fail their pattern become null, or drop the whole event when
the field is required. The same rules, from shared/rules.json, are applied by the Node.js and
Java clients and checked against the same fixtures.
"""

from __future__ import annotations

import json
import re
from importlib import resources
from typing import Any

RULES: dict[str, Any] = json.loads(
    resources.files("aiwaf_telemetry").joinpath("data/rules.json").read_text(encoding="utf-8")
)
_PATTERNS = {name: re.compile(pattern) for name, pattern in RULES["patterns"].items()}
_LIMITS = RULES["limits"]
EXTERNAL = "<external>"
ANONYMOUS = "<anonymous>"
RUNTIME_FIELDS = (
    "language",
    "language_version",
    "aiwaf_version",
    "telemetry_version",
    "framework",
    "framework_version",
    "aiwaf_mode",
    "storage_backend",
    "os",
    "arch",
)


def _matches(name: str, value: Any) -> bool:
    return isinstance(value, str) and _PATTERNS[name].fullmatch(value) is not None


def _integer(value: Any, low: int, high: int) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, float):
        if not value.is_integer():
            return None
        value = int(value)
    if isinstance(value, int) and low <= value <= high:
        return value
    return None


def _runtime(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict) or value.get("language") not in RULES["languages"]:
        return None
    os_name = value.get("os")
    if isinstance(os_name, str):
        os_name = os_name if os_name in RULES["os"] else "other"
    else:
        os_name = None
    return {
        "language": value["language"],
        "language_version": value.get("language_version") if _matches("version", value.get("language_version")) else None,
        "aiwaf_version": value.get("aiwaf_version") if _matches("version", value.get("aiwaf_version")) else None,
        "telemetry_version": value.get("telemetry_version") if _matches("version", value.get("telemetry_version")) else None,
        "framework": value.get("framework") if _matches("framework", value.get("framework")) else None,
        "framework_version": value.get("framework_version") if _matches("version", value.get("framework_version")) else None,
        "aiwaf_mode": value.get("aiwaf_mode") if value.get("aiwaf_mode") in RULES["modes"] else None,
        "storage_backend": value.get("storage_backend") if value.get("storage_backend") in RULES["storage_backends"] else None,
        "os": os_name,
        "arch": value.get("arch") if _matches("arch", value.get("arch")) else None,
    }


def is_aiwaf_module(module: Any) -> bool:
    if not _matches("module", module):
        return False
    return module in RULES["aiwaf_modules"] or any(module.startswith(p) for p in RULES["aiwaf_module_prefixes"])


def _exception(value: Any) -> str:
    if not _matches("exception", value):
        return EXTERNAL
    if value in RULES["exception_names"] or any(value.startswith(p) for p in RULES["exception_prefixes"]):
        return value
    return EXTERNAL


def _frames(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    frames: list[dict[str, Any]] = []
    for frame in value:
        module = frame.get("module") if isinstance(frame, dict) else None
        if is_aiwaf_module(module):
            function = frame.get("function")
            frames.append({
                "module": module,
                "function": function if _matches("function", function) else ANONYMOUS,
                "line": _integer(frame.get("line"), 0, _LIMITS["max_line"]),
            })
        elif not frames or frames[-1]["module"] != EXTERNAL:
            frames.append({"module": EXTERNAL, "function": None, "line": None})
    return frames[-_LIMITS["frames"]:]


def _counts(raw: Any) -> dict[str, int]:
    """Token keys with non-negative integer values, sorted, at most rule_keys of them."""
    counts: dict[str, int] = {}
    if isinstance(raw, dict):
        for key in sorted(k for k in raw if _matches("token", k)):
            value = _integer(raw[key], 0, _LIMITS["max_int"])
            if value is not None:
                counts[key] = value
            if len(counts) >= _LIMITS["rule_keys"]:
                break
    return counts


def sanitize(event: Any) -> dict[str, Any] | None:
    """The event reduced to its allowed fields, or None when it can't be sent at all."""
    if not isinstance(event, dict):
        return None
    runtime = _runtime(event.get("runtime"))
    if runtime is None:
        return None
    kind = event.get("type")
    if kind == "heartbeat":
        return {"type": "heartbeat", "runtime": runtime}
    if kind == "crash":
        return {
            "type": "crash",
            "runtime": runtime,
            "exception": _exception(event.get("exception")),
            "frames": _frames(event.get("frames")),
        }
    if kind == "coverage":
        if event.get("code") not in RULES["coverage_codes"]:
            return None
        reason = event.get("reason")
        count = _integer(event.get("count"), 1, _LIMITS["max_int"])
        return {
            "type": "coverage",
            "runtime": runtime,
            "code": event["code"],
            "reason": reason if _matches("token", reason) else None,
            "count": count if count is not None else 1,
        }
    if kind == "rule_counts":
        period = event.get("period_start")
        mode = event.get("mode")
        if not _matches("date", period) or mode not in RULES["modes"]:
            return None
        counts = {key: value for key, value in _counts(event.get("counts")).items()
                  if key in RULES["rule_names"]}
        exemptions = _integer(event.get("exemptions_added"), 0, _LIMITS["max_int"])
        return {
            "type": "rule_counts",
            "runtime": runtime,
            "period_start": period,
            "mode": mode,
            "counts": counts,
            "exemptions_added": exemptions if exemptions is not None else 0,
        }
    if kind == "init":
        command, outcome = event.get("command"), event.get("outcome")
        if command not in RULES["init_commands"] or outcome not in RULES["init_outcomes"]:
            return None
        failure = None
        if outcome == "failed":
            failure = event.get("failure") if event.get("failure") in RULES["init_failures"] else "error"
        routes = _integer(event.get("route_count"), 0, _LIMITS["max_int"])
        incomplete = _integer(event.get("incomplete_routes"), 0, _LIMITS["max_int"])
        return {
            "type": "init",
            "runtime": runtime,
            "command": command,
            "outcome": outcome,
            "failure": failure,
            "route_count": routes if routes is not None else 0,
            "incomplete_routes": incomplete if incomplete is not None else 0,
            "incomplete_reasons": _counts(event.get("incomplete_reasons")),
        }
    return None
