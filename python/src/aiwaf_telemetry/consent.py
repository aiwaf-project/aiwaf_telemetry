"""Whether telemetry may send, where to, and the config file that records the operator's choice.

Order, first match wins:

1. ``DO_NOT_TRACK`` set to a true value: off.
2. ``AIWAF_TELEMETRY``: ``off``/``0``/``false``/``no`` is off, ``on``/``1``/``true``/``yes`` is on,
   ``log`` prints events instead of sending them; any other non-empty value is off.
3. A CI environment: off.
4. The config file written by ``aiwaf-telemetry enable`` with ``"enabled": true``: on.
5. Otherwise off.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

from .sanitize import RULES

_OFF = {"off", "0", "false", "no"}
_ON = {"on", "1", "true", "yes"}
_FALSY = {"", "0", "false", "no", "off"}
_INSTALL_ID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def valid_install_id(value: Any) -> str | None:
    """Canonical lowercase RFC 4122/9562 UUID (v1-v8), or None."""
    return value.lower() if isinstance(value, str) and _INSTALL_ID_RE.match(value) else None


def _truthy(value: str | None) -> bool:
    return value is not None and value.strip().lower() not in _FALSY


def resolve_mode(env: Mapping[str, str], config: Any) -> tuple[str, str]:
    """(mode, reason): mode is off, on or log."""
    if _truthy(env.get("DO_NOT_TRACK")):
        return "off", "do_not_track"
    setting = (env.get("AIWAF_TELEMETRY") or "").strip().lower()
    if setting:
        if setting in _OFF:
            return "off", "env_off"
        if setting in _ON:
            return "on", "env_on"
        if setting == "log":
            return "log", "env_log"
        return "off", "env_invalid"
    if any(_truthy(env.get(name)) for name in RULES["ci_variables"]):
        return "off", "ci"
    if isinstance(config, dict) and config.get("enabled") is True:
        return "on", "config"
    return "off", "default"


def resolve_endpoint(value: str | None) -> str | None:
    """The endpoint to send to, or None when the one given isn't allowed (https, or http to localhost)."""
    if not value:
        return RULES["default_endpoint"]
    try:
        parts = urlsplit(value)
        host = parts.hostname
        if parts.username is not None or parts.password is not None or not host:
            return None
        parts.port  # raises on a malformed port
    except ValueError:
        return None
    if parts.scheme == "https":
        return value
    if parts.scheme == "http":
        if host == "localhost":
            return value
        try:
            if ipaddress.ip_address(host).is_loopback:
                return value
        except ValueError:
            return None
    return None


def config_path(env: Mapping[str, str]) -> Path:
    explicit = env.get("AIWAF_TELEMETRY_CONFIG")
    if explicit:
        return Path(explicit)
    if sys.platform == "win32" and env.get("APPDATA"):
        return Path(env["APPDATA"]) / "aiwaf" / "telemetry.json"
    base = env.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "aiwaf" / "telemetry.json"


def read_config(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def install_id(config: Any) -> str | None:
    """The install ID saved with the operator's consent, if it is a UUID."""
    return valid_install_id(config.get("install_id")) if isinstance(config, dict) else None


def write_config(path: Path, enabled: bool) -> dict[str, Any]:
    """Saves the choice. Enabling keeps an existing install ID or makes a random one; disabling drops it."""
    data: dict[str, Any] = {"enabled": enabled}
    if enabled:
        data["install_id"] = install_id(read_config(path)) or str(uuid.uuid4())
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".telemetry-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
            handle.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return data
