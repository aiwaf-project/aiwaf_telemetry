"""Collects events, sanitizes them and sends them in the background. Nothing here raises."""

from __future__ import annotations

import atexit
import collections
import json
import logging
import os
import platform
import sys
import threading
import time
import traceback
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, TextIO

from . import consent
from ._version import __version__
from .sanitize import RULES, sanitize

log = logging.getLogger("aiwaf.telemetry")
_LIMITS = RULES["limits"]
SEND_TIMEOUT = 3.0
INIT_RETRY_DELAY = 0.25

Transport = Callable[[str, bytes], None]


def _os_name() -> str:
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform in ("win32", "cygwin"):
        return "windows"
    return "other"


def http_transport(endpoint: str, body: bytes, *, timeout: float = SEND_TIMEOUT) -> None:
    request = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": f"aiwaf-telemetry/{__version__} (python)"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - endpoint is validated
        response.read(1024)


def exception_name(exc: BaseException) -> str:
    kind = type(exc)
    module = getattr(kind, "__module__", "") or ""
    name = getattr(kind, "__qualname__", kind.__name__)
    return name if module == "builtins" else f"{module}.{name}"


def exception_frames(exc: BaseException) -> list[dict[str, Any]]:
    frames = []
    for frame, line in traceback.walk_tb(exc.__traceback__):
        code = frame.f_code
        frames.append({
            "module": frame.f_globals.get("__name__"),
            "function": getattr(code, "co_qualname", code.co_name),
            "line": line,
        })
    return frames


class TelemetryClient:
    def __init__(
        self,
        *,
        env: Mapping[str, str] | None = None,
        transport: Transport | None = None,
        stream: TextIO | None = None,
        flush_interval: float = 60.0,
        background: bool = True,
    ) -> None:
        self._env = dict(os.environ if env is None else env)
        self.config_path = consent.config_path(self._env)
        config = consent.read_config(self.config_path)
        self.mode, self.reason = consent.resolve_mode(self._env, config)
        self.endpoint = consent.resolve_endpoint(self._env.get("AIWAF_TELEMETRY_ENDPOINT"))
        if self.endpoint is None and self.mode != "off":
            self.mode, self.reason = "off", "endpoint_invalid"
            log.warning("AIWAF telemetry is off: AIWAF_TELEMETRY_ENDPOINT must be https, or http to localhost")
        self.install_id = consent.install_id(config) or _environment_install_id(self._env) or str(uuid.uuid4())
        self._transport = transport or http_transport
        self._stream = stream
        self._interval = flush_interval
        self._background = background
        self._runtime: dict[str, Any] = {
            "language": "python",
            "language_version": platform.python_version(),
            "telemetry_version": __version__,
            "os": _os_name(),
            "arch": platform.machine().lower() or None,
        }
        self._lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._queue: collections.deque[dict[str, Any]] = collections.deque(maxlen=_LIMITS["queue_events"])
        self._rules: dict[tuple[str, str], dict[str, int]] = {}
        self._exemptions: dict[tuple[str, str], int] = {}
        self._crashes: set[str] = set()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._heartbeat_day: str | None = None
        self._heartbeat_enabled = False
        if hasattr(os, "register_at_fork"):
            os.register_at_fork(after_in_child=self._after_fork)

    def _after_fork(self) -> None:
        """The parent's worker and locks do not survive a pre-fork server fork."""
        self._lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._wake = threading.Event()
        self._thread = None
        self._queue.clear()
        self._rules.clear()
        self._exemptions.clear()
        self._crashes.clear()
        self._heartbeat_day = None
        if self.enabled and self._heartbeat_enabled and self._background:
            self._start()

    @property
    def enabled(self) -> bool:
        return self.mode != "off"

    def status(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "reason": self.reason,
            "endpoint": self.endpoint,
            "config_path": str(self.config_path),
        }

    def configure(self, *, aiwaf_version: str | None = None, framework: str | None = None,
                  framework_version: str | None = None, aiwaf_mode: str | None = None,
                  storage_backend: str | None = None) -> None:
        try:
            with self._lock:
                for key, value in (("aiwaf_version", aiwaf_version), ("framework", framework),
                                   ("framework_version", framework_version), ("aiwaf_mode", aiwaf_mode),
                                   ("storage_backend", storage_backend)):
                    if value is not None:
                        self._runtime[key] = value
                if aiwaf_mode is not None or storage_backend is not None:
                    self._heartbeat_enabled = True
            self._maybe_heartbeat()
        except Exception:  # pragma: no cover - never raise into the host app
            log.debug("telemetry configure failed", exc_info=True)

    def report_exception(self, exc: BaseException) -> None:
        if not self.enabled:
            return
        try:
            body = sanitize({
                "type": "crash",
                "runtime": self._runtime_copy(),
                "exception": exception_name(exc),
                "frames": exception_frames(exc),
            })
            if body is None:
                return
            signature = json.dumps([body["exception"], body["frames"]], sort_keys=True)
            with self._lock:
                if signature in self._crashes or len(self._crashes) >= _LIMITS["crash_events_per_process"]:
                    return
                self._crashes.add(signature)
            self._enqueue(body)
        except Exception:
            log.debug("telemetry report_exception failed", exc_info=True)

    def report_coverage(self, code: str, reason: str | None = None, count: int = 1) -> None:
        if not self.enabled:
            return
        try:
            body = sanitize({"type": "coverage", "runtime": self._runtime_copy(), "code": code,
                             "reason": reason, "count": count})
            if body is not None:
                self._enqueue(body)
        except Exception:
            log.debug("telemetry report_coverage failed", exc_info=True)

    def report_init(self, command: str, outcome: str, failure: str | None = None, route_count: int = 0,
                    incomplete_routes: int = 0, incomplete_reasons: Mapping[str, int] | None = None) -> None:
        """Reports one `aiwaf init` or `aiwaf manifest` run."""
        if not self.enabled:
            return
        try:
            body = sanitize({"type": "init", "runtime": self._runtime_copy(), "command": command, "outcome": outcome,
                             "failure": failure, "route_count": route_count, "incomplete_routes": incomplete_routes,
                             "incomplete_reasons": dict(incomplete_reasons or {})})
            if body is not None:
                self._enqueue(body)
        except Exception:
            log.debug("telemetry report_init failed", exc_info=True)

    def needs_consent(self) -> bool:
        """True when nothing has decided yet: no setting, not CI, and no answer saved."""
        return self.reason == "default" and consent.read_config(self.config_path) is None

    def count_rule(self, rule: str, count: int = 1, mode: str = "block") -> None:
        if not self.enabled:
            return
        try:
            key = (_today(), mode)
            with self._lock:
                counts = self._rules.setdefault(key, {})
                counts[rule] = counts.get(rule, 0) + count
            self._start()
        except Exception:
            log.debug("telemetry count_rule failed", exc_info=True)

    def add_exemptions(self, count: int = 1, mode: str = "block") -> None:
        if not self.enabled:
            return
        try:
            key = (_today(), mode)
            with self._lock:
                self._exemptions[key] = self._exemptions.get(key, 0) + count
                self._rules.setdefault(key, {})
            self._start()
        except Exception:
            log.debug("telemetry add_exemptions failed", exc_info=True)

    def flush(self) -> None:
        """Sends everything queued now, in batches. Called in the background and at exit."""
        if not self.enabled:
            return
        try:
            with self._send_lock:
                self._maybe_heartbeat()
                self._drain_rule_counts()
                while True:
                    with self._lock:
                        batch = [self._queue.popleft() for _ in range(min(len(self._queue), _LIMITS["batch_events"]))]
                    if not batch:
                        return
                    self._send(batch)
        except Exception:
            log.debug("telemetry flush failed", exc_info=True)

    def close(self) -> None:
        self.flush()
        self._wake.set()

    # internals

    def _runtime_copy(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._runtime)

    def _maybe_heartbeat(self) -> None:
        if not self.enabled or not self._heartbeat_enabled:
            return
        day = _today()
        with self._lock:
            if self._heartbeat_day == day:
                return
            self._heartbeat_day = day
        body = sanitize({"type": "heartbeat", "runtime": self._runtime_copy()})
        if body is not None:
            self._enqueue(body)

    def _envelope(self, body: dict[str, Any]) -> dict[str, Any]:
        return {
            "schema_version": RULES["schema_version"],
            "event_id": str(uuid.uuid4()),
            "install_id": self.install_id,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:00:00Z"),
            **body,
        }

    def _enqueue(self, body: dict[str, Any]) -> None:
        event = self._envelope(body)
        with self._lock:
            self._queue.append(event)
            full = len(self._queue) >= _LIMITS["batch_events"]
        self._start()
        if full:
            self._wake.set()

    def _drain_rule_counts(self) -> None:
        with self._lock:
            rules, self._rules = self._rules, {}
            exemptions, self._exemptions = self._exemptions, {}
        runtime = self._runtime_copy()
        for (period, mode), counts in sorted(rules.items()):
            body = sanitize({"type": "rule_counts", "runtime": runtime, "period_start": period, "mode": mode,
                             "counts": counts, "exemptions_added": exemptions.get((period, mode), 0)})
            if body is not None:
                event = self._envelope(body)
                with self._lock:
                    self._queue.append(event)

    def _send(self, batch: list[dict[str, Any]]) -> None:
        payload = json.dumps({"schema_version": RULES["schema_version"], "events": batch}, separators=(",", ":"))
        if self.mode == "log":
            stream = self._stream or sys.stderr
            stream.write(f"aiwaf-telemetry (not sent): {payload}\n")
            stream.flush()
            return
        started = time.monotonic()
        try:
            self._transport(self.endpoint, payload.encode("utf-8"))
        except Exception as exc:  # a failed send is dropped, never retried into the host app
            log.debug("telemetry send failed: %s", type(exc).__name__)
            init_events = [event for event in batch if event.get("type") == "init"]
            remaining = SEND_TIMEOUT - (time.monotonic() - started) - INIT_RETRY_DELAY
            if init_events and remaining >= 0.5:
                time.sleep(INIT_RETRY_DELAY)
                try:
                    retry = json.dumps({"schema_version": RULES["schema_version"], "events": init_events},
                                       separators=(",", ":")).encode("utf-8")
                    if self._transport is http_transport:
                        http_transport(self.endpoint, retry, timeout=remaining)
                    else:
                        self._transport(self.endpoint, retry)
                except Exception:
                    log.debug("telemetry init retry failed", exc_info=True)

    def _start(self) -> None:
        if not self._background or self._thread is not None:
            return
        with self._lock:
            if self._thread is not None:
                return
            self._thread = threading.Thread(target=self._run, name="aiwaf-telemetry", daemon=True)
            self._thread.start()
        atexit.register(self.flush)

    def _run(self) -> None:
        while True:
            self._wake.wait(self._interval)
            self._wake.clear()
            self.flush()


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _environment_install_id(env: Mapping[str, str]) -> str | None:
    """Accept only an operator supplied canonical UUID (v1-v8); ignore malformed values."""
    return consent.valid_install_id(env.get("AIWAF_TELEMETRY_INSTALL_ID"))
