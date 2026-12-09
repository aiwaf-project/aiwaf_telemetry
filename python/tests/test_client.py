import io
import json
import time

import pytest

from aiwaf_telemetry import cli, consent
from aiwaf_telemetry.client import TelemetryClient


class Recorder:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def __call__(self, endpoint, body):
        self.calls.append((endpoint, json.loads(body)))
        if self.fail:
            raise OSError("network down")

    @property
    def events(self):
        return [event for _, payload in self.calls for event in payload["events"]]


def make(tmp_path, recorder=None, **env):
    base = {"AIWAF_TELEMETRY_CONFIG": str(tmp_path / "telemetry.json")}
    base.update(env)
    return TelemetryClient(env=base, transport=recorder or Recorder(), background=False)


def test_environment_install_id_and_fork_reset(tmp_path):
    install_id = "11111111-1111-4111-8111-111111111111"
    for bad in (
        "11111111111141118111111111111111",
        "{11111111-1111-4111-8111-111111111111}",
        "00000000-0000-0000-0000-000000000000",
    ):
        assert make(tmp_path, AIWAF_TELEMETRY="on", AIWAF_TELEMETRY_INSTALL_ID=bad).install_id != bad
    client = make(tmp_path, AIWAF_TELEMETRY="on", AIWAF_TELEMETRY_INSTALL_ID=install_id.upper())
    assert client.install_id == install_id
    client.report_coverage("native_fallback")
    client._thread = object()
    client._after_fork()
    assert client._thread is None and not client._queue


def test_init_is_retried_once_with_the_same_event_id(tmp_path):
    attempts = []

    def transport(endpoint, body):
        attempts.append((time.monotonic(), json.loads(body)))
        if len(attempts) == 1:
            raise OSError("network down")

    client = make(tmp_path, transport, AIWAF_TELEMETRY="on")
    client.report_init("init", "ok")
    client.flush()
    assert len(attempts) == 2
    assert attempts[1][0] - attempts[0][0] >= 0.15
    assert attempts[0][1]["events"][0]["event_id"] == attempts[1][1]["events"][0]["event_id"]


def raise_inside_aiwaf(message):
    # Code whose module is named aiwaf.fake, so its frame counts as AIWAF's own.
    scope = {"__name__": "aiwaf.fake"}
    exec("def check(value):\n    raise ValueError(value)\n", scope)
    try:
        scope["check"](message)
    except ValueError as exc:
        return exc
    raise AssertionError("expected an exception")


def test_off_by_default_sends_nothing(tmp_path):
    recorder = Recorder()
    client = make(tmp_path, recorder)
    assert client.status()["mode"] == "off"
    client.report_exception(ValueError("secret"))
    client.report_coverage("init_no_app")
    client.count_rule("sql_injection")
    client.flush()
    assert recorder.calls == []


def test_enabled_in_config_sends_sanitized_events(tmp_path):
    consent.write_config(tmp_path / "telemetry.json", True)
    recorder = Recorder()
    client = make(tmp_path, recorder)
    client.configure(aiwaf_version="1.3.6", framework="django", framework_version="5.1")
    client.report_exception(raise_inside_aiwaf("password=hunter2"))
    client.report_coverage("init_no_app", "no_export")
    client.count_rule("sql_injection", 2)
    client.count_rule("sql_injection")
    client.add_exemptions()
    client.flush()

    endpoint, payload = recorder.calls[0]
    assert endpoint == "https://bouvane.com/api/telemetry/v1/events"
    assert payload["schema_version"] == 1
    by_type = {event["type"]: event for event in recorder.events}
    crash = by_type["crash"]
    assert crash["exception"] == "ValueError"
    assert {"module": "aiwaf.fake", "function": "check", "line": 2} in crash["frames"]
    assert "hunter2" not in json.dumps(recorder.calls)
    assert crash["install_id"] == json.loads((tmp_path / "telemetry.json").read_text())["install_id"]
    assert crash["timestamp"].endswith(":00:00Z")
    assert crash["runtime"]["framework"] == "django"
    assert by_type["coverage"]["reason"] == "no_export"
    assert by_type["rule_counts"]["counts"] == {"sql_injection": 3}
    assert by_type["rule_counts"]["exemptions_added"] == 1


def test_the_same_crash_is_sent_once(tmp_path):
    recorder = Recorder()
    client = make(tmp_path, recorder, AIWAF_TELEMETRY="on")
    for _ in range(3):
        client.report_exception(raise_inside_aiwaf("x"))
    client.flush()
    assert len(recorder.events) == 1


def test_a_failing_send_is_swallowed(tmp_path):
    recorder = Recorder(fail=True)
    client = make(tmp_path, recorder, AIWAF_TELEMETRY="on")
    client.report_coverage("native_fallback", "wasm_missing")
    client.flush()
    assert len(recorder.calls) == 1


def test_batches_are_bounded(tmp_path):
    recorder = Recorder()
    client = make(tmp_path, recorder, AIWAF_TELEMETRY="on")
    for _ in range(250):
        client.report_coverage("inputs_incomplete")
    client.flush()
    assert [len(payload["events"]) for _, payload in recorder.calls] == [100, 100, 50]


def test_log_mode_prints_instead_of_sending(tmp_path):
    recorder = Recorder()
    stream = io.StringIO()
    client = TelemetryClient(env={"AIWAF_TELEMETRY": "log", "AIWAF_TELEMETRY_CONFIG": str(tmp_path / "t.json")},
                             transport=recorder, stream=stream, background=False)
    client.report_coverage("init_failed")
    client.flush()
    assert recorder.calls == []
    assert stream.getvalue().startswith("aiwaf-telemetry (not sent): ")


def test_an_invalid_endpoint_turns_it_off(tmp_path):
    client = make(tmp_path, AIWAF_TELEMETRY="on", AIWAF_TELEMETRY_ENDPOINT="http://example.com/collect")
    assert client.status()["mode"] == "off"
    assert client.status()["reason"] == "endpoint_invalid"


def test_bad_arguments_never_raise(tmp_path):
    client = make(tmp_path, AIWAF_TELEMETRY="on")
    client.report_coverage(None, object(), "many")
    client.count_rule(None, "x")
    client.report_exception(None)
    client.flush()


def test_cli_enable_disable(tmp_path, monkeypatch, capsys):
    path = tmp_path / "telemetry.json"
    monkeypatch.setenv("AIWAF_TELEMETRY_CONFIG", str(path))
    for name in ("CI", "GITHUB_ACTIONS", "AIWAF_TELEMETRY", "DO_NOT_TRACK"):
        monkeypatch.delenv(name, raising=False)
    assert cli.main(["enable", "--yes"]) == 0
    saved = json.loads(path.read_text())
    assert saved["enabled"] is True and len(saved["install_id"]) == 36
    assert "never sends requests" in capsys.readouterr().out
    assert cli.main(["status"]) == 0
    status = capsys.readouterr().out
    assert "mode: on (config)" in status
    assert f"install ID: {saved['install_id']}" in status
    assert "privacy: https://bouvane.com/privacy/telemetry/" in status
    assert cli.main(["disable"]) == 0
    assert json.loads(path.read_text()) == {"enabled": False}


def test_cli_enable_needs_an_answer(tmp_path, monkeypatch):
    monkeypatch.setenv("AIWAF_TELEMETRY_CONFIG", str(tmp_path / "telemetry.json"))
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert cli.main(["enable"]) == 1
    assert not (tmp_path / "telemetry.json").exists()


def test_cli_example_is_sanitized(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AIWAF_TELEMETRY_CONFIG", str(tmp_path / "telemetry.json"))
    assert cli.main(["example"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert [event["type"] for event in payload["events"]] == ["crash", "coverage", "rule_counts"]
    assert payload["events"][0]["frames"][0] == {"module": "<external>", "function": None, "line": None}


@pytest.mark.parametrize("value", ["on", "log"])
def test_rule_counts_ignore_bad_rule_names(tmp_path, value):
    recorder = Recorder()
    stream = io.StringIO()
    client = TelemetryClient(env={"AIWAF_TELEMETRY": value, "AIWAF_TELEMETRY_CONFIG": str(tmp_path / "t.json")},
                             transport=recorder, stream=stream, background=False)
    client.count_rule("/admin/login?user=bob")
    client.count_rule("path_probe")
    client.flush()
    text = json.dumps(recorder.calls) + stream.getvalue()
    assert "bob" not in text and "path_probe" not in text


def test_the_real_transport_posts_json_to_a_local_endpoint(tmp_path):
    import http.server
    import threading

    received = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append((self.headers["Content-Type"], self.headers["User-Agent"], json.loads(body)))
            self.send_response(202)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = TelemetryClient(env={
            "AIWAF_TELEMETRY": "on",
            "AIWAF_TELEMETRY_CONFIG": str(tmp_path / "t.json"),
            "AIWAF_TELEMETRY_ENDPOINT": f"http://127.0.0.1:{server.server_address[1]}/events",
        }, background=False)
        client.report_coverage("manifest_failed", "no_routes")
        client.flush()
    finally:
        server.shutdown()
    assert len(received) == 1
    content_type, agent, payload = received[0]
    assert content_type == "application/json"
    assert agent == "aiwaf-telemetry/0.1.1 (python)"
    assert payload["events"][0]["code"] == "manifest_failed"


def test_report_init_sends_counts_and_codes_only(tmp_path):
    recorder = Recorder()
    client = make(tmp_path, recorder, AIWAF_TELEMETRY="on")
    client.configure(framework="flask")
    client.report_init("init", "ok", route_count=12, incomplete_routes=2,
                       incomplete_reasons={"unread_view": 2, "app/views.py:9": 1})
    client.report_init("init", "failed", failure="no_app")
    client.flush()
    first, second = recorder.events
    assert first["route_count"] == 12 and first["incomplete_reasons"] == {"unread_view": 2}
    assert second["outcome"] == "failed" and second["failure"] == "no_app"
    assert "views.py" not in json.dumps(recorder.calls)


def test_ask_consent_asks_once_and_saves_the_answer(tmp_path, monkeypatch):
    import aiwaf_telemetry

    for name in ("CI", "GITHUB_ACTIONS", "AIWAF_TELEMETRY", "DO_NOT_TRACK"):
        monkeypatch.delenv(name, raising=False)
    path = tmp_path / "telemetry.json"
    monkeypatch.setenv("AIWAF_TELEMETRY_CONFIG", str(path))
    monkeypatch.setattr(aiwaf_telemetry, "_client", None)
    asked = []
    out = []
    assert aiwaf_telemetry.ask_consent(ask=lambda q: asked.append(q) or "y", out=out.append, interactive=True) is True
    assert len(asked) == 1 and "never sends requests" in out[0]
    assert json.loads(path.read_text())["enabled"] is True
    assert aiwaf_telemetry.ask_consent(ask=lambda q: asked.append(q) or "n", out=out.append, interactive=True) is True
    assert len(asked) == 1


def test_ask_consent_saves_no_and_is_not_asked_again(tmp_path, monkeypatch):
    import aiwaf_telemetry

    for name in ("CI", "GITHUB_ACTIONS", "AIWAF_TELEMETRY", "DO_NOT_TRACK"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AIWAF_TELEMETRY_CONFIG", str(tmp_path / "telemetry.json"))
    monkeypatch.setattr(aiwaf_telemetry, "_client", None)
    assert aiwaf_telemetry.ask_consent(ask=lambda q: "", out=lambda s: None, interactive=True) is False
    assert json.loads((tmp_path / "telemetry.json").read_text()) == {"enabled": False}
    asked = []
    aiwaf_telemetry.ask_consent(ask=lambda q: asked.append(q) or "y", out=lambda s: None, interactive=True)
    assert asked == []


@pytest.mark.parametrize("env,interactive", [({"CI": "true"}, True), ({}, False), ({"AIWAF_TELEMETRY": "off"}, True)])
def test_ask_consent_never_asks_without_someone_to_answer(tmp_path, monkeypatch, env, interactive):
    import aiwaf_telemetry

    for name in ("CI", "GITHUB_ACTIONS", "AIWAF_TELEMETRY", "DO_NOT_TRACK"):
        monkeypatch.delenv(name, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("AIWAF_TELEMETRY_CONFIG", str(tmp_path / "telemetry.json"))
    monkeypatch.setattr(aiwaf_telemetry, "_client", None)
    asked = []
    assert aiwaf_telemetry.ask_consent(ask=lambda q: asked.append(q) or "y", out=lambda s: None, interactive=interactive) is False
    assert asked == [] and not (tmp_path / "telemetry.json").exists()
