import json
from pathlib import Path

import pytest

from aiwaf_telemetry import consent
from aiwaf_telemetry.sanitize import sanitize

SHARED = Path(__file__).resolve().parents[2] / "shared"


def load(name):
    return json.loads((SHARED / "fixtures" / name).read_text(encoding="utf-8"))


def test_packaged_rules_match_shared_rules():
    packaged = Path(__file__).resolve().parents[1] / "src" / "aiwaf_telemetry" / "data" / "rules.json"
    assert packaged.read_bytes() == (SHARED / "rules.json").read_bytes()


@pytest.mark.parametrize("case", load("sanitize.json"), ids=lambda case: case["name"])
def test_sanitize(case):
    assert sanitize(case["input"]) == case["expected"]


@pytest.mark.parametrize("case", load("consent.json"), ids=lambda case: case["name"])
def test_consent(case):
    assert consent.resolve_mode(case["env"], case["config"]) == (case["expected"]["mode"], case["expected"]["reason"])


@pytest.mark.parametrize("case", load("endpoint.json"), ids=lambda case: case["name"])
def test_endpoint(case):
    assert consent.resolve_endpoint(case["value"]) == case["expected"]
