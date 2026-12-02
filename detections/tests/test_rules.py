"""Every Sigma rule must fire on its true-positive samples and stay quiet on
its false-positive samples. A rule without samples fails the suite."""
import json
import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))

from sigma_eval import load_rule, matches  # noqa: E402

RULES = sorted((ROOT / "sigma").glob("*.yml"))
REQUIRED = {"title", "id", "status", "description", "author", "date",
            "tags", "logsource", "detection", "falsepositives", "level"}


def _samples(rule_path, kind):
    path = HERE / "samples" / rule_path.stem / f"{kind}.json"
    assert path.exists(), f"missing {path.relative_to(ROOT)}"
    events = json.loads(path.read_text(encoding="utf-8"))
    assert events, f"{path.relative_to(ROOT)} is empty"
    return events


@pytest.mark.parametrize("rule_path", RULES, ids=lambda p: p.stem)
def test_metadata(rule_path):
    rule = load_rule(rule_path)
    assert REQUIRED <= rule.keys(), f"missing keys: {REQUIRED - rule.keys()}"
    assert any(t.startswith("attack.t") for t in rule["tags"]), "no ATT&CK technique tag"


@pytest.mark.parametrize("rule_path", RULES, ids=lambda p: p.stem)
def test_true_positives_fire(rule_path):
    rule = load_rule(rule_path)
    for i, event in enumerate(_samples(rule_path, "tp")):
        assert matches(rule, event), f"TP sample #{i} did not match"


@pytest.mark.parametrize("rule_path", RULES, ids=lambda p: p.stem)
def test_false_positives_stay_quiet(rule_path):
    rule = load_rule(rule_path)
    for i, event in enumerate(_samples(rule_path, "fp")):
        assert not matches(rule, event), f"FP sample #{i} matched"


def test_ids_unique():
    ids = [load_rule(p)["id"] for p in RULES]
    assert len(ids) == len(set(ids))
