"""Run the real example files through the whole pipeline."""
from pathlib import Path

from analyzer import analyze
from eml_parser import parse_eml

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_phishing_sample_is_critical():
    res = analyze(parse_eml((EXAMPLES / "phishing_sample.eml").read_bytes()))
    reasons = [r for _, r, _ in res["findings"]]
    assert res["level"] == "Critical"
    assert any("Combined signals" in r for r in reasons)
    assert any("Link text shows" in r for r in reasons)
    assert any("possibly disguised" in r or "Lookalike" in r for r in reasons)


def test_legitimate_sample_is_low():
    res = analyze(parse_eml((EXAMPLES / "legitimate_sample.eml").read_bytes()))
    assert res["level"] == "Low", res["findings"]
