"""Tests for the explanation layer. No Ollama needed: network calls are mocked."""
from unittest.mock import MagicMock, patch

import llm


def fake_result(level="High", reasons=("Link is not HTTPS",)):
    return {"level": level, "score": 60,
            "findings": [(5, r, "links") for r in reasons]}


def ollama_reply(text):
    resp = MagicMock()
    resp.json.return_value = {"response": text}
    resp.raise_for_status.return_value = None
    return resp


def test_downplaying_summary_is_rejected_on_high_risk():
    with patch("llm.requests.post", return_value=ollama_reply("This email is safe and harmless.")):
        assert llm._ai_summary("- x", "High", "m", "http://h") is None


def test_downplay_filter_ignores_words_like_unsafe():
    with patch("llm.requests.post", return_value=ollama_reply("This link looks unsafe and fake.")):
        assert llm._ai_summary("- x", "High", "m", "http://h") is not None


def test_downplay_filter_only_applies_to_high_and_critical():
    with patch("llm.requests.post", return_value=ollama_reply("Nothing to worry about, it is safe.")):
        assert llm._ai_summary("- x", "Low", "m", "http://h") is not None


def test_summary_length_bounds():
    with patch("llm.requests.post", return_value=ollama_reply("ok")):
        assert llm._ai_summary("- x", "Low", "m", "http://h") is None
    with patch("llm.requests.post", return_value=ollama_reply("a" * 400)):
        assert llm._ai_summary("- x", "Low", "m", "http://h") is None


def test_explain_works_when_ollama_is_down():
    with patch("llm.requests.post", side_effect=ConnectionError("down")):
        text = llm.explain(fake_result(), {})
    assert "What to do" in text and "AI summary" not in text


def test_ollama_up_false_when_unreachable():
    with patch("llm.requests.get", side_effect=ConnectionError("down")):
        assert llm.ollama_up() is False


def test_every_level_has_verdict_and_action():
    for level in ("Low", "Medium", "High", "Critical"):
        assert llm.VERDICTS[level] and llm.ACTIONS[level]


def test_known_reasons_get_plain_english():
    reasons = [
        'Lookalike domain: paypa1.com imitates "paypal" using character swaps',
        'Brand "dhl" (possibly disguised) appears in dhl-x.com but it isn\'t an official domain',
        "Possible typosquat: paypall.com is very similar to \"paypal\"",
        'Suspicious phrase: "act now"',
        "SPF check: fail", "DKIM check: fail", "DMARC check: fail",
        "Reply-To domain differs from From domain",
        "Return-Path domain differs from From domain",
        "Risky TLD (.xyz)", "Link is not HTTPS",
        "URL uses a raw IP address instead of a domain",
        "Punycode domain (possible homograph attack)",
        "URL shortener hides the real destination", "Excessive subdomains",
        "'@' in URL can disguise the real host", "Very long URL",
        "Domain registered only 3 days ago", "Domain is young (90 days)",
        "VirusTotal: 5 engines flag as malicious",
        "Risky attachment type: a.exe",
        "Link text shows a.com but goes to b.com",
        "Combined signals: sender impersonates a brand and fails authentication",
    ]
    for r in reasons:
        assert llm.plain(r) != r, f"no plain-English text for: {r}"


def test_why_merges_duplicates_and_respects_limit():
    res = fake_result(reasons=[f"Risky TLD (.x{i})" for i in range(8)])
    assert llm._why(res).count("\n") == 0  # eight identical sentences collapse to one line
    many = fake_result(reasons=["SPF check: fail", "DKIM check: fail", "DMARC check: fail",
                                "Link is not HTTPS", "Risky TLD (.xyz)", "Very long URL",
                                "URL shortener hides the real destination"])
    assert llm._why(many).count("\n") + 1 <= 6


def test_no_findings_message():
    assert "No specific warning signs" in llm._why({"findings": []})
