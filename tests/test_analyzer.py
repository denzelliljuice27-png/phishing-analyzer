from email.message import EmailMessage

import pytest

from analyzer import analyze, check_url, registered_domain
from eml_parser import EmlError, parse_eml, url_only
from llm import fallback_explain


def reasons(findings):
    return [r for _, r, _ in findings]


def build_eml(from_hdr, body_html, reply_to=None, auth=None, subject="Hello") -> bytes:
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = from_hdr, "me@example.org", subject
    if reply_to:
        m["Reply-To"] = reply_to
    if auth:
        m["Authentication-Results"] = auth
    m.set_content("plain fallback")
    m.add_alternative(body_html, subtype="html")
    return m.as_bytes()


# ---------------------------------------------------------------- helpers
def test_registered_domain_handles_co_za():
    assert registered_domain("www.fnb.co.za") == "fnb.co.za"
    assert registered_domain("a.b.example.com") == "example.com"


# ---------------------------------------------------------------- url rules
def test_lookalike_domain_flagged():
    assert any("Lookalike" in r for _, r in check_url("https://paypa1.com/login"))


def test_official_domain_is_clean():
    assert check_url("https://www.paypal.com/signin") == []
    assert check_url("https://sars.gov.za/") == []


def test_short_brand_needs_whole_word():
    assert check_url("https://pineapple.com/") == []
    assert any("possibly disguised" in r for _, r in check_url("https://dhl-track.example.com/"))


def test_brand_hidden_in_subdomain():
    assert any("possibly disguised" in r for _, r in check_url("https://paypal.com.evil.xyz/"))


def test_shortener_ip_and_http():
    assert any("shortener" in r for _, r in check_url("https://bit.ly/abc"))
    assert any("raw IP" in r for _, r in check_url("http://192.168.1.5/x"))
    assert any("not HTTPS" in r for _, r in check_url("http://example.com"))


def test_at_sign_in_path_is_not_flagged():
    assert not any("'@'" in r for _, r in check_url("https://medium.com/@someone/post"))
    assert any("'@'" in r for _, r in check_url("https://google.com@evil.xyz/"))


def test_malformed_url_does_not_crash():
    assert check_url("http://[bad") == [(5, "Malformed URL")]


# ---------------------------------------------------------------- scoring
def test_repeated_reason_counts_once():
    parsed = url_only("http://a.xyz/1")
    parsed["urls"] = [f"http://a.xyz/{i}" for i in range(10)]
    res = analyze(parsed)
    assert reasons(res["findings"]).count("Risky TLD (.xyz)") == 1


def test_clean_newsletter_is_low():
    raw = build_eml("News <news@example.com>",
                    '<p>Our newsletter <a href="https://example.com/n">example.com/n</a></p>',
                    auth="mx; spf=pass; dkim=pass; dmarc=pass")
    res = analyze(parse_eml(raw))
    assert res["level"] == "Low", res["findings"]


def test_obvious_phishing_is_high_or_critical():
    raw = build_eml(
        "PayPal Support <help@evil.xyz>",
        '<p>URGENT: verify your account. <a href="http://paypal-secure.evil.xyz/login">www.paypal.com</a></p>',
        reply_to="other@scam.top", auth="mx; spf=fail; dkim=fail; dmarc=fail",
        subject="Account suspended")
    res = analyze(parse_eml(raw))
    r = reasons(res["findings"])
    assert res["level"] in ("High", "Critical")
    assert any("Link text shows" in x for x in r)
    assert any("Combined signals" in x for x in r)


def test_score_is_capped_at_100():
    parsed = url_only("http://1.2.3.4/")
    parsed["attachments"] = ["a.exe", "b.scr", "c.js", "d.iso", "e.lnk"]
    assert analyze(parsed)["score"] <= 100


# ---------------------------------------------------------------- parser
def test_empty_and_garbage_input():
    with pytest.raises(EmlError):
        parse_eml(b"")
    with pytest.raises(EmlError):
        parse_eml(b"\x00\x01\x02 not an email")


def test_url_only_adds_scheme():
    assert url_only("example.com/x")["urls"] == ["https://example.com/x"]


def test_trailing_punctuation_stripped_from_urls():
    raw = build_eml("a@example.com", "<p>See https://example.com/page.</p>")
    assert "https://example.com/page" in parse_eml(raw)["urls"]


# ---------------------------------------------------------------- explanation
def test_explanation_merges_duplicates_and_has_advice():
    parsed = url_only("http://a.xyz/1")
    parsed["urls"] = [f"http://a{i}.xyz/" for i in range(5)]
    text = fallback_explain(analyze(parsed))
    assert "What to do" in text
    assert text.count("extension often used by throwaway scam sites") <= 1
