"""Legitimate-looking emails must stay Low. These guard against false positives,
the usual weak spot of rule-based detectors."""
from email.message import EmailMessage

from analyzer import analyze
from eml_parser import parse_eml

PASS = "mx.example.net; spf=pass; dkim=pass; dmarc=pass"


def build(from_hdr, html, subject="Hello", auth=PASS, return_path=None, reply_to=None) -> bytes:
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = from_hdr, "me@example.org", subject
    if auth:
        m["Authentication-Results"] = auth
    if return_path:
        m["Return-Path"] = return_path
    if reply_to:
        m["Reply-To"] = reply_to
    m.set_content("plain fallback")
    m.add_alternative(html, subtype="html")
    return m.as_bytes()


def score(raw):
    res = analyze(parse_eml(raw))
    return res["level"], res["score"], [r for _, r, _ in res["findings"]]


def assert_low(raw):
    level, pts, why = score(raw)
    assert level == "Low", f"{pts} points: {why}"


def test_google_security_alert():
    assert_low(build(
        "Google <no-reply@accounts.google.com>",
        '<p>Security alert. New sign-in on Windows.</p>'
        '<a href="https://myaccount.google.com/notifications">Check activity</a>',
        subject="Security alert"))


def test_microsoft_account_notice():
    assert_low(build(
        "Microsoft account team <account-security-noreply@accountprotection.microsoft.com>",
        '<p>We noticed a new sign-in.</p>'
        '<a href="https://account.microsoft.com/activity">Review recent activity</a>'))


def test_bank_statement_south_african_domain():
    assert_low(build(
        "FNB <noreply@fnb.co.za>",
        '<p>Your statement is ready.</p><a href="https://www.fnb.co.za/statements">fnb.co.za</a>'))


def test_amazon_order_via_mail_service():
    # Return-Path legitimately differs for mail services (amazonses.com).
    assert_low(build(
        "Amazon.co.za <order-update@amazon.co.za>",
        '<p>Your order has shipped.</p><a href="https://www.amazon.co.za/orders">View order</a>',
        return_path="<bounce@amazonses.com>"))


def test_newsletter_with_unsubscribe_link():
    assert_low(build(
        "Weekly Digest <news@example.com>",
        '<p>This week: five reads.</p>'
        '<a href="https://example.com/read/1">example.com/read/1</a> '
        '<a href="https://example.com/unsubscribe">Unsubscribe</a>'))


def test_plain_word_login_alone_is_not_alarming():
    assert_low(build(
        "Team <team@example.com>",
        "<p>Please login to the portal when you have a moment.</p>"))


def test_short_brand_word_in_unrelated_sender_name_stays_low():
    # "apple" as a whole word in a display name is a known, documented false-positive risk.
    # It must never push a harmless mail above Low on its own.
    level, pts, _ = score(build("Apple Orchard Farm <hello@orchardfarm.co.za>",
                                "<p>Our harvest is in.</p>"))
    assert level == "Low", pts
