"""Plain-English explanation: code writes verdict, reasons and advice; an optional local LLM adds a short summary only."""
import re

import requests

VERDICTS = {
    "Low": "This looks low-risk, but that doesn't guarantee it's safe.",
    "Medium": "This has some suspicious signs. Be careful.",
    "High": "This is very likely a phishing attempt.",
    "Critical": "This is almost certainly phishing. Do not interact with it.",
}
ACTIONS = {
    "Low": "Stay alert. If you weren't expecting this message, verify with the sender through a separate channel.",
    "Medium": "Don't click links or open attachments until you've verified the sender through a separate channel (call them or use their official website).",
    "High": "Don't click any links or open attachments, and don't reply. Report it to your IT team or email provider, then delete it.",
    "Critical": "Don't click any links or open attachments, and don't reply. Report it to your IT team or email provider, then delete it. If you already clicked or entered a password, change that password immediately and contact the real company.",
}

# First match wins, so more specific patterns come first.
PLAIN = [
    ("Combined signals", "The sender pretends to be a trusted company and also failed the checks that prove who sent the email."),
    ("Lookalike domain", "The web address imitates a well-known brand by swapping characters (like a 1 for an l)."),
    ("possibly disguised", "A well-known brand's name is hidden inside a web address that doesn't belong to that brand."),
    ("Possible typosquat", "The web address is a near-copy of a real brand's, with a small spelling change."),
    ("Brand", "The web address uses a famous brand's name but is not that brand's real website."),
    ("pressure/phishing phrases", "The message uses urgent or threatening wording to rush you into acting without thinking."),
    ("Suspicious phrase", "The message uses wording that scammers commonly use to pressure people."),
    ("Link text shows", "The link displays one website but actually sends you to a different one."),
    ("Display name mentions", "The sender's name claims to be a trusted company, but the email really came from a different domain."),
    ("SPF check", "The email failed a sender check (SPF), so it may not really come from who it claims."),
    ("DKIM check", "The email's digital signature check (DKIM) failed, so it may have been forged or altered."),
    ("DMARC check", "The email failed the sender's own anti-spoofing policy (DMARC)."),
    ("Reply-To", "If you reply, your message goes to a different address than the one that sent the email."),
    ("Return-Path", "Bounced replies would go to a different domain than the sender's, which is sometimes a sign of forgery."),
    ("Risky TLD", "The web address ends in an extension often used by throwaway scam sites."),
    ("not HTTPS", "The link isn't encrypted, so it isn't a secure connection."),
    ("raw IP", "The link points to a number instead of a real website name, which legitimate companies rarely do."),
    ("Punycode", "The web address uses look-alike foreign characters to impersonate another site."),
    ("shortener", "The link is shortened, which hides where it really leads."),
    ("subdomains", "The web address has an unusually long chain of parts, a common way to disguise the real site."),
    ("'@' in URL", "The link contains an '@' symbol, a trick used to disguise the real destination."),
    ("Very long URL", "The link is unusually long, which can hide the real destination."),
    ("registered only", "The website's domain was created very recently, which is typical of scam sites."),
    ("Domain is young", "The website's domain is quite new, which is somewhat common for scam sites."),
    ("VirusTotal", "Security scanners have flagged this link as malicious."),
    ("Risky attachment", "The email has an attachment type that is often used to deliver malware."),
]
# Word-boundary match so "unsafe" doesn't count as "safe", but "this is safe" does.
_DOWNPLAY = re.compile(r"\b(not a serious|not necessarily|safe|harmless|no need|don't have to)\b")


def plain(reason: str) -> str:
    for key, sentence in PLAIN:
        if key.lower() in reason.lower():
            return sentence
    return reason


def _top_findings(result, n=10):
    return [r for _, r, _ in sorted(result["findings"], reverse=True)[:n]]


def _why(result, limit=6):
    """Top reasons in plain English, with duplicates (several links, same trick) merged."""
    seen, lines = set(), []
    for reason in _top_findings(result):
        sentence = plain(reason)
        if sentence not in seen:
            seen.add(sentence)
            lines.append(f"- {sentence}")
        if len(lines) == limit:
            break
    return "\n".join(lines) or "- No specific warning signs were found."


def fallback_explain(result: dict) -> str:
    level, score = result["level"], result["score"]
    return (f"**{VERDICTS[level]}** (score {score}/100)\n\n**Why:**\n{_why(result)}\n\n"
            f"**What to do:**\n{ACTIONS[level]}")


def ollama_up(host: str = "http://localhost:11434") -> bool:
    """True if a local Ollama server answers. Always False on hosted deployments."""
    try:
        return requests.get(f"{host}/api/tags", timeout=1.5).ok
    except Exception:
        return False


def _ai_summary(why: str, level: str, model: str, host: str):
    prompt = ("Summarize these warning signs in ONE short, simple sentence for a non-technical person. "
              "Do not add advice or new facts.\n\n" + why)
    try:
        r = requests.post(f"{host}/api/generate", timeout=60, json={
            "model": model, "prompt": prompt, "stream": False, "keep_alive": "10m",
            "options": {"temperature": 0.2, "num_predict": 60}})
        r.raise_for_status()
        text = r.json()["response"].strip()
    except Exception:
        return None
    if level in ("High", "Critical") and _DOWNPLAY.search(text.lower()):
        return None  # reject summaries that downplay a dangerous result
    return text if 10 < len(text) < 300 else None


def explain(result: dict, parsed: dict, model: str = "llama3.2:1b",
            host: str = "http://localhost:11434") -> str:
    level, score = result["level"], result["score"]
    why = _why(result)
    parts = [f"**{VERDICTS[level]}** (score {score}/100)"]
    if result["findings"]:
        summary = _ai_summary(why, level, model, host)
        if summary:
            parts.append(f"**In short (AI summary):** {summary}")
    parts += [f"**Why:**\n{why}", f"**What to do:**\n{ACTIONS[level]}"]
    return "\n\n".join(parts)
