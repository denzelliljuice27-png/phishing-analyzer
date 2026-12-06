"""Detection rules + risk scoring. Each rule adds (points, reason)."""
import difflib
import re
from urllib.parse import urlparse

import intel

# Weights are deliberately low for words that appear in normal mail ("login", "immediately").
KEYWORDS = {
    "verify your account": 5, "confirm your identity": 5, "account suspended": 5,
    "password expires": 5, "unusual activity": 4, "final notice": 4,
    "update your payment": 4, "gift card": 4, "wire transfer": 4,
    "your account will be": 4, "security alert": 3, "act now": 3,
    "immediately": 2, "urgent": 3, "invoice attached": 3, "click here": 2,
    "limited time": 2, "login": 1,
}
_KEYWORD_RE = {p: re.compile(rf"\b{re.escape(p)}\b") for p in KEYWORDS}

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"}
RISKY_TLDS = {"zip", "mov", "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "work", "support", "link", "rest"}
MULTI_TLDS = {"co.za", "org.za", "gov.za", "co.uk", "com.au", "co.in", "com.br"}
RISKY_EXT = {".exe", ".scr", ".js", ".vbs", ".bat", ".iso", ".html", ".htm", ".docm", ".xlsm", ".lnk"}
BRANDS = {  # brand keyword -> official registered domains (incl. common infrastructure domains)
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com",
                  "office365.com", "sharepoint.com"},
    "google": {"google.com", "gmail.com", "googleapis.com", "googleusercontent.com", "gstatic.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.co.za", "amazon.co.uk", "amazonaws.com"},
    "netflix": {"netflix.com"},
    "dhl": {"dhl.com"}, "fnb": {"fnb.co.za"}, "absa": {"absa.co.za"},
    "nedbank": {"nedbank.co.za"}, "capitec": {"capitecbank.co.za"},
    "standardbank": {"standardbank.co.za"}, "sars": {"sars.gov.za"},
}
ALL_OFFICIAL = set().union(*BRANDS.values())

MAX_URLS = 15   # URLs analysed locally
MAX_AGE = 5     # WHOIS lookups (slow)
MAX_VT = 4      # VirusTotal free tier: 4 requests/minute


# ------------------------------------------------------------------ helpers
def registered_domain(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def normalize(s: str) -> str:
    """Undo common character-swap tricks: paypa1 -> paypal, rnicrosoft -> microsoft."""
    return s.replace("rn", "m").replace("vv", "w").translate(str.maketrans("01345", "oleas"))


def tokens(s: str) -> list:
    return [t for t in re.split(r"[^a-z0-9]+", s.lower()) if t]


def brand_in(text: str, brand: str) -> bool:
    """Long brand names match as substrings; short ones (dhl, fnb, sars...) only as whole words,
    so 'pineapple' doesn't trigger 'apple'."""
    text = text.lower()
    return brand in text if len(brand) >= 6 else brand in tokens(text)


def safe_host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


# ------------------------------------------------------------------ rules
def check_keywords(text: str):
    low, hits = text.lower(), []
    for phrase, pts in KEYWORDS.items():
        if _KEYWORD_RE[phrase].search(low):
            hits.append((pts, f"Suspicious phrase: \"{phrase}\""))
    if sum(p for p, _ in hits) > 20:  # cap so keywords alone can't max the score
        hits = [(20, f"Multiple pressure/phishing phrases ({len(hits)} found)")]
    return hits


def check_brand(host: str):
    reg = registered_domain(host)
    if reg in ALL_OFFICIAL:
        return []
    label = reg.split(".")[0]
    norm_label, norm_host = normalize(label), normalize(host.lower())
    for brand in BRANDS:
        if norm_label == brand and label != brand:
            return [(25, f"Lookalike domain: {reg} imitates \"{brand}\" using character swaps")]
        if brand_in(norm_host, brand):
            return [(22, f"Brand \"{brand}\" (possibly disguised) appears in {host} but it isn't an official domain")]
        if len(brand) >= 5 and label != brand and \
                difflib.SequenceMatcher(None, norm_label, brand).ratio() >= 0.85:
            return [(18, f"Possible typosquat: {reg} is very similar to \"{brand}\"")]
    return []


def check_url(url: str):
    f = []
    try:
        p = urlparse(url)
        host = (p.hostname or "").lower()
    except ValueError:
        return [(5, "Malformed URL")]
    if not host:
        return [(5, "Malformed URL")]
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        f.append((20, "URL uses a raw IP address instead of a domain"))
    if host.startswith("xn--") or ".xn--" in host:
        f.append((20, "Punycode domain (possible homograph attack)"))
    if host in SHORTENERS:
        f.append((10, "URL shortener hides the real destination"))
    if host.count(".") >= 4:
        f.append((8, "Excessive subdomains"))
    if "@" in url.split("?")[0].split("//", 1)[-1].split("/", 1)[0]:
        f.append((15, "'@' in URL can disguise the real host"))
    if p.scheme == "http":
        f.append((5, "Link is not HTTPS"))
    tld = host.rsplit(".", 1)[-1]
    if tld in RISKY_TLDS:
        f.append((8, f"Risky TLD (.{tld})"))
    if len(url) > 120:
        f.append((5, "Very long URL"))
    f += check_brand(host)
    return f


# ------------------------------------------------------------------ main entry
def analyze(parsed: dict, vt_key: str = "", check_age: bool = False) -> dict:
    findings, seen = [], set()  # findings: (points, reason, scope)

    def add(items, scope):
        for p, r in items:
            if r in seen:  # the same reason counts once, however many links repeat it
                continue
            seen.add(r)
            findings.append((p, r, scope))

    add(check_keywords(parsed["headers"].get("Subject", "") + " " + parsed["body"]), "content")

    # --- Header checks ---
    fd = registered_domain(parsed["from_addr"].split("@")[-1]) if "@" in parsed["from_addr"] else ""
    # Return-Path differs routinely for mailing services, so it weighs less than Reply-To.
    for label, addr, pts in (("Reply-To", parsed["reply_to_addr"], 6),
                             ("Return-Path", parsed["return_path_addr"], 3)):
        if "@" in addr and fd and registered_domain(addr.split("@")[-1]) != fd:
            add([(pts, f"{label} domain differs from From domain")], "headers")
    for mech, res in parsed["auth"].items():
        if res in ("fail", "softfail", "permerror"):
            add([(8, f"{mech.upper()} check: {res}")], "headers")
    name = parsed["from_name"].lower()
    for brand, official in BRANDS.items():
        if brand_in(name, brand) and fd and fd not in official:
            add([(12, f"Display name mentions \"{brand}\" but sender domain is {fd}")], "headers")

    # Combination: impersonation + failed authentication is far stronger than either alone.
    impersonates = any(r.startswith("Display name mentions") for _, r, _ in findings)
    auth_failed = any(re.match(r"(SPF|DKIM|DMARC) check", r) for _, r, _ in findings)
    if impersonates and auth_failed:
        add([(10, "Combined signals: sender impersonates a brand and fails authentication")], "headers")

    # --- Attachments ---
    for a in parsed["attachments"]:
        if any(a.lower().endswith(e) for e in RISKY_EXT):
            add([(15, f"Risky attachment type: {a}")], "attachment")

    # --- Link text vs. real destination ---
    for l in parsed["links"]:
        if "@" in l["text"]:  # a visible email address isn't a claimed website
            continue
        m = re.search(r"([a-z0-9-]+(\.[a-z0-9-]+)+)", l["text"].lower())
        real = safe_host(l["href"])
        if m and real and registered_domain(m.group(1)) != registered_domain(real):
            add([(15, f"Link text shows {m.group(1)} but goes to {real}")], "links")

    # --- URLs: score locally first, then spend slow/limited lookups on the riskiest ---
    urls = list(dict.fromkeys(parsed["urls"]))
    reports = [{"url": u, "flags": check_url(u), "age_days": None, "vt": None} for u in urls[:MAX_URLS]]
    reports.sort(key=lambda r: -sum(p for p, _ in r["flags"]))
    age_cache = {}

    for i, rep in enumerate(reports):
        host = safe_host(rep["url"])
        flags = rep["flags"]
        if check_age and host and i < MAX_AGE:
            reg = registered_domain(host)
            if reg not in age_cache:
                age_cache[reg] = intel.domain_age_days(reg)
            age = rep["age_days"] = age_cache[reg]
            if age is not None and age < 30:
                flags.append((20, f"Domain registered only {age} days ago"))
            elif age is not None and age < 180:
                flags.append((8, f"Domain is young ({age} days)"))
        if vt_key and i < MAX_VT:
            vt = rep["vt"] = intel.virustotal_url(rep["url"], vt_key)
            if vt and vt["malicious"] >= 3:
                flags.append((30, f"VirusTotal: {vt['malicious']} engines flag as malicious"))
            elif vt and vt["malicious"] >= 1:
                flags.append((15, f"VirusTotal: {vt['malicious']} engine(s) flag as malicious"))
        add(flags, rep["url"])

    score = min(100, sum(p for p, _, _ in findings))
    level = "Low" if score < 25 else "Medium" if score < 50 else "High" if score < 75 else "Critical"
    return {"score": score, "level": level, "findings": findings, "urls": reports,
            "urls_skipped": max(0, len(urls) - MAX_URLS)}
