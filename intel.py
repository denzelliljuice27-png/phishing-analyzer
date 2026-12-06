"""External lookups (WHOIS domain age, VirusTotal). Both fail safe: any problem returns None."""
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import requests

WHOIS_TIMEOUT = 8  # seconds; python-whois has no timeout of its own and can hang


def _whois_created(domain: str):
    import whois
    created = whois.whois(domain).creation_date
    if isinstance(created, (list, tuple)):
        created = created[0] if created else None
    return created


def domain_age_days(domain: str):
    pool = ThreadPoolExecutor(max_workers=1)
    try:
        created = pool.submit(_whois_created, domain).result(timeout=WHOIS_TIMEOUT)
        if not isinstance(created, datetime):
            return None
        now = datetime.now(created.tzinfo) if created.tzinfo else datetime.now()
        return max(0, (now - created).days)
    except Exception:
        return None
    finally:
        pool.shutdown(wait=False)  # don't wait for a stuck lookup


def virustotal_url(url: str, api_key: str):
    """Returns {'malicious': n, 'suspicious': n} or None. Free tier: 4 requests/min.
    Looks up an existing report only; it never submits the URL for scanning or visits it."""
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        r = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}",
                         headers={"x-apikey": api_key}, timeout=15)
        if r.status_code != 200:  # 404 = unknown URL, 429 = rate limited, 401 = bad key
            return None
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        return {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0)}
    except Exception:
        return None
