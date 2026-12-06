"""Parse .eml files into headers, body, links and attachments."""
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

URL_RE = re.compile(r'https?://[^\s<>"\')\]]+', re.I)
TRAILING_PUNCT = ".,;:!?"
MAX_TEXT = 500_000  # characters of body/HTML we are willing to scan


class EmlError(ValueError):
    """Raised when the input isn't a usable email."""


class LinkExtractor(HTMLParser):
    """Collects <a href> targets together with the text the reader sees."""

    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = (dict(attrs).get("href") or "").strip() or None
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href:
            self.links.append({"href": self._href, "text": "".join(self._text).strip()})
            self._href = None


def _clean(url: str) -> str:
    return url.strip().rstrip(TRAILING_PUNCT)


def parse_eml(raw: bytes) -> dict:
    if not raw or not raw.strip():
        raise EmlError("The file is empty.")
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception as e:
        raise EmlError(f"Couldn't read this file as an email ({type(e).__name__}).") from e
    if not msg.keys():
        raise EmlError("This doesn't look like a valid .eml file (no headers found).")

    plain, html, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        if part.get_content_disposition() == "attachment":
            attachments.append(part.get_filename() or "unnamed")
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except Exception:
            continue
        if ctype == "text/plain":
            plain.append(content)
        elif ctype == "text/html":
            html.append(content)

    html_text = "\n".join(html)[:MAX_TEXT]
    extractor = LinkExtractor()
    try:
        extractor.feed(html_text)
    except Exception:
        pass  # keep whatever links were found before the markup broke

    body = ("\n".join(plain) or re.sub(r"<[^>]+>", " ", html_text))[:MAX_TEXT]
    urls = set(URL_RE.findall(body)) | set(URL_RE.findall(html_text))
    urls |= {l["href"] for l in extractor.links if l["href"].lower().startswith("http")}
    urls = sorted({_clean(u) for u in urls if _clean(u)})

    auth = str(msg.get("Authentication-Results", "") or "")
    auth_results = {
        k: (m.group(1).lower() if (m := re.search(rf"\b{k}=(\w+)", auth, re.I)) else None)
        for k in ("spf", "dkim", "dmarc")
    }

    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    return {
        "headers": {
            "From": str(msg.get("From", "")),
            "Reply-To": str(msg.get("Reply-To", "")),
            "Return-Path": str(msg.get("Return-Path", "")),
            "Subject": str(msg.get("Subject", "")),
            "Date": str(msg.get("Date", "")),
            "Received hops": len(msg.get_all("Received", [])),
        },
        "from_name": from_name,
        "from_addr": from_addr,
        "reply_to_addr": parseaddr(str(msg.get("Reply-To", "")))[1],
        "return_path_addr": parseaddr(str(msg.get("Return-Path", "")))[1],
        "auth": auth_results,
        "body": body,
        "links": extractor.links,
        "urls": urls,
        "attachments": attachments,
    }


def url_only(url: str) -> dict:
    """Wrap a single pasted link in the same shape as a parsed email."""
    u = url.strip()
    if not re.match(r"[a-z][a-z0-9+.-]*://", u, re.I):
        u = "https://" + u
    return {"headers": {}, "from_name": "", "from_addr": "", "reply_to_addr": "",
            "return_path_addr": "", "auth": {}, "body": "", "links": [],
            "urls": [u], "attachments": []}
