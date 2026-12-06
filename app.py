import html

import streamlit as st

from analyzer import analyze
from eml_parser import EmlError, parse_eml, url_only
from llm import ACTIONS, VERDICTS, explain, fallback_explain, ollama_up

st.set_page_config(page_title="Phishing Analyzer", page_icon="🛡️", layout="wide")

# ------------------------------------------------------------------ tokens
INK, MUTED, LINE, PAGE, NAVY = "#1B2430", "#5C6877", "#E3E7EC", "#F4F6F9", "#1F3A5F"
LEVELS = {  # level -> (strong colour, tint)
    "Low": ("#2F7D5B", "#E7F2EC"),
    "Medium": ("#A86A00", "#FBF1DC"),
    "High": ("#C2410C", "#FCE9DF"),
    "Critical": ("#B42318", "#FBE4E1"),
}

CSS = f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500&display=swap');

/* ---- force a consistent light look, even if the browser/Streamlit is in dark mode ---- */
:root {{ color-scheme: light; }}
.stApp {{ background:{PAGE} !important; color:{INK} !important; }}
[data-testid="stHeader"] {{ background:transparent !important; }}
[data-testid="stSidebar"] {{ background:#FFFFFF !important; border-right:1px solid {LINE}; }}
html, body, .stApp, .stApp p, .stApp label, .stApp li, .stApp h1, .stApp h2, .stApp h3, .stApp h4,
.stApp input, .stApp textarea, .stApp button, .stApp [data-testid="stMarkdownContainer"],
.stApp [data-testid="stWidgetLabel"] {{ font-family:'IBM Plex Sans', -apple-system, 'Segoe UI', sans-serif; }}
/* never touch Streamlit's icon font (upload, visibility, sidebar arrows) */
[data-testid="stIconMaterial"], span[class*="material"], .material-icons, .material-symbols-rounded {{
  font-family:'Material Symbols Rounded', 'Material Icons' !important; }}
.stApp p, .stApp label, .stApp li, .stApp h1, .stApp h2, .stApp h3, .stApp h4,
.stApp [data-testid="stMarkdownContainer"], .stApp [data-testid="stWidgetLabel"] * {{ color:{INK}; }}
.stApp small, .stApp [data-testid="stCaptionContainer"] * {{ color:{MUTED}; }}
#MainMenu, footer {{ visibility:hidden; }}
.block-container {{ padding-top:2.4rem; max-width:1120px; }}

/* ---- masthead ---- */
.mast {{ display:flex; align-items:center; gap:14px; }}
.mast h1 {{ font-size:1.55rem; font-weight:600; letter-spacing:-.01em; margin:0; padding:0; color:{INK}; line-height:1.2; }}
.mast .sub {{ font-size:.85rem; color:{MUTED}; margin-top:2px; }}
.rule {{ height:1px; background:#DDE2E8; margin:18px 0 22px; }}

/* ---- inputs ---- */
[data-baseweb="input"], [data-baseweb="base-input"], .stTextInput input {{
  background:#FFFFFF !important; color:{INK} !important; border-radius:8px !important; }}
[data-baseweb="input"] {{ border:1px solid #CBD3DC !important; }}
[data-testid="stFileUploaderDropzone"] {{ background:#FFFFFF !important; border:1.5px dashed #AEB9C7 !important; border-radius:12px !important; padding:22px !important; }}
[data-testid="stFileUploaderDropzone"] * {{ color:{MUTED} !important; }}
[data-testid="stFileUploaderDropzone"] button {{ background:#FFFFFF !important; border:1px solid #CBD3DC !important; color:{INK} !important; }}
[data-testid="stFileUploaderDropzone"] button * {{ color:{INK} !important; }}
.stButton button, [data-testid^="stBaseButton"] {{ border-radius:8px; font-weight:500; }}
.stButton button[kind="primary"], [data-testid="stBaseButton-primary"] {{
  background:{NAVY} !important; border:1px solid {NAVY} !important; padding:.5rem 1.4rem; }}
.stButton button[kind="primary"] *, [data-testid="stBaseButton-primary"] * {{ color:#FFFFFF !important; }}
.stButton button[kind="primary"]:disabled, [data-testid="stBaseButton-primary"]:disabled {{ opacity:.35; }}
.stButton button[kind="primary"]:hover:not(:disabled) {{ background:#16304F !important; }}

/* ---- tabs ---- */
[data-baseweb="tab-list"] {{ gap:6px; border-bottom:1px solid {LINE}; }}
button[data-baseweb="tab"] {{ background:transparent !important; padding:10px 14px; }}
button[data-baseweb="tab"] p {{ font-weight:500; color:{MUTED}; }}
button[data-baseweb="tab"][aria-selected="true"] p {{ color:{NAVY}; font-weight:600; }}
[data-baseweb="tab-highlight"] {{ background:{NAVY} !important; height:2px !important; }}
[data-baseweb="tab-border"] {{ background:transparent !important; }}

/* ---- cards ---- */
.panel {{ background:#FFFFFF; border:1px solid {LINE}; border-radius:14px; padding:20px 24px;
         box-shadow:0 1px 2px rgba(16,24,40,.04); }}
.panel h4 {{ margin:0 0 12px; font-size:.95rem; font-weight:600; color:{INK}; }}
.hero {{ display:flex; flex-wrap:wrap; align-items:center; gap:18px 36px; background:#FFFFFF;
        border:1px solid {LINE}; border-top:4px solid var(--c); border-radius:14px; padding:26px 30px;
        box-shadow:0 1px 2px rgba(16,24,40,.04); }}
.hero-gauge {{ flex:0 0 230px; text-align:center; }}
.hero-gauge svg {{ width:100%; max-width:230px; display:block; margin:0 auto; }}
.hero-gauge .lvl {{ font-size:1.1rem; font-weight:600; margin-top:2px; color:var(--c); }}
.hero-body {{ flex:1 1 340px; min-width:0; }}
.ctx {{ font-size:.82rem; color:{MUTED}; margin:0 0 8px; word-break:break-all; }}
.verdict {{ font-size:1.3rem; font-weight:600; line-height:1.3; margin:0; color:{INK}; }}
.action {{ border-left:3px solid var(--c); background:var(--t); padding:12px 16px; border-radius:0 8px 8px 0;
          font-size:.92rem; line-height:1.55; margin:14px 0 18px; color:{INK}; }}
.stats {{ display:flex; gap:34px; }}
.stats b {{ display:block; font-size:1.45rem; font-weight:600; line-height:1.1; color:{INK}; }}
.stats span {{ font-size:.8rem; color:{MUTED}; }}

/* ---- findings ---- */
.grp {{ margin:0 0 20px; }}
.grp-title {{ font-size:.86rem; font-weight:600; color:#3B4755; margin:0 0 8px; }}
.grp-title code {{ font-family:'IBM Plex Mono', ui-monospace, monospace; font-size:.8rem; background:#EEF1F4;
                  color:{INK}; padding:2px 8px; border-radius:6px; word-break:break-all; }}
.finding {{ display:flex; gap:14px; align-items:flex-start; background:#FFFFFF; border:1px solid {LINE};
           border-left:4px solid var(--c); border-radius:8px; padding:10px 14px; margin-bottom:6px; }}
.finding .pts {{ flex:0 0 auto; min-width:40px; text-align:center; font-weight:600; font-size:.82rem;
                color:var(--c); background:var(--t); border-radius:6px; padding:2px 6px; }}
.finding .why {{ font-size:.92rem; line-height:1.5; color:{INK}; }}
.sev-high   {{ --c:#B42318; --t:#FBE4E1; }}
.sev-medium {{ --c:#A86A00; --t:#FBF1DC; }}
.sev-low    {{ --c:#5C6877; --t:#EEF1F4; }}
.empty {{ background:#FFFFFF; border:1.5px dashed #B9C2CE; border-radius:14px; padding:38px 24px; text-align:center;
         color:#3B4755; line-height:1.5; }}
.empty b {{ display:block; font-size:1.05rem; margin-bottom:4px; color:{INK}; }}

.checks {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr)); gap:14px; }}
.checks div {{ background:#FFFFFF; border:1px solid {LINE}; border-radius:12px; padding:16px 18px;
              font-size:.88rem; line-height:1.5; color:{MUTED}; }}
.checks b {{ display:block; font-size:.95rem; color:{INK}; margin-bottom:4px; }}

/* ---- table, headers, chips ---- */
.tbl-wrap {{ overflow-x:auto; }}
.tbl {{ width:100%; border-collapse:collapse; font-size:.88rem; }}
.tbl th {{ text-align:left; font-weight:600; color:{MUTED}; font-size:.8rem; padding:8px 12px; border-bottom:1px solid {LINE}; }}
.tbl td {{ padding:11px 12px; border-bottom:1px solid #EEF1F4; vertical-align:top; color:{INK}; }}
.tbl tr:last-child td {{ border-bottom:none; }}
.tbl .u {{ font-family:'IBM Plex Mono', monospace; font-size:.8rem; word-break:break-all; }}
.kv {{ display:grid; grid-template-columns:150px 1fr; row-gap:10px; font-size:.9rem; margin:0; }}
.kv dt {{ color:{MUTED}; }}
.kv dd {{ margin:0; font-family:'IBM Plex Mono', monospace; font-size:.82rem; word-break:break-all; color:{INK}; }}
.chip {{ display:inline-block; font-size:.78rem; font-weight:600; padding:2px 10px; border-radius:99px; margin-right:8px; }}
.chip.pass {{ background:#E7F2EC; color:#2F7D5B; }}
.chip.fail, .chip.high {{ background:#FBE4E1; color:#B42318; }}
.chip.medium {{ background:#FBF1DC; color:#A86A00; }}
.chip.none, .chip.low {{ background:#EEF1F4; color:{MUTED}; }}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)


# ------------------------------------------------------------------ helpers
def defang(s: str) -> str:
    return s.replace("http", "hxxp").replace(".", "[.]")


def esc(s) -> str:
    return html.escape(defang(str(s)))


def h(*lines: str) -> str:
    """Join HTML lines with no indentation so Markdown never treats them as a code block."""
    return "".join(l.strip() for l in lines)


def sev(pts: int) -> str:
    return "high" if pts >= 20 else "medium" if pts >= 10 else "low"


def gauge_svg(score: int, colour: str) -> str:
    arc = 251.3  # half-circle length (pi * 80)
    off = arc * (1 - score / 100)
    path = "M20 100 A80 80 0 0 1 180 100"
    return h(
        f'<svg viewBox="0 0 200 118" role="img" aria-label="Risk score {score} out of 100">',
        f'<path d="{path}" fill="none" stroke="{LINE}" stroke-width="14" stroke-linecap="round"/>',
        f'<path d="{path}" fill="none" stroke="{colour}" stroke-width="14" stroke-linecap="round" '
        f'stroke-dasharray="{arc}" stroke-dashoffset="{off:.1f}"/>',
        f'<text x="100" y="92" text-anchor="middle" font-size="44" font-weight="600" fill="{INK}">{score}</text>',
        f'<text x="100" y="113" text-anchor="middle" font-size="11" fill="{MUTED}">out of 100</text>',
        "</svg>",
    )


LOGO = h(
    '<svg width="38" height="38" viewBox="0 0 34 34" aria-hidden="true">',
    f'<rect width="34" height="34" rx="9" fill="{NAVY}"/>',
    '<path d="M17 7l8 3v6c0 5-3.4 8.4-8 10-4.6-1.6-8-5-8-10v-6z" fill="none" stroke="#fff" '
    'stroke-width="1.8" stroke-linejoin="round"/>',
    '<path d="M13.5 17l2.7 2.7 4.6-5" fill="none" stroke="#fff" stroke-width="1.8" '
    'stroke-linecap="round" stroke-linejoin="round"/></svg>',
)

SCOPE_LABELS = {"content": "Message wording", "headers": "Sender and headers",
                "attachment": "Attachments", "links": "Link text vs. destination"}


def empty(title: str, text: str):
    st.markdown(f'<div class="empty"><b>{title}</b>{text}</div>', unsafe_allow_html=True)


def render_findings(findings):
    if not findings:
        empty("No indicators found", "That doesn't guarantee the message is safe.")
        return
    groups = {}
    for pts, reason, scope in findings:
        groups.setdefault(scope, []).append((pts, reason))
    for scope, items in sorted(groups.items(), key=lambda kv: -sum(p for p, _ in kv[1])):
        title = SCOPE_LABELS.get(scope) or f"Link: <code>{esc(scope)}</code>"
        rows = "".join(
            h(f'<div class="finding sev-{sev(p)}"><span class="pts">+{p}</span>',
              f'<span class="why">{esc(r)}</span></div>')
            for p, r in sorted(items, reverse=True))
        st.markdown(f'<div class="grp"><div class="grp-title">{title}</div>{rows}</div>', unsafe_allow_html=True)


def render_links(reports):
    if not reports:
        empty("No links found", "This message doesn't contain any links.")
        return
    rows = ""
    for r in reports:
        n = len(r["flags"])
        top = sev(max((p for p, _ in r["flags"]), default=0)) if n else "pass"
        flag = f'<span class="chip {top}">{n} flag{"s" if n != 1 else ""}</span>' if n else '<span class="chip pass">Clean</span>'
        age = f'{r["age_days"]} days' if r["age_days"] is not None else "—"
        vt = f'{r["vt"]["malicious"]} malicious' if r["vt"] else "—"
        rows += f'<tr><td class="u">{esc(r["url"])}</td><td>{flag}</td><td>{age}</td><td>{vt}</td></tr>'
    st.markdown(h('<div class="panel tbl-wrap"><table class="tbl"><thead><tr><th>Link</th><th>Result</th>',
                  f'<th>Domain age</th><th>VirusTotal</th></tr></thead><tbody>{rows}</tbody></table></div>'),
                unsafe_allow_html=True)


def render_headers(parsed):
    rows = "".join(f"<dt>{esc(k)}</dt><dd>{esc(v) or '—'}</dd>" for k, v in parsed["headers"].items())
    if parsed["attachments"]:
        rows += f"<dt>Attachments</dt><dd>{esc(', '.join(parsed['attachments']))}</dd>"
    chips = "".join(
        f'<span class="chip {"pass" if v == "pass" else "fail" if v in ("fail", "softfail", "permerror") else "none"}">'
        f'{k.upper()}: {v or "not present"}</span>' for k, v in parsed["auth"].items())
    st.markdown(f'<div class="panel"><h4>Message headers</h4><dl class="kv">{rows}</dl></div>', unsafe_allow_html=True)
    st.markdown(f'<div class="panel" style="margin-top:14px"><h4>Sender authentication</h4>{chips}</div>',
                unsafe_allow_html=True)


# ------------------------------------------------------------------ masthead + sidebar
st.markdown(h(f'<div class="mast">{LOGO}<div><h1>Phishing Analyzer</h1>',
              '<div class="sub">Static analysis. Links are never opened or visited, and uploaded emails are not stored.</div></div></div>',
              '<div class="rule"></div>'), unsafe_allow_html=True)

def secret(name: str) -> str:
    try:
        return str(st.secrets.get(name, ""))
    except Exception:  # no secrets file locally
        return ""


@st.cache_data(ttl=30, show_spinner=False)
def llm_available() -> bool:
    return ollama_up()


with st.sidebar:
    st.header("Settings")
    st.markdown("**Threat intelligence**")
    vt_key = st.text_input("VirusTotal API key", type="password",
                           help="Optional. The free tier allows 4 lookups per minute. Your key is not stored.")
    demo_vt = secret("VT_KEY")
    if not vt_key and demo_vt and st.checkbox("Use the demo VirusTotal key (shared, rate-limited)"):
        vt_key = demo_vt
    check_age = st.checkbox("Check domain age", help="Uses WHOIS. Slower, but new domains are a strong signal.")
    st.markdown("**Explanation**")
    if llm_available():
        use_llm = st.checkbox("Add an AI summary (local Ollama)")
        model = st.text_input("Ollama model", "llama3.2:1b") if use_llm else "llama3.2:1b"
    else:
        use_llm, model = False, "llama3.2:1b"
        st.caption("AI summary is available when you run the app locally with Ollama. "
                   "The rule-based verdict and explanation always work.")


MAX_UPLOAD = 5 * 1024 * 1024


def run(parsed: dict):
    with st.spinner("Analyzing…"):
        result = analyze(parsed, vt_key, check_age)
        text = explain(result, parsed, model) if use_llm else fallback_explain(result)
    st.session_state["case"] = {"parsed": parsed, "result": result, "explanation": text}


# ------------------------------------------------------------------ input
tab_eml, tab_url = st.tabs(["Email (.eml)", "Single link"])
with tab_eml:
    f = st.file_uploader("Drop an .eml file here", type=["eml"], label_visibility="collapsed")
    if st.button("Analyze email", type="primary", disabled=f is None):
        if f.size > MAX_UPLOAD:
            st.error("That file is larger than 5 MB. Please upload a smaller .eml file.")
        else:
            try:
                run(parse_eml(f.getvalue()))
            except EmlError as e:
                st.error(str(e))
with tab_url:
    u = st.text_input("Link to check", placeholder="https://example.com/login", label_visibility="collapsed")
    if st.button("Analyze link", type="primary", disabled=not u.strip()):
        if len(u) > 2000:
            st.error("That link is too long to analyze.")
        else:
            run(url_only(u))

st.write("")

# ------------------------------------------------------------------ results
case = st.session_state.get("case")
if not case:
    st.markdown(h(
        '<div class="checks">',
        '<div><b>Sender and headers</b>SPF, DKIM and DMARC results, mismatched Reply-To addresses and look-alike display names.</div>',
        '<div><b>Links</b>Look-alike domains, shorteners, raw IP addresses, newly registered domains and VirusTotal reputation.</div>',
        '<div><b>Wording and attachments</b>Pressure phrases and file types that commonly carry malware.</div>',
        '</div>'), unsafe_allow_html=True)
    st.stop()

parsed, result = case["parsed"], case["result"]
level, score = result["level"], result["score"]
colour, tint = LEVELS[level]

subject = parsed["headers"].get("Subject")
ctx = f"Email: {subject}" if subject else f"Link: {parsed['urls'][0]}" if parsed["urls"] else ""
ctx = (ctx[:110] + "…") if len(ctx) > 110 else ctx

st.markdown(h(
    f'<div class="hero" style="--c:{colour};--t:{tint}">',
    f'<div class="hero-gauge">{gauge_svg(score, colour)}<div class="lvl">{level} risk</div></div>',
    '<div class="hero-body">',
    f'<p class="ctx">{esc(ctx)}</p>' if ctx else "",
    f'<p class="verdict">{html.escape(VERDICTS[level])}</p>',
    f'<div class="action">{html.escape(ACTIONS[level])}</div>',
    '<div class="stats">',
    f'<div><b>{len(result["findings"])}</b><span>indicators</span></div>',
    f'<div><b>{len(result["urls"])}</b><span>links checked</span></div>',
    f'<div><b>{len(parsed["attachments"])}</b><span>attachments</span></div>',
    "</div></div></div>"), unsafe_allow_html=True)

st.write("")
names = ["Why this score", "Links", "Plain-English summary"] + (["Headers"] if parsed["headers"] else [])
tabs = st.tabs(names)

with tabs[0]:
    render_findings(result["findings"])
with tabs[1]:
    render_links(result["urls"])
with tabs[2]:
    st.markdown(case["explanation"])
if parsed["headers"]:
    with tabs[3]:
        render_headers(parsed)