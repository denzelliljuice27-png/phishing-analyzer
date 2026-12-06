# 🛡️ Phishing Email & URL Analyzer

![tests](https://github.com/denzelliljuice27-png/phishing-analyzer/actions/workflows/tests.yml/badge.svg)

A Streamlit app that statically analyzes `.eml` files and single links, scores them 0-100, and explains **why** in plain English. Links are never opened or visited, and uploaded emails are processed in memory and not stored.

**Live demo:** ![(https://phishing-analyzer-h8lyfb7grlvbaagkbrvj8n.streamlit.app/](https://phishing-analyzer-h8lyfb7grlvbaagkbrvj8n.streamlit.app/)  
**Code:** this repository

![screenshot](docs/image2.PNG)
![screenshot](docs/image1.PNG)

## Try it in 30 seconds

Open the app and upload `examples/phishing_sample.eml` (expected: **Critical**) or `examples/legitimate_sample.eml` (expected: **Low**).

## What it checks

| Area | Examples |
|---|---|
| Sender and headers | SPF / DKIM / DMARC results, Reply-To and Return-Path mismatches, brand names in the display name |
| Links | Look-alike domains (`paypa1.com`), brands hidden in subdomains, shorteners, raw IPs, punycode, non-HTTPS, risky TLDs, link text vs. real destination |
| Wording | Pressure phrases ("verify your account", "final notice") |
| Attachments | Executable, script and macro file types |
| Optional intel | WHOIS domain age, VirusTotal reputation |
| Combined signals | Brand impersonation **and** failed authentication scores higher than either alone |

South African brands (SARS, FNB, Absa, Nedbank, Capitec, Standard Bank) and `.co.za` style domains are supported.

## How scoring works

Every rule adds `(points, reason)`. Identical reasons count once (ten links with the same flaw don't inflate the score), the total is capped at 100, and:

| Score | Level |
|---|---|
| 0-24 | Low |
| 25-49 | Medium |
| 50-74 | High |
| 75-100 | Critical |

The verdict, reasons and advice are written by deterministic code. An optional local LLM (Ollama) may add one summary sentence, and it is rejected if it downplays a High or Critical result.

## Architecture

`.eml` / URL → `eml_parser.py` → `analyzer.py` (rules + `intel.py` lookups) → `llm.py` (explanation) → `app.py` (UI)

## Run locally

```bash
pip install -r requirements.txt
streamlit run app.py
```

Optional: install [Ollama](https://ollama.com) and `ollama pull llama3.2:1b` to enable the AI summary.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

## Deploy (Streamlit Community Cloud)

1. Push this repo to GitHub.
2. At share.streamlit.io choose the repo, branch `main`, main file `app.py`, Python 3.12.
3. Optional demo key: *Advanced settings → Secrets* → `VT_KEY = "your-virustotal-key"`. Visitors can also paste their own key in the sidebar.

## How well does it work?

Measured with `python evaluate.py` on my own labelled emails (personal details removed):

| | Result |
|---|---|
| Phishing emails caught (Medium or above) | _X / Y_ |
| Legitimate emails wrongly flagged (Medium or above) | _X / Y_ |

_Fill this in after running the script, and note which emails were missed and why._ The regression tests in `tests/test_false_positives.py` keep common legitimate mail (Google, Microsoft, FNB, Amazon, newsletters) at Low.

## What I learned

- Keeping the verdict and advice in deterministic code, with the LLM limited to one validated sentence, avoids hallucinated security advice.
- Weights matter more than rules: common words like "login" had to be down-weighted, and identical findings count once, so ten links with the same flaw don't inflate the score.
- Tests for false positives are as important as tests for detection.

## Limitations (honest)

- Rule-based heuristics produce false positives and false negatives; this is a triage aid, not a verdict.
- `Authentication-Results` headers can be forged unless added by your own mail server.
- It does not follow redirects or inspect page content.
- VirusTotal's free tier allows 4 requests/minute, so only the riskiest 4 links are looked up.
- Brand lists are small and hand-maintained.

## License

MIT, see [LICENSE](LICENSE).
