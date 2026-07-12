<div align="center">

# 🛡️ CyberShield AI

**A lightweight phishing URL and malware file scanner — Flask backend, rule-based scoring, VirusTotal/PhishTank enrichment, and PDF threat reports.**

![Python](https://img.shields.io/badge/Python-0d1012?style=flat-square&logo=python&logoColor=4dd4e8&labelColor=0d1012)
![Flask](https://img.shields.io/badge/Flask-0d1012?style=flat-square&logo=flask&logoColor=4dd4e8&labelColor=0d1012)
![VirusTotal](https://img.shields.io/badge/VirusTotal-0d1012?style=flat-square&logo=virustotal&logoColor=4dd4e8&labelColor=0d1012)
![License](https://img.shields.io/badge/License-MIT-0d1012?style=flat-square&labelColor=0d1012&color=4dd4e8)

</div>

<br/>

## What it does

CyberShield AI is a two-module security scanner with a Flask web front end:

- **Phishing module** — extracts 13 features from a submitted URL (HTTPS presence, suspicious keywords, TLD reputation, brand impersonation in subdomains, IP-literal URLs, etc.), scores them with a rule-based engine, then enriches the verdict with live **VirusTotal** and **PhishTank** lookups.
- **Malware module** — hashes an uploaded file (SHA256/MD5), parses PE headers where applicable (imports, suspicious Windows API calls, section entropy for packed/encrypted binaries), extracts suspicious strings, and cross-checks the hash against **VirusTotal**.
- **Report module** — generates a formatted PDF threat report from the most recent scan results, built with `fpdf2`.

<br/>

## Project structure

```
cybershield/
├── app.py                     # Flask routes and app entrypoint
├── module1_phishing/
│   └── scanner.py              # URL feature extraction + scoring + API enrichment
├── module2_malware/
│   └── scanner.py              # File hashing + PE analysis + VirusTotal hash lookup
├── module3_report/
│   └── generator.py            # PDF report generation (fpdf2)
├── templates/
│   └── index.html              # Front-end UI
├── requirements.txt
├── .env.example                 # Copy to .env and fill in your own keys
└── .gitignore
```

<br/>

## Setup

```bash
git clone https://github.com/Aditya-Sec/CyberShield-AI.git
cd CyberShield-AI

python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

pip install -r requirements.txt

cp .env.example .env            # then fill in your own VirusTotal/PhishTank keys

python app.py
# Open http://127.0.0.1:5000
```

Get a free VirusTotal API key at [virustotal.com/gui/join-us](https://www.virustotal.com/gui/join-us) — the app runs without one, but VirusTotal enrichment will be skipped.

<br/>

## A note on the demo mode

The malware scanner includes a set of **filename-based demo responses** (files with `eicar`, `ransomware`, `trojan`, `invoice`, `macro`, or `suspicious` in the name return pre-set verdicts) — this exists to make the tool demonstrable without needing real malware samples on hand, which is deliberate for a portfolio/presentation context and not hidden here. Any other filename runs the actual hashing, PE analysis, and VirusTotal pipeline for real.

<br/>

## Why these design choices

- **Rule-based scoring before ML** — the feature-scoring approach is transparent and explainable (every point added has a stated reason), which matters more in a SOC context than a black-box model would, especially for a first pass.
- **Graceful degradation** — VirusTotal/PhishTank calls are wrapped so a missing key, timeout, or rate limit never crashes a scan; the app always returns a result.
- **PE analysis degrades safely** — if `pefile` can't parse a file (non-PE format, corrupted header), the scanner still runs string-based and hash-based checks rather than failing outright.

<br/>

## License

MIT — see [LICENSE](LICENSE).
