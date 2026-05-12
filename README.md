# 🔍 OsintKit
## 🔗 The Recon Pipeline (Companion Tool)

**OsintKit** is Phase 1 of our intelligence pipeline, focused on **expanding the attack surface** (finding subdomains, emails, and leaked code). 

Once you have mapped out your target with OsintKit, take the discovered subdomains and IP addresses and feed them into our companion tool **[ThreatMapper](https://github.com/ozancolhak/ThreatMapper)** for Phase 2: Vulnerability and Threat Assessment (CVEs, Shodan ports, VirusTotal reputation).

*   **Phase 1:** `osintkit.py example.com` ➔ Finds `dev.example.com`
*   **Phase 2:** `threatmapper.py dev.example.com` ➔ Finds Open Ports & CVEs on that specific subdomain.
**Open Source Intelligence Framework**  
One command. Six modules. Full passive reconnaissance on any domain — subdomains, emails, GitHub, Wayback Machine, Google dorks, and technology fingerprinting.

> ⚠️ For authorized research and educational use only. Only queries publicly available data sources.

---

## 🎯 What It Does

```
  ╔════════════════════════════════════════════════════════════╗
  ║  OSINTKIT INTELLIGENCE REPORT                              ║
  ║  Target    : example.com                                   ║
  ║  Generated : 2025-01-01T12:00:00Z                         ║
  ╠════════════════════════════════════════════════════════════╣
  ├─ DOMAIN INTELLIGENCE ─────────────────────────────────────
  │  IP Address         93.184.216.34
  │  Organization       Edgecast Inc.
  │  Registrar          MarkMonitor Inc.
  │  Domain Age         30y 2m
  ├─ SUBDOMAINS (47 found) ───────────────────────────────────
  │    www.example.com          →  93.184.216.34
  │    mail.example.com         →  93.184.216.35
  │    dev.example.com          →  [TAKEOVER RISK: GitHub Pages]
  ├─ TECHNOLOGY STACK ────────────────────────────────────────
  │  Server             Nginx, Cloudflare
  │  Framework          Next.js, React
  │  Analytics          Google Analytics
  ├─ EMAIL ADDRESSES (8 found) ───────────────────────────────
  │    john.doe@example.com      [hunter.io]
  │    security@example.com      [web_scrape]
  ├─ GITHUB INTELLIGENCE ─────────────────────────────────────
  │  Repos Found        34          Total Stars  1,204
  │  Languages          JavaScript, Python, Go
  ├─ WAYBACK MACHINE ─────────────────────────────────────────
  │  Total Snapshots    12,450      First Seen   1999-01-01
  │  Interesting URLs   23 (admin panels, .bak files, old APIs)
  ╚════════════════════════════════════════════════════════════╝
```

---

## 🗂️ Modules

| Module | Data Sources | What It Collects |
|--------|-------------|-----------------|
| **Domain** | ip-api.com, python-whois | GeoIP, ASN, org, WHOIS, domain age, DNS records, tech stack |
| **Subdomains** | crt.sh, HackerTarget API, DNS brute-force | 100+ subdomains, IP resolution, takeover risk detection |
| **Emails** | Web scraping, Hunter.io API | Email addresses, employee names, positions, email patterns |
| **GitHub** | GitHub REST API (public) | Repos, stars, languages, org members, README secret scan |
| **Wayback** | Wayback CDX API | Snapshot history, deleted pages, sensitive file types, old endpoints |
| **Dorks** | Generator (manual search) | 29 targeted Google dork queries across 8 categories |

---

## 🚀 Installation

```bash
git clone https://github.com/ozancolhak/OsintKit
cd OsintKit
pip install -r requirements.txt

# Recommended extras
pip install python-whois dnspython
```

**Optional free API keys:**
- Hunter.io: https://hunter.io (25 searches/month free)
- GitHub Token: https://github.com/settings/tokens (higher rate limits)

---

## 📖 Usage

```bash
# Basic scan — no API keys required
python3 osintkit.py example.com

# Full scan with all API sources
python3 osintkit.py example.com \
    --hunter-key YOUR_HUNTER_KEY \
    --gh-token YOUR_GITHUB_TOKEN

# Save JSON + Markdown report
python3 osintkit.py example.com -o report.json --md report.md

# Skip slow modules
python3 osintkit.py example.com --skip wayback subdomains

# Run specific modules only
python3 osintkit.py example.com --only domain emails github

# Disable subdomain brute-force (faster)
python3 osintkit.py example.com --no-brute
```

---

## 📊 Google Dork Categories

OsintKit generates **29 targeted queries** across these categories:

| Category | Example Query |
|----------|--------------|
| **File Leak** | `site:example.com ext:env OR ext:log` |
| **Injection** | `site:example.com ext:php inurl:?id=` |
| **Admin** | `site:example.com inurl:admin OR inurl:dashboard` |
| **Credential** | `site:example.com "api_key" OR "apikey"` |
| **API** | `site:example.com inurl:swagger OR inurl:graphql` |
| **Leak** | `site:pastebin.com "example.com"` |
| **People** | `site:linkedin.com "Example Corp"` |
| **Code** | `site:github.com "example.com"` |

---

## 🔎 Subdomain Takeover Detection

OsintKit checks every resolved subdomain against known vulnerable CNAME targets:

- GitHub Pages, Heroku, Netlify, Surge.sh
- AWS S3, Azure Web Apps, CloudFront
- Zendesk, Shopify, Tumblr, Ghost.io
- Fastly, Statuspage, ReadMe.io

---

## 🏗️ Project Structure

```
OsintKit/
├── osintkit.py                # Main CLI
├── requirements.txt
├── modules/
│   ├── domain_intel.py        # GeoIP + WHOIS + DNS + tech detection
│   ├── subdomains.py          # crt.sh + HackerTarget + brute-force + takeover
│   ├── email_harvest.py       # Web scraping + Hunter.io + pattern generation
│   ├── github_intel.py        # GitHub org/user/repo intelligence
│   ├── wayback.py             # Wayback CDX API — snapshot history
│   └── dorks.py               # Google dork query generator
└── utils/
    ├── report.py              # Terminal renderer + JSON + Markdown export
    └── banner.py              # Terminal output helpers
```

---

## ⚙️ Requirements

- Python 3.8+
- `requests` (required)
- `python-whois` (optional — WHOIS)
- `dnspython` (optional — accurate DNS)
- Hunter.io API key — free at hunter.io
- GitHub token — free at github.com/settings/tokens

---

## 📜 License

MIT License — Educational and authorized security research use only.  
Only queries publicly available data. Respect applicable laws and terms of service.
