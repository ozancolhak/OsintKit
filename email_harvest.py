"""
OsintKit - Email Harvesting Modülü
Kaynaklar: Hunter.io API (opsiyonel), email pattern üretimi, herkese açık sayfa taraması
"""

import requests
import re
import itertools
from utils.banner import ok, fail, info, warn, found, section
from utils.report import OsintReport

requests.packages.urllib3.disable_warnings()

EMAIL_REGEX = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")

COMMON_FIRST_NAMES = [
    "info", "contact", "support", "admin", "hello", "sales", "hr",
    "security", "abuse", "noc", "webmaster", "postmaster", "hostmaster",
    "marketing", "press", "media", "legal", "privacy", "billing",
]

PATTERN_TEMPLATES = [
    "{first}.{last}@{domain}",
    "{first}_{last}@{domain}",
    "{first}{last}@{domain}",
    "{f}{last}@{domain}",
    "{first}.{l}@{domain}",
    "{first}@{domain}",
    "{last}@{domain}",
    "{f}.{last}@{domain}",
    "{last}.{first}@{domain}",
    "{last}{f}@{domain}",
]

def scrape_emails_from_page(url: str) -> list:
    try:
        r = requests.get(url, timeout=10, verify=False,
                         headers={"User-Agent": "Mozilla/5.0 (OsintKit)"})
        emails = EMAIL_REGEX.findall(r.text)
        return list(set(e.lower() for e in emails
                        if not any(skip in e for skip in ["example", "test", "sentry", "schema"])))
    except:
        return []

def scrape_emails_from_site(domain: str) -> list:
    pages = [
        f"https://{domain}",
        f"https://{domain}/contact",
        f"https://{domain}/about",
        f"https://{domain}/team",
        f"https://{domain}/contact-us",
        f"https://{domain}/about-us",
        f"https://{domain}/company",
        f"https://{domain}/people",
        f"https://www.{domain}",
        f"https://www.{domain}/contact",
    ]
    all_emails = []
    for page in pages:
        emails = scrape_emails_from_page(page)
        if emails:
            ok(f"Scraped {len(emails)} email(s) from {page}")
            for e in emails:
                if e not in all_emails:
                    all_emails.append(e)
    return all_emails

def hunter_io(domain: str, api_key: str) -> list:
    """Hunter.io domain search — ücretsiz API key ile 25 sorgu/ay"""
    try:
        r = requests.get(
            "https://api.hunter.io/v2/domain-search",
            params={"domain": domain, "api_key": api_key, "limit": 100},
            timeout=12
        )
        if r.status_code == 200:
            data    = r.json().get("data", {})
            emails  = []
            pattern = data.get("pattern", "")
            for item in data.get("emails", []):
                emails.append({
                    "email":      item.get("value", ""),
                    "first_name": item.get("first_name", ""),
                    "last_name":  item.get("last_name", ""),
                    "position":   item.get("position", ""),
                    "confidence": item.get("confidence", 0),
                    "source":     "hunter.io",
                })
            return emails, pattern
        elif r.status_code == 401:
            warn("Hunter.io: Invalid API key")
        elif r.status_code == 429:
            warn("Hunter.io: Rate limit reached")
    except Exception as e:
        warn(f"Hunter.io error: {e}")
    return [], ""

def generate_email_patterns(domain: str, names: list = None) -> list:
    """Yaygın email formatlarını üretir."""
    sample_names = names or [
        ("john", "smith"), ("jane", "doe"), ("michael", "johnson"),
        ("sarah", "williams"), ("david", "brown"),
    ]
    patterns = set()
    for first, last in sample_names[:3]:
        f = first[0]
        l = last[0]
        for tmpl in PATTERN_TEMPLATES:
            try:
                pattern = tmpl.format(
                    first=first, last=last, f=f, l=l, domain=domain
                )
                patterns.add(pattern)
            except:
                pass

    # Generic departman adresleri
    for dept in COMMON_FIRST_NAMES:
        patterns.add(f"{dept}@{domain}")

    return sorted(patterns)

def check_emails(target: str, report: OsintReport, hunter_key: str = None):
    section(f"Email Harvesting — {target}")
    all_emails = []

    # Web scraping
    info("Scraping emails from public pages...")
    scraped = scrape_emails_from_site(target)
    for e in scraped:
        all_emails.append({"email": e, "source": "web_scrape"})

    # Hunter.io
    hunter_pattern = ""
    if hunter_key:
        info("Querying Hunter.io...")
        hunter_emails, hunter_pattern = hunter_io(target, hunter_key)
        ok(f"Hunter.io: {len(hunter_emails)} emails found")
        if hunter_pattern:
            ok(f"Detected pattern: {hunter_pattern}")
        for e in hunter_emails:
            existing = [x["email"] for x in all_emails]
            if e["email"] not in existing:
                all_emails.append(e)
    else:
        info("Hunter.io skipped — use --hunter-key <KEY> to enable (free: hunter.io)")

    # Email pattern generation
    info("Generating email patterns...")
    names_from_emails = []
    for item in all_emails:
        parts = item["email"].split("@")[0].split(".")
        if len(parts) == 2:
            names_from_emails.append((parts[0], parts[1]))

    patterns = generate_email_patterns(target, names_from_emails or None)
    ok(f"Generated {len(patterns)} email pattern combinations")

    # Results
    if all_emails:
        ok(f"Total emails harvested: {len(all_emails)}")
        for item in all_emails[:15]:
            pos  = f"  [{item.get('position','')}]" if item.get("position") else ""
            conf = f"  ({item.get('confidence','')}%)" if item.get("confidence") else ""
            print(f"    {item['email']}{pos}{conf}  [{item.get('source','?')}]")
        report.add_finding("INFO", "Email", f"{len(all_emails)} email addresses harvested.")
    else:
        info("No emails found via public scraping.")

    report.add_section("emails", all_emails)
    report.add_section("email_patterns", patterns)
    return all_emails
