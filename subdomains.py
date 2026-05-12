"""
OsintKit - Subdomain Keşif Modülü
Teknikler: Certificate Transparency (crt.sh), DNS brute-force, HackerTarget API
Subdomain takeover risk kontrolü
"""

import requests
import socket
import concurrent.futures
import re
from utils.banner import ok, fail, info, warn, found, section
from utils.report import OsintReport

requests.packages.urllib3.disable_warnings()

# Subdomain takeover'a açık CNAME hedefleri
TAKEOVER_SIGNATURES = {
    "github.io":           "There isn't a GitHub Pages site here.",
    "herokuapp.com":       "No such app",
    "s3.amazonaws.com":    "NoSuchBucket",
    "azurewebsites.net":   "404 Web Site not found",
    "cloudfront.net":      "Bad request",
    "fastly.net":          "Fastly error: unknown domain",
    "zendesk.com":         "Help Center Closed",
    "shopify.com":         "Sorry, this shop is currently unavailable.",
    "tumblr.com":          "There's nothing here.",
    "wpengine.com":        "The site you were looking for",
    "ghost.io":            "The thing you were looking for is no longer here",
    "surge.sh":            "project not found",
    "netlify.com":         "Not found",
    "readme.io":           "Project doesnt exist",
    "statuspage.io":       "You are being redirected",
}

COMMON_SUBDOMAINS = [
    "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
    "smtp", "secure", "vpn", "m", "shop", "ftp", "mail2", "test", "portal",
    "ns", "ww1", "host", "support", "dev", "web", "bbs", "ww42", "mx",
    "email", "cloud", "1", "mail1", "2", "forum", "owa", "www2", "gw",
    "admin", "store", "mx1", "cdn", "api", "exchange", "app", "gov",
    "2tty", "vps", "govyty", "hgfgdf", "media", "email2", "crm", "beta",
    "staging", "demo", "old", "new", "static", "img", "assets", "help",
    "docs", "wiki", "status", "monitor", "dashboard", "login", "auth",
    "id", "accounts", "my", "portal", "intranet", "internal", "corp",
    "hr", "erp", "git", "gitlab", "jenkins", "ci", "jira", "confluence",
    "smtp", "pop", "imap", "autodiscover", "lyncdiscover", "sip",
    "mobile", "wap", "partner", "partners", "affiliates", "promo",
    "download", "downloads", "update", "updates", "connect", "social",
]

def crtsh_subdomains(domain: str) -> list:
    """Certificate Transparency log'larından subdomain çeker — crt.sh"""
    try:
        r = requests.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            timeout=15, headers={"User-Agent": "Mozilla/5.0 (OsintKit)"}
        )
        if r.status_code == 200:
            data  = r.json()
            names = set()
            for entry in data:
                name = entry.get("name_value", "")
                for n in name.splitlines():
                    n = n.strip().lower().lstrip("*.")
                    if domain in n and " " not in n:
                        names.add(n)
            return sorted(names)
    except Exception as e:
        warn(f"crt.sh error: {e}")
    return []

def hackertarget_subdomains(domain: str) -> list:
    """HackerTarget API — ücretsiz, kayıtsız"""
    try:
        r = requests.get(
            f"https://api.hackertarget.com/hostsearch/?q={domain}",
            timeout=10
        )
        if r.status_code == 200 and "error" not in r.text.lower():
            results = []
            for line in r.text.splitlines():
                parts = line.split(",")
                if len(parts) >= 1:
                    sub = parts[0].strip().lower()
                    if domain in sub:
                        results.append(sub)
            return results
    except Exception as e:
        warn(f"HackerTarget error: {e}")
    return []

def resolve_subdomain(subdomain: str) -> str | None:
    try:
        return socket.gethostbyname(subdomain)
    except:
        return None

def check_takeover(subdomain: str, ip: str) -> str | None:
    """Subdomain takeover risk kontrolü — CNAME + içerik analizi"""
    try:
        r = requests.get(f"http://{subdomain}", timeout=5, verify=False,
                         headers={"User-Agent": "Mozilla/5.0 (OsintKit)"})
        body = r.text.lower()
        for service, signature in TAKEOVER_SIGNATURES.items():
            if signature.lower() in body:
                return service
    except:
        pass
    return None

def brute_subdomains(domain: str, wordlist: list, threads: int = 30) -> list:
    """DNS brute-force ile subdomain tespiti"""
    found_subs = []

    def probe(sub):
        fqdn = f"{sub}.{domain}"
        ip   = resolve_subdomain(fqdn)
        if ip:
            return {"subdomain": fqdn, "ip": ip}
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(probe, sub): sub for sub in wordlist}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                found_subs.append(result)

    return found_subs

def check_subdomains(target: str, report: OsintReport, brute: bool = True):
    section(f"Subdomain Enumeration — {target}")
    all_subs = {}   # subdomain -> ip

    # crt.sh
    info("Querying Certificate Transparency logs (crt.sh)...")
    crt_results = crtsh_subdomains(target)
    ok(f"crt.sh: {len(crt_results)} subdomains found")
    for s in crt_results:
        all_subs[s] = None

    # HackerTarget
    info("Querying HackerTarget API...")
    ht_results = hackertarget_subdomains(target)
    ok(f"HackerTarget: {len(ht_results)} subdomains found")
    for s in ht_results:
        all_subs[s] = None

    # DNS Brute-force
    if brute:
        info(f"DNS brute-force ({len(COMMON_SUBDOMAINS)} wordlist, 30 threads)...")
        brute_results = brute_subdomains(target, COMMON_SUBDOMAINS)
        ok(f"Brute-force: {len(brute_results)} resolved")
        for item in brute_results:
            all_subs[item["subdomain"]] = item["ip"]

    # Resolve unresolved
    info("Resolving all subdomains...")
    resolved = []
    for sub in list(all_subs.keys())[:100]:
        ip = all_subs.get(sub) or resolve_subdomain(sub)
        if ip:
            all_subs[sub] = ip

    # Takeover check
    info("Checking subdomain takeover risks...")
    final = []
    for sub, ip in all_subs.items():
        takeover = None
        if ip:
            takeover = check_takeover(sub, ip)
            if takeover:
                found(f"TAKEOVER RISK: {sub} → {takeover}")
                report.add_finding("HIGH", "Subdomains",
                                   f"Subdomain takeover risk: {sub} ({takeover})")
            else:
                ok(f"{sub} → {ip}")
        else:
            warn(f"{sub} → unresolved")

        final.append({
            "subdomain":     sub,
            "ip":            ip or "",
            "takeover_risk": takeover or "",
        })

    ok(f"Total unique subdomains: {len(final)}")
    report.add_section("subdomains", final)
    return final
