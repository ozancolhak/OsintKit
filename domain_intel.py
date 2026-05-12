"""
OsintKit - Domain Intelligence Modülü
Kontroller: GeoIP, WHOIS, DNS kayıtları, domain yaşı, teknoloji tespiti
"""

import socket
import requests
import datetime
import re
from utils.banner import ok, fail, info, warn, found, section
from utils.report import OsintReport

requests.packages.urllib3.disable_warnings()

TECH_SIGNATURES = {
    "CMS": {
        "WordPress":   ["wp-content", "wp-includes", "xmlrpc.php"],
        "Drupal":      ["sites/default", "misc/drupal.js", "drupal.js"],
        "Joomla":      ["joomla", "/components/com_", "option=com_"],
        "Ghost":       ["ghost/api", "content/themes/casper"],
        "Magento":     ["skin/frontend", "mage/", "Magento"],
        "Shopify":     ["cdn.shopify.com", "myshopify.com"],
        "Wix":         ["wix.com", "wixstatic.com"],
    },
    "Framework": {
        "Laravel":     ["laravel_session", "XSRF-TOKEN", "laravel"],
        "Django":      ["csrfmiddlewaretoken", "django", "__admin"],
        "Rails":       ["_rails_", "X-Runtime", "Rack::"],
        "Express.js":  ["X-Powered-By: Express"],
        "Next.js":     ["__NEXT_DATA__", "_next/static"],
        "React":       ["react-root", "__reactFiber", "react.min.js"],
        "Vue.js":      ["__vue__", "vue.min.js", "v-cloak"],
    },
    "Server": {
        "Apache":      ["Apache", "apache2", "mod_"],
        "Nginx":       ["nginx", "openresty"],
        "IIS":         ["IIS", "ASP.NET", "X-AspNet-Version"],
        "Cloudflare":  ["cloudflare", "cf-ray", "CF-Cache-Status"],
        "AWS CloudFront": ["CloudFront", "x-amz-cf-id"],
    },
    "Analytics": {
        "Google Analytics": ["google-analytics.com", "gtag(", "UA-", "G-"],
        "Hotjar":           ["hotjar.com", "hjid"],
        "Mixpanel":         ["mixpanel.com", "mixpanel.track"],
        "HubSpot":          ["hubspot.com", "hs-analytics"],
    },
    "CDN / Security": {
        "Akamai":       ["akamai", "akamaihd.net"],
        "Fastly":       ["fastly.net", "X-Served-By: cache-"],
        "Sucuri":       ["sucuri.net", "X-Sucuri"],
        "Imperva":      ["imperva.com", "incapsula"],
    },
}

def fetch_geoip(ip: str) -> dict:
    try:
        r = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,org,as,reverse",
            timeout=8
        )
        data = r.json()
        if data.get("status") == "success":
            return data
    except:
        pass
    return {}

def fetch_whois(domain: str) -> dict:
    try:
        import whois
        w = whois.whois(domain)
        created = w.creation_date
        expires = w.expiration_date
        if isinstance(created, list): created = created[0]
        if isinstance(expires, list): expires = expires[0]

        age = ""
        expiring_soon = False
        if created and isinstance(created, datetime.datetime):
            age_days = (datetime.datetime.utcnow() - created).days
            age = f"{age_days // 365}y {(age_days % 365) // 30}m"
        if expires and isinstance(expires, datetime.datetime):
            expiring_soon = (expires - datetime.datetime.utcnow()).days < 30

        return {
            "registrar":     str(w.registrar or "N/A"),
            "created":       str(created)[:10] if created else "N/A",
            "expires":       str(expires)[:10] if expires else "N/A",
            "nameservers":   [str(ns).lower().rstrip(".") for ns in (w.name_servers or [])],
            "age":           age,
            "expiring_soon": expiring_soon,
        }
    except ImportError:
        info("pip install python-whois for WHOIS data")
        return {}
    except Exception as e:
        warn(f"WHOIS error: {e}")
        return {}

def detect_technologies(url: str) -> dict:
    try:
        r = requests.get(url, timeout=10, verify=False,
                         headers={"User-Agent": "Mozilla/5.0 (OsintKit)"})
        body    = r.text.lower()
        headers = {k.lower(): v for k, v in r.headers.items()}
        all_text = body + str(headers)
        detected = {}
        for category, techs in TECH_SIGNATURES.items():
            hits = []
            for tech, sigs in techs.items():
                if any(sig.lower() in all_text for sig in sigs):
                    hits.append(tech)
            if hits:
                detected[category] = hits
        return detected
    except Exception as e:
        warn(f"Tech detection error: {e}")
        return {}

def fetch_dns(domain: str) -> dict:
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]
    dns_data = {}
    for rtype in record_types:
        try:
            import dns.resolver
            answers = dns.resolver.resolve(domain, rtype, lifetime=6)
            dns_data[rtype] = [str(r) for r in answers]
        except ImportError:
            import subprocess
            try:
                result = subprocess.run(
                    ["nslookup", f"-type={rtype}", domain],
                    capture_output=True, text=True, timeout=6
                )
                lines = [l.strip() for l in result.stdout.splitlines()
                         if "=" in l and "Server" not in l]
                if lines:
                    dns_data[rtype] = lines[:3]
            except:
                pass
        except:
            pass
    return dns_data

def check_domain(target: str, report: OsintReport):
    section(f"Domain Intelligence — {target}")

    # Resolve
    try:
        ip = socket.gethostbyname(target)
        ok(f"Resolved: {target} → {ip}")
    except:
        fail(f"Cannot resolve: {target}")
        return

    # GeoIP
    geo = fetch_geoip(ip)
    ok(f"IP       : {ip}")
    ok(f"Org/ISP  : {geo.get('org', 'N/A')}")
    ok(f"Location : {geo.get('country','N/A')} / {geo.get('city','N/A')}")
    ok(f"ASN      : {geo.get('as','N/A')}")

    # WHOIS
    info("Fetching WHOIS...")
    whois_data = fetch_whois(target)
    domain_data = {
        "ip":           ip,
        "org":          geo.get("org", "N/A"),
        "asn":          geo.get("as", "N/A"),
        "country":      f"{geo.get('country','N/A')} / {geo.get('city','N/A')}",
        **whois_data
    }
    if whois_data:
        ok(f"Registrar: {whois_data.get('registrar','N/A')}")
        ok(f"Created  : {whois_data.get('created','N/A')}  Age: {whois_data.get('age','N/A')}")
        ok(f"Expires  : {whois_data.get('expires','N/A')}")
        if whois_data.get("expiring_soon"):
            warn("Domain expiring soon!")
            report.add_finding("MEDIUM", "Domain", "Domain expiring within 30 days.")

    # DNS
    info("Fetching DNS records...")
    dns_data = fetch_dns(target)
    for rtype, vals in dns_data.items():
        if vals:
            ok(f"{rtype:<6}: {vals[0][:70]}")
    report.add_section("dns", dns_data)

    # Tech detection
    info("Detecting technology stack...")
    tech = detect_technologies(f"https://{target}")
    if not tech:
        tech = detect_technologies(f"http://{target}")
    if tech:
        for cat, items in tech.items():
            ok(f"{cat}: {', '.join(items)}")
    report.add_section("technologies", tech)
    report.add_section("domain", domain_data)
