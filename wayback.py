"""
OsintKit - Wayback Machine Intelligence Modülü
API: Wayback CDX API (ücretsiz, kayıtsız)
Çeker: Snapshot geçmişi, eski URL'ler, silinen sayfalar, eski teknoloji ipuçları
"""

import requests
from utils.banner import ok, fail, info, warn, found, section
from utils.report import OsintReport

requests.packages.urllib3.disable_warnings()

INTERESTING_EXTENSIONS = [
    ".php", ".asp", ".aspx", ".jsp", ".env", ".git", ".sql",
    ".bak", ".backup", ".old", ".zip", ".tar", ".gz", ".log",
    ".xml", ".json", ".csv", ".xls", ".xlsx", ".pdf", ".conf",
    ".config", ".yaml", ".yml", ".ini",
]

INTERESTING_PATHS = [
    "/admin", "/login", "/wp-admin", "/phpmyadmin", "/cpanel",
    "/backup", "/.git", "/.env", "/api", "/swagger", "/debug",
    "/test", "/dev", "/staging", "/old", "/upload", "/uploads",
    "/shell", "/cmd", "/config", "/database", "/db",
]

def fetch_cdx(domain: str, limit: int = 500) -> list:
    """Wayback CDX API — tüm snapshot URL'lerini çeker."""
    try:
        r = requests.get(
            "http://web.archive.org/cdx/search/cdx",
            params={
                "url":        f"*.{domain}/*",
                "output":     "json",
                "fl":         "original,statuscode,timestamp,mimetype",
                "collapse":   "urlkey",
                "limit":      limit,
                "filter":     "statuscode:200",
            },
            timeout=20
        )
        if r.status_code == 200:
            data = r.json()
            return data[1:] if data else []  # İlk satır header
    except Exception as e:
        warn(f"Wayback CDX error: {e}")
    return []

def fetch_availability(domain: str) -> dict:
    """Domain'in Wayback'teki durumunu kontrol eder."""
    try:
        r = requests.get(
            f"https://archive.org/wayback/available?url={domain}",
            timeout=8
        )
        if r.status_code == 200:
            return r.json()
    except:
        pass
    return {}

def check_wayback(target: str, report: OsintReport):
    section(f"Wayback Machine Intelligence — {target}")

    # Availability check
    info("Checking Wayback availability...")
    avail = fetch_availability(target)
    closest = avail.get("archived_snapshots", {}).get("closest", {})
    if closest:
        ok(f"Available: {closest.get('url','')}")
        ok(f"Timestamp: {closest.get('timestamp','N/A')}")
    else:
        warn("No recent snapshot found in Wayback Machine.")

    # CDX bulk fetch
    info("Fetching historical URL list from CDX API...")
    records = fetch_cdx(target, limit=1000)

    if not records:
        info("No CDX records found.")
        report.add_section("wayback", {"total_snapshots": 0})
        return

    ok(f"Total CDX records: {len(records)}")

    timestamps = [r[2] for r in records if len(r) > 2]
    first_seen = min(timestamps)[:8] if timestamps else "N/A"
    last_seen  = max(timestamps)[:8] if timestamps else "N/A"
    # Format: YYYYMMDD → YYYY-MM-DD
    if first_seen != "N/A":
        first_seen = f"{first_seen[:4]}-{first_seen[4:6]}-{first_seen[6:8]}"
    if last_seen != "N/A":
        last_seen = f"{last_seen[:4]}-{last_seen[4:6]}-{last_seen[6:8]}"

    ok(f"First seen : {first_seen}")
    ok(f"Last seen  : {last_seen}")

    # Interesting URLs
    interesting_urls = []
    extension_hits   = {}
    path_hits        = []

    for record in records:
        url = record[0] if record else ""

        # Extension analizi
        for ext in INTERESTING_EXTENSIONS:
            if url.lower().endswith(ext) or f"{ext}?" in url.lower():
                extension_hits[ext] = extension_hits.get(ext, 0) + 1
                if len(interesting_urls) < 50:
                    interesting_urls.append(url)
                break

        # Hassas path analizi
        for path in INTERESTING_PATHS:
            if path.lower() in url.lower():
                path_hits.append(url)
                if url not in interesting_urls:
                    interesting_urls.append(url)
                break

    # En çok görülen uzantılar
    if extension_hits:
        info("Interesting file types found in history:")
        for ext, count in sorted(extension_hits.items(), key=lambda x: x[1], reverse=True)[:10]:
            print(f"    {ext:<15} {count} URLs")

    # Hassas path'ler
    if path_hits:
        warn(f"Sensitive paths in Wayback history ({len(path_hits)}):")
        for url in path_hits[:10]:
            print(f"    {url[:80]}")
        report.add_finding("MEDIUM", "Wayback",
                           f"{len(path_hits)} sensitive paths found in Wayback history.")

    # Silinen içerik ipucu
    deleted_records = fetch_cdx_deleted(target)
    if deleted_records:
        warn(f"{len(deleted_records)} URLs previously existed but now return 404/403")
        for r in deleted_records[:5]:
            print(f"    [deleted?] {r[0][:70]}")

    report.add_section("wayback", {
        "total_snapshots":  len(records),
        "first_seen":       first_seen,
        "last_seen":        last_seen,
        "interesting_urls": interesting_urls[:20],
        "path_hits":        path_hits[:10],
        "extension_stats":  extension_hits,
    })

def fetch_cdx_deleted(domain: str, limit: int = 100) -> list:
    """404/410 dönen eski URL'leri çeker — silinmiş içerik."""
    try:
        r = requests.get(
            "http://web.archive.org/cdx/search/cdx",
            params={
                "url":      f"*.{domain}/*",
                "output":   "json",
                "fl":       "original,statuscode,timestamp",
                "collapse": "urlkey",
                "limit":    limit,
                "filter":   "statuscode:(404|410|403)",
            },
            timeout=15
        )
        if r.status_code == 200:
            data = r.json()
            return data[1:] if data else []
    except:
        pass
    return []
