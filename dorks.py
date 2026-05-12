"""
OsintKit - Google Dork Sorgu Üreteci
Not: Bu modül sadece dork sorguları ÜRETIR — Google'ı otomatik taramaz.
Üretilen sorgular manuel olarak Google, Bing veya DuckDuckGo'da aranabilir.
"""

from utils.banner import ok, info, section
from utils.report import OsintReport

DORK_TEMPLATES = [
    # Bilgi sızıntısı
    {"query": 'site:{domain} ext:php inurl:?id=',        "purpose": "Potential SQLi endpoints",         "category": "Injection"},
    {"query": 'site:{domain} ext:env OR ext:log',        "purpose": ".env / log file exposure",         "category": "File Leak"},
    {"query": 'site:{domain} intitle:"index of"',        "purpose": "Open directory listings",          "category": "File Leak"},
    {"query": 'site:{domain} "config.php" OR "wp-config"',"purpose": "Config file exposure",            "category": "File Leak"},
    {"query": 'site:{domain} ext:sql OR ext:bak',        "purpose": "Database backup files",            "category": "File Leak"},
    {"query": 'site:{domain} ext:xml OR ext:json inurl:api',"purpose":"API endpoint discovery",         "category": "API"},
    # Admin paneller
    {"query": 'site:{domain} inurl:admin OR inurl:login OR inurl:dashboard', "purpose": "Admin panels", "category": "Admin"},
    {"query": 'site:{domain} inurl:phpmyadmin',          "purpose": "phpMyAdmin exposure",              "category": "Admin"},
    {"query": 'site:{domain} inurl:wp-admin',            "purpose": "WordPress admin panel",            "category": "CMS"},
    {"query": 'site:{domain} inurl:cpanel OR inurl:plesk',"purpose": "Hosting control panel",           "category": "Admin"},
    # Hassas sayfa içeriği
    {"query": 'site:{domain} "password" filetype:xls OR filetype:xlsx', "purpose": "Passwords in spreadsheets", "category": "Credential"},
    {"query": 'site:{domain} "username" "password"',     "purpose": "Credential exposure on pages",    "category": "Credential"},
    {"query": 'site:{domain} intext:"api_key" OR intext:"api key" OR intext:"apikey"', "purpose": "API key leaks", "category": "Credential"},
    {"query": 'site:{domain} intext:"BEGIN CERTIFICATE"',"purpose": "Certificate/key file exposure",    "category": "Credential"},
    # Teknoloji tespiti
    {"query": 'site:{domain} inurl:swagger OR inurl:api-docs', "purpose": "API documentation",         "category": "API"},
    {"query": 'site:{domain} inurl:graphql',             "purpose": "GraphQL endpoint",                 "category": "API"},
    {"query": 'site:{domain} "Powered by" OR "Built with"', "purpose": "Technology disclosure",        "category": "Recon"},
    {"query": 'site:{domain} inurl:jenkins OR inurl:gitlab OR inurl:jira', "purpose": "DevOps tools exposure", "category": "DevOps"},
    # Subdomain / Email keşfi
    {"query": '"@{domain}" email',                       "purpose": "Email address discovery",          "category": "Email"},
    {"query": 'site:linkedin.com "{company}"',           "purpose": "LinkedIn employee search",         "category": "People"},
    {"query": 'site:github.com "{domain}"',              "purpose": "GitHub code mentions",             "category": "Code"},
    {"query": 'site:pastebin.com "{domain}"',            "purpose": "Pastebin mentions / leaks",        "category": "Leak"},
    {"query": 'site:trello.com "{domain}"',              "purpose": "Trello board exposure",            "category": "Leak"},
    {"query": 'site:jsfiddle.net OR site:codepen.io "{domain}"', "purpose": "Code snippet leaks",      "category": "Code"},
    # Hata sayfaları
    {"query": 'site:{domain} "Fatal error" OR "syntax error" OR "Warning:"', "purpose": "PHP error disclosure", "category": "Error"},
    {"query": 'site:{domain} "stack trace" OR "traceback"', "purpose": "Stack trace exposure",         "category": "Error"},
    {"query": 'site:{domain} "mysql_fetch" OR "ORA-" OR "SQL syntax"', "purpose": "Database error exposure", "category": "Injection"},
    # Özel format
    {"query": 'cache:{domain}',                          "purpose": "Google cache snapshot",             "category": "Recon"},
    {"query": 'related:{domain}',                        "purpose": "Related domains",                   "category": "Recon"},
    {"query": 'link:{domain}',                           "purpose": "Backlinks / referring sites",       "category": "Recon"},
]

def check_dorks(target: str, report: OsintReport):
    section(f"Google Dork Generator — {target}")

    # Domain'den company adı tahmini
    company = target.replace("www.", "").split(".")[0]

    dorks = []
    categories = {}

    for tmpl in DORK_TEMPLATES:
        query = tmpl["query"].replace("{domain}", target).replace("{company}", company)
        dork  = {
            "query":    query,
            "purpose":  tmpl["purpose"],
            "category": tmpl["category"],
            "google_url": f"https://www.google.com/search?q={query.replace(' ', '+')}",
        }
        dorks.append(dork)
        cat = tmpl["category"]
        categories[cat] = categories.get(cat, 0) + 1

    ok(f"Generated {len(dorks)} dork queries across {len(categories)} categories:")
    for cat, count in sorted(categories.items(), key=lambda x: x[1], reverse=True):
        print(f"    {cat:<15} {count} queries")

    info("Top dorks by category:")
    current_cat = ""
    for dork in dorks:
        if dork["category"] != current_cat:
            current_cat = dork["category"]
            print(f"\n  [{current_cat}]")
        print(f"    {dork['query']}")
        print(f"    → {dork['purpose']}")

    report.add_section("dorks", dorks)
    return dorks
