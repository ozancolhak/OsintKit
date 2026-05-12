"""
OsintKit - GitHub Intelligence Modülü
Kaynaklar: GitHub REST API (public, token opsiyonel)
Çeker: Org/user repos, diller, yıldızlar, açık issue'lar, README analizi
Not: Yalnızca PUBLIC veri — herkese açık GitHub API endpoint'leri
"""

import requests
import re
from utils.banner import ok, fail, info, warn, found, section
from utils.report import OsintReport

requests.packages.urllib3.disable_warnings()
GH_BASE = "https://api.github.com"

SECRET_PATTERNS = {
    "AWS Key":           r"AKIA[0-9A-Z]{16}",
    "AWS Secret":        r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-zA-Z/+]{40}",
    "Generic API Key":   r"(?i)(api[_-]?key|apikey).{0,10}['\"][a-zA-Z0-9]{20,50}['\"]",
    "Private Key":       r"-----BEGIN (RSA |EC )?PRIVATE KEY-----",
    "GitHub Token":      r"ghp_[a-zA-Z0-9]{36}",
    "Slack Token":       r"xox[baprs]-[a-zA-Z0-9-]+",
    "Stripe Key":        r"sk_live_[a-zA-Z0-9]{24,}",
    "Google API Key":    r"AIza[0-9A-Za-z\-_]{35}",
    "Heroku Key":        r"(?i)heroku.{0,20}['\"][a-f0-9-]{36}['\"]",
    "DB Password":       r"(?i)(db_pass|database_password|mysql_pwd).{0,10}['\"][^'\"]{8,}['\"]",
    "JWT Secret":        r"(?i)(jwt_secret|secret_key).{0,10}['\"][^'\"]{10,}['\"]",
}

def gh_headers(token: str = None) -> dict:
    h = {"User-Agent": "OsintKit/1.0", "Accept": "application/vnd.github.v3+json"}
    if token:
        h["Authorization"] = f"token {token}"
    return h

def search_github_org(org_name: str, token: str = None) -> dict:
    """GitHub organization hakkında public bilgi çeker."""
    r = requests.get(f"{GH_BASE}/orgs/{org_name}", headers=gh_headers(token), timeout=10)
    if r.status_code == 200:
        return r.json()
    return {}

def search_github_user(username: str, token: str = None) -> dict:
    r = requests.get(f"{GH_BASE}/users/{username}", headers=gh_headers(token), timeout=10)
    if r.status_code == 200:
        return r.json()
    return {}

def get_repos(entity: str, entity_type: str = "orgs", token: str = None) -> list:
    repos = []
    page  = 1
    while page <= 5:
        r = requests.get(
            f"{GH_BASE}/{entity_type}/{entity}/repos",
            params={"per_page": 100, "page": page, "type": "public"},
            headers=gh_headers(token), timeout=12
        )
        if r.status_code != 200 or not r.json():
            break
        repos.extend(r.json())
        page += 1
    return repos

def get_org_members(org: str, token: str = None) -> list:
    """Public org üyeleri — sadece public profiller."""
    try:
        r = requests.get(
            f"{GH_BASE}/orgs/{org}/members",
            params={"per_page": 100, "filter": "all"},
            headers=gh_headers(token), timeout=10
        )
        if r.status_code == 200:
            return [{"login": m["login"], "url": m["html_url"]} for m in r.json()]
    except:
        pass
    return []

def scan_readme_for_secrets(repo_full_name: str, token: str = None) -> list:
    """Repo README'sini public API üzerinden okur, secret pattern arar."""
    hits = []
    try:
        r = requests.get(
            f"{GH_BASE}/repos/{repo_full_name}/readme",
            headers={**gh_headers(token), "Accept": "application/vnd.github.raw"},
            timeout=8
        )
        if r.status_code == 200:
            content = r.text
            for pattern_name, regex in SECRET_PATTERNS.items():
                matches = re.findall(regex, content)
                if matches:
                    hits.append({
                        "repo":    repo_full_name,
                        "pattern": pattern_name,
                        "count":   len(matches),
                    })
    except:
        pass
    return hits

def check_github(target: str, report: OsintReport, gh_token: str = None):
    section(f"GitHub Intelligence — {target}")

    # Domain → org adı tahmini
    domain_parts = target.replace("www.", "").split(".")
    org_guess    = domain_parts[0]
    info(f"Searching GitHub for: '{org_guess}'")

    # Org arama
    org_data  = search_github_org(org_guess, gh_token)
    user_data = {}
    entity    = org_guess
    etype     = "orgs"

    if org_data:
        ok(f"Organization found: {org_data.get('login')} — {org_data.get('description','')[:60]}")
        ok(f"Public repos: {org_data.get('public_repos',0)}  |  Members: {org_data.get('public_members_count',0)}")
        ok(f"Location: {org_data.get('location','N/A')}  |  Blog: {org_data.get('blog','N/A')}")
        report.add_finding("INFO", "GitHub", f"GitHub org found: {org_data.get('login')}")
    else:
        # User olarak dene
        user_data = search_github_user(org_guess, gh_token)
        if user_data:
            ok(f"User found: {user_data.get('login')} — {user_data.get('bio','')[:60]}")
            etype = "users"
        else:
            warn(f"No GitHub org/user found for '{org_guess}'")
            report.add_section("github", {})
            return

    # Repos
    info("Fetching public repositories...")
    repos = get_repos(entity, etype, gh_token)
    ok(f"Found {len(repos)} public repositories")

    languages   = {}
    total_stars = 0
    potential_secrets = []
    repo_list   = []

    for repo in repos:
        name     = repo.get("name", "")
        stars    = repo.get("stargazers_count", 0)
        lang     = repo.get("language") or "Unknown"
        desc     = repo.get("description") or ""
        archived = repo.get("archived", False)
        topics   = repo.get("topics", [])

        total_stars += stars
        languages[lang] = languages.get(lang, 0) + 1
        repo_list.append({
            "name": name, "stars": stars,
            "language": lang, "description": desc[:80],
            "archived": archived, "topics": topics,
        })

        # Top repo'ların README'sini tara
        if stars > 0 and not archived:
            secrets = scan_readme_for_secrets(f"{entity}/{name}", gh_token)
            potential_secrets.extend(secrets)

        print(f"    {'⭐' if stars > 5 else ' '} {name:<35} {lang:<15} ★{stars}")

    # Org üyeleri
    members = []
    if org_data:
        info("Fetching public org members...")
        members = get_org_members(entity, gh_token)
        if members:
            ok(f"Public members: {len(members)}")
            for m in members[:8]:
                print(f"    → {m['login']:<30} {m['url']}")

    # Özet
    top_langs = sorted(languages.items(), key=lambda x: x[1], reverse=True)
    ok(f"Total stars: {total_stars}")
    ok(f"Top languages: {', '.join(l[0] for l in top_langs[:5])}")

    if potential_secrets:
        for s in potential_secrets:
            found(f"Potential secret in README: {s['repo']} — {s['pattern']}")
            report.add_finding("HIGH", "GitHub",
                               f"Potential secret in {s['repo']}: {s['pattern']}")

    report.add_section("github", {
        "org":               org_data.get("login") or user_data.get("login", ""),
        "repos":             repo_list,
        "total_stars":       total_stars,
        "languages":         [l[0] for l in top_langs],
        "members":           members,
        "potential_secrets": potential_secrets,
    })
