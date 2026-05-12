#!/usr/bin/env python3
"""
OsintKit - Open Source Intelligence Framework
Author: Ozan İsmail Çolhak
"""

import argparse
import sys
from utils.banner import print_banner
from utils.report import OsintReport
from modules.domain_intel  import check_domain
from modules.subdomains     import check_subdomains
from modules.email_harvest  import check_emails
from modules.github_intel   import check_github
from modules.wayback        import check_wayback
from modules.dorks          import check_dorks

def main():
    print_banner()

    parser = argparse.ArgumentParser(
        description="OsintKit — Open Source Intelligence Framework",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("target",
        help="Target domain (e.g. example.com)")

    # API keys
    parser.add_argument("--hunter-key",  metavar="KEY", help="Hunter.io API key (email harvesting)")
    parser.add_argument("--gh-token",    metavar="TOKEN", help="GitHub personal access token (higher rate limits)")
    parser.add_argument("--shodan-key",  metavar="KEY", help="Shodan API key")
    parser.add_argument("--vt-key",      metavar="KEY", help="VirusTotal API key")

    # Module control
    parser.add_argument("--skip", nargs="+",
        choices=["domain", "subdomains", "emails", "github", "wayback", "dorks"],
        default=[], help="Skip specific modules")
    parser.add_argument("--only", nargs="+",
        choices=["domain", "subdomains", "emails", "github", "wayback", "dorks"],
        help="Run only specified modules")

    # Options
    parser.add_argument("--no-brute",  action="store_true", help="Skip subdomain brute-force")
    parser.add_argument("--threads",   type=int, default=30, help="Threads for subdomain brute-force (default: 30)")

    # Output
    parser.add_argument("-o", "--output",  metavar="FILE", help="Save JSON report (e.g. report.json)")
    parser.add_argument("--md",            metavar="FILE", help="Save Markdown report (e.g. report.md)")

    args   = parser.parse_args()
    target = args.target.strip().lstrip("https://").lstrip("http://").split("/")[0]

    print(f"  Target   : \033[1m{target}\033[0m")
    print(f"  Modules  : domain · subdomains · emails · github · wayback · dorks\n")

    report  = OsintReport(target)
    modules = {
        "domain":     lambda: check_domain(target, report),
        "subdomains": lambda: check_subdomains(target, report, brute=not args.no_brute),
        "emails":     lambda: check_emails(target, report, args.hunter_key),
        "github":     lambda: check_github(target, report, args.gh_token),
        "wayback":    lambda: check_wayback(target, report),
        "dorks":      lambda: check_dorks(target, report),
    }

    run_modules = args.only if args.only else list(modules.keys())
    run_modules = [m for m in run_modules if m not in args.skip]

    for mod in run_modules:
        try:
            modules[mod]()
        except KeyboardInterrupt:
            print("\n  Interrupted by user.")
            break
        except Exception as e:
            print(f"  [!] Module '{mod}' error: {e}")

    report.print_report()

    if args.output:
        report.save_json(args.output)
    if args.md:
        report.save_markdown(args.md)

if __name__ == "__main__":
    main()
