"""
OsintKit - Merkezi Rapor Motoru
Tüm modüllerden gelen veriyi birleştirir, terminal + JSON + Markdown çıktısı üretir.
"""

import json
import datetime
from utils.banner import RESET, BOLD, RED, GREEN, YELLOW, CYAN, WHITE, GRAY, PURPLE

class OsintReport:
    def __init__(self, target: str):
        self.target    = target
        self.timestamp = datetime.datetime.utcnow().isoformat() + "Z"
        self.sections  = {}
        self.findings  = []   # {"level": HIGH/MED/LOW/INFO, "module": ..., "msg": ...}

    def add_section(self, name: str, data):
        self.sections[name] = data

    def add_finding(self, level: str, module: str, msg: str):
        self.findings.append({"level": level, "module": module, "message": msg})

    # ── Terminal helpers ──────────────────────────────────────────────────────
    def _row(self, label: str, value: str, color: str = WHITE):
        print(f"  │  {GRAY}{label:<24}{RESET} {color}{value}{RESET}")

    def _divider(self, title: str = ""):
        pad = "─" * max(0, 54 - len(title))
        print(f"  ├─ {CYAN}{BOLD}{title}{RESET} {GRAY}{pad}{RESET}")

    def _open(self):
        print(f"\n  ╔{'═'*60}╗")
        print(f"  ║  {WHITE}{BOLD}OSINTKIT INTELLIGENCE REPORT{RESET}{'':<31}║")
        print(f"  ║  {GRAY}Target    : {WHITE}{self.target:<47}{RESET}║")
        print(f"  ║  {GRAY}Generated : {WHITE}{self.timestamp:<47}{RESET}║")
        print(f"  ╠{'═'*60}╣")

    def _close(self):
        print(f"  ╚{'═'*60}╝\n")

    def print_report(self):
        self._open()

        # Domain Intelligence
        d = self.sections.get("domain", {})
        if d:
            self._divider("DOMAIN INTELLIGENCE")
            self._row("IP Address",    d.get("ip", "N/A"))
            self._row("Organization",  d.get("org", "N/A"), CYAN)
            self._row("ASN",           d.get("asn", "N/A"), GRAY)
            self._row("Country",       d.get("country", "N/A"))
            self._row("Registrar",     d.get("registrar", "N/A"))
            self._row("Created",       d.get("created", "N/A"))
            self._row("Expires",       d.get("expires", "N/A"),
                      RED if d.get("expiring_soon") else GREEN)
            self._row("Domain Age",    d.get("age", "N/A"))
            nss = d.get("nameservers", [])
            if nss: self._row("Nameservers", ", ".join(nss[:3]))

        # Subdomains
        subs = self.sections.get("subdomains", [])
        if subs:
            self._divider(f"SUBDOMAINS ({len(subs)} found)")
            for s in subs[:15]:
                c = YELLOW if s.get("takeover_risk") else GREEN
                ip_str = f"  →  {s.get('ip','')}" if s.get('ip') else ""
                print(f"  │    {c}{s['subdomain']}{RESET}{GRAY}{ip_str}{RESET}")
            if len(subs) > 15:
                print(f"  │    {GRAY}... and {len(subs)-15} more{RESET}")

        # Technologies
        tech = self.sections.get("technologies", {})
        if tech:
            self._divider("TECHNOLOGY STACK")
            for cat, items in tech.items():
                if items:
                    self._row(cat, ", ".join(items[:4]), CYAN)

        # Email Addresses
        emails = self.sections.get("emails", [])
        if emails:
            self._divider(f"EMAIL ADDRESSES ({len(emails)} found)")
            for e in emails[:10]:
                src = f"  [{e.get('source','?')}]"
                print(f"  │    {GREEN}{e['email']}{RESET}{GRAY}{src}{RESET}")

        # Email Patterns
        patterns = self.sections.get("email_patterns", [])
        if patterns:
            self._divider("EMAIL PATTERNS (generated)")
            for p in patterns[:8]:
                print(f"  │    {GRAY}{p}{RESET}")

        # GitHub
        gh = self.sections.get("github", {})
        if gh:
            self._divider("GITHUB INTELLIGENCE")
            repos = gh.get("repos", [])
            self._row("Repos Found",   str(len(repos)))
            self._row("Total Stars",   str(gh.get("total_stars", 0)), YELLOW)
            self._row("Languages",     ", ".join(gh.get("languages", [])[:5]))
            secrets = gh.get("potential_secrets", [])
            if secrets:
                self._row("Secret Alerts", str(len(secrets)), RED)
                for s in secrets[:3]:
                    print(f"  │    {RED}⚠ {s['repo']} — {s['pattern']}{RESET}")

        # Wayback Machine
        wb = self.sections.get("wayback", {})
        if wb:
            self._divider("WAYBACK MACHINE")
            self._row("Total Snapshots", str(wb.get("total_snapshots", 0)))
            self._row("First Seen",      wb.get("first_seen", "N/A"))
            self._row("Last Seen",       wb.get("last_seen", "N/A"))
            interesting = wb.get("interesting_urls", [])
            if interesting:
                self._row("Interesting URLs", str(len(interesting)))
                for u in interesting[:4]:
                    print(f"  │    {CYAN}{u[:70]}{RESET}")

        # Google Dorks
        dorks = self.sections.get("dorks", [])
        if dorks:
            self._divider(f"GOOGLE DORKS ({len(dorks)} generated)")
            for d in dorks[:10]:
                print(f"  │    {YELLOW}{d['query']}{RESET}")
                print(f"  │    {GRAY}  → {d['purpose']}{RESET}")

        # Shodan Summary
        sh = self.sections.get("shodan_summary", {})
        if sh:
            self._divider("SHODAN SUMMARY")
            self._row("Open Ports",  ", ".join(str(p) for p in sh.get("ports", [])))
            self._row("CVEs",        ", ".join(sh.get("vulns", [])[:4]) or "None", RED if sh.get("vulns") else GREEN)

        # Pastebin / Leak mentions
        leaks = self.sections.get("leaks", [])
        if leaks:
            self._divider(f"LEAK MENTIONS ({len(leaks)} found)")
            for l in leaks[:5]:
                print(f"  │    {RED}⚠ {l['source']}: {l['url'][:60]}{RESET}")

        # DNS Records
        dns = self.sections.get("dns", {})
        if dns:
            self._divider("DNS RECORDS")
            for rtype, vals in dns.items():
                if vals:
                    self._row(rtype, str(vals[0])[:60])

        # Findings
        if self.findings:
            self._divider(f"KEY FINDINGS ({len(self.findings)})")
            for f in self.findings:
                c    = RED if f["level"] == "HIGH" else YELLOW if f["level"] == "MEDIUM" else GRAY
                icon = "✖" if f["level"] == "HIGH" else "⚠" if f["level"] == "MEDIUM" else "·"
                self._row(f"{c}{icon} [{f['module']}]{RESET}", f["message"], c)

        self._close()

        high = sum(1 for f in self.findings if f["level"] == "HIGH")
        med  = sum(1 for f in self.findings if f["level"] == "MEDIUM")
        low  = sum(1 for f in self.findings if f["level"] in ("LOW", "INFO"))
        print(f"  {BOLD}Findings:{RESET}  {RED}{high} HIGH{RESET}  {YELLOW}{med} MEDIUM{RESET}  {GRAY}{low} INFO{RESET}\n")

    def save_json(self, path: str):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)
        ok_print(f"JSON saved → {path}")

    def save_markdown(self, path: str):
        lines = [
            f"# OsintKit Report — {self.target}",
            f"**Generated:** {self.timestamp}\n",
        ]
        for section_name, data in self.sections.items():
            lines.append(f"## {section_name.upper()}")
            if isinstance(data, dict):
                for k, v in data.items():
                    lines.append(f"- **{k}**: {v}")
            elif isinstance(data, list):
                for item in data[:20]:
                    lines.append(f"- {item}")
            lines.append("")
        if self.findings:
            lines.append("## KEY FINDINGS")
            for f in self.findings:
                lines.append(f"- [{f['level']}] [{f['module']}] {f['message']}")
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        ok_print(f"Markdown saved → {path}")

    def to_dict(self) -> dict:
        return {
            "target":    self.target,
            "timestamp": self.timestamp,
            "sections":  self.sections,
            "findings":  self.findings,
        }

def ok_print(msg): print(f"  {GREEN}[+]{RESET} {msg}")
