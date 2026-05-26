#!/usr/bin/env python3
"""
YARA Rules Scanner
Author: Anton Marinov (@AntonSMarinov)
Description: Scans files or directories against the YARA rules collection.
             Supports single file, directory, and recursive scanning modes.

Usage:
    python scanner.py -f <file>              Scan a single file
    python scanner.py -d <directory>         Scan a directory (recursive)
    python scanner.py -d <dir> -c <category> Scan with specific rule category
    python scanner.py -f <file> --json       Output results as JSON

Requirements:
    pip install yara-python colorama
"""

import os
import sys
import json
import argparse
import datetime
from pathlib import Path

try:
    import yara
except ImportError:
    print("[!] yara-python not installed. Run: pip install yara-python")
    sys.exit(1)

try:
    from colorama import Fore, Style, init
    init(autoreset=True)
    COLOR = True
except ImportError:
    COLOR = False


# ── Config ──────────────────────────────────────────────────────────────────

RULES_DIR = Path(__file__).parent / "rules"

CATEGORIES = {
    "malware":       "malware/generic_malware.yar",
    "ransomware":    "ransomware/ransomware.yar",
    "rats":          "rats_backdoors/rats_backdoors.yar",
    "phishing":      "phishing/phishing_docs.yar",
    "webshells":     "webshells/webshells.yar",
}

SEVERITY_COLOR = {
    "critical": Fore.RED    if COLOR else "",
    "high":     Fore.YELLOW if COLOR else "",
    "medium":   Fore.CYAN   if COLOR else "",
    "low":      Fore.WHITE  if COLOR else "",
}

RESET = Style.RESET_ALL if COLOR else ""


# ── Helpers ──────────────────────────────────────────────────────────────────

def banner():
    print(f"""
{'='*60}
  YARA Rules Scanner
  Author : Anton Marinov (@AntonSMarinov)
  Rules  : {len(CATEGORIES)} categories loaded
{'='*60}
""")


def compile_rules(category: str | None = None) -> dict:
    """Compile YARA rules. Returns {category: yara.Rules}."""
    compiled = {}
    targets = {category: CATEGORIES[category]} if category else CATEGORIES

    for name, rel_path in targets.items():
        rule_file = RULES_DIR / rel_path
        if not rule_file.exists():
            print(f"[!] Rule file not found: {rule_file}")
            continue
        try:
            compiled[name] = yara.compile(filepath=str(rule_file))
        except yara.Error as e:
            print(f"[!] Failed to compile {name}: {e}")

    return compiled


def scan_file(filepath: Path, compiled_rules: dict) -> list:
    """Scan a single file against all compiled rules. Returns list of matches."""
    matches = []
    try:
        for category, rules in compiled_rules.items():
            hits = rules.match(str(filepath))
            for hit in hits:
                meta = hit.meta if hit.meta else {}
                matches.append({
                    "file":        str(filepath),
                    "rule":        hit.rule,
                    "category":    category,
                    "severity":    meta.get("severity", "unknown"),
                    "description": meta.get("description", ""),
                    "family":      meta.get("family", ""),
                    "strings":     [
                        {"offset": s[0], "name": s[1], "data": repr(s[2])}
                        for s in hit.strings
                    ],
                    "timestamp":   datetime.datetime.utcnow().isoformat() + "Z",
                })
    except yara.Error as e:
        if "could not open file" not in str(e).lower():
            print(f"  [!] Scan error on {filepath.name}: {e}")
    except PermissionError:
        print(f"  [!] Permission denied: {filepath}")
    return matches


def scan_directory(dirpath: Path, compiled_rules: dict,
                   extensions: list | None = None) -> list:
    """Recursively scan a directory."""
    all_matches = []
    files = list(dirpath.rglob("*"))
    total = sum(1 for f in files if f.is_file())
    scanned = 0

    print(f"[*] Scanning {total} files in {dirpath}\n")

    for filepath in files:
        if not filepath.is_file():
            continue
        if extensions and filepath.suffix.lower() not in extensions:
            continue

        scanned += 1
        progress = f"[{scanned}/{total}]"
        print(f"  {progress} {filepath.name[:50]:<50}", end="\r")

        matches = scan_file(filepath, compiled_rules)
        if matches:
            all_matches.extend(matches)
            for m in matches:
                print_match(m)

    print(f"\n[*] Scanned {scanned} files.")
    return all_matches


def print_match(match: dict):
    sev = match["severity"].lower()
    color = SEVERITY_COLOR.get(sev, "")

    print(f"\n{color}{'─'*60}{RESET}")
    print(f"{color}  [!] MATCH: {match['rule']}{RESET}")
    print(f"  File     : {match['file']}")
    print(f"  Category : {match['category']}")
    print(f"  Severity : {color}{match['severity'].upper()}{RESET}")
    if match.get("family"):
        print(f"  Family   : {match['family']}")
    print(f"  Desc     : {match['description']}")
    if match["strings"]:
        print(f"  Matched  : {len(match['strings'])} string(s)")
        for s in match["strings"][:3]:   # show max 3
            print(f"    @ 0x{s['offset']:08x}  {s['name']:<20} {s['data'][:60]}")
    print(f"{color}{'─'*60}{RESET}")


def print_summary(matches: list, elapsed: float):
    if not matches:
        print(f"\n{'='*60}")
        print("  [+] No matches found. Clean scan.")
        print(f"{'='*60}")
        return

    by_severity = {}
    for m in matches:
        s = m["severity"].lower()
        by_severity[s] = by_severity.get(s, 0) + 1

    print(f"\n{'='*60}")
    print(f"  SCAN SUMMARY  ({elapsed:.2f}s)")
    print(f"{'='*60}")
    print(f"  Total matches : {len(matches)}")
    for sev in ["critical", "high", "medium", "low", "unknown"]:
        if sev in by_severity:
            color = SEVERITY_COLOR.get(sev, "")
            print(f"  {sev.capitalize():<10}: {color}{by_severity[sev]}{RESET}")
    print(f"{'='*60}")


# ── CLI ──────────────────────────────────────────────────────────────────────

def parse_args():
    p = argparse.ArgumentParser(
        description="YARA Rules Scanner by Anton Marinov",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scanner.py -f malware.exe
  python scanner.py -d /tmp/samples
  python scanner.py -d /var/www -c webshells
  python scanner.py -f suspicious.pdf --json > results.json
        """
    )
    target = p.add_mutually_exclusive_group(required=True)
    target.add_argument("-f", "--file",      metavar="FILE",
                        help="Scan a single file")
    target.add_argument("-d", "--directory", metavar="DIR",
                        help="Scan a directory recursively")

    p.add_argument("-c", "--category",
                   choices=list(CATEGORIES.keys()),
                   help="Limit scan to one rule category")
    p.add_argument("-e", "--extensions",
                   nargs="+", metavar="EXT",
                   help="Filter by file extensions (e.g. .php .asp .exe)")
    p.add_argument("--json",  action="store_true",
                   help="Output results as JSON")
    p.add_argument("--no-banner", action="store_true",
                   help="Suppress banner")
    return p.parse_args()


def main():
    args = parse_args()

    if not args.no_banner:
        banner()

    start = datetime.datetime.utcnow()

    compiled = compile_rules(args.category)
    if not compiled:
        print("[!] No rules compiled. Exiting.")
        sys.exit(1)

    print(f"[*] Loaded {len(compiled)} rule categorie(s): {', '.join(compiled)}")

    all_matches = []

    if args.file:
        filepath = Path(args.file)
        if not filepath.exists():
            print(f"[!] File not found: {args.file}")
            sys.exit(1)
        print(f"[*] Scanning: {filepath}\n")
        all_matches = scan_file(filepath, compiled)
        for m in all_matches:
            print_match(m)

    elif args.directory:
        dirpath = Path(args.directory)
        if not dirpath.is_dir():
            print(f"[!] Directory not found: {args.directory}")
            sys.exit(1)
        ext_filter = [e if e.startswith(".") else f".{e}"
                      for e in args.extensions] if args.extensions else None
        all_matches = scan_directory(dirpath, compiled, ext_filter)

    elapsed = (datetime.datetime.utcnow() - start).total_seconds()

    if args.json:
        print(json.dumps(all_matches, indent=2))
    else:
        print_summary(all_matches, elapsed)


if __name__ == "__main__":
    main()
