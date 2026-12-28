#!/usr/bin/env python3
"""Look up SPF, DMARC and BIMI records for a domain.

Usage:
  email_dns_lookup.py                      prompt for domains
  email_dns_lookup.py example.com ...      look up the given domains
  email_dns_lookup.py -s brand example.com use a non-default BIMI selector
  email_dns_lookup.py -r 1.1.1.1 example.com  use a specific DNS server

Requires `dig` (included with macOS; dnsutils/bind-utils on Linux).
"""
import argparse
import re
import shutil
import subprocess
import sys

LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
DOMAIN_RE = re.compile(rf"(?:{LABEL}\.)+{LABEL}")

if sys.stdout.isatty():
    GREEN, YELLOW, RED, BOLD, RESET = (
        "\033[32m", "\033[33m", "\033[31m", "\033[1m", "\033[0m")
else:
    GREEN = YELLOW = RED = BOLD = RESET = ""


class LookupFailed(Exception):
    """The DNS query failed, so we can't say whether a record exists."""


def clean_domain(text):
    """Accept a domain, URL or email address; return the bare domain."""
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text.strip().lower())
    text = re.split(r"[/?#]", text)[0].split("@")[-1]
    text = re.sub(r":\d+$", "", text).rstrip(".")
    try:
        domain = text.encode("idna").decode("ascii")
    except UnicodeError:
        domain = ""
    if len(domain) > 253 or not DOMAIN_RE.fullmatch(domain):
        raise ValueError("not a valid domain name")
    return domain


def unescape(text):
    """Decode dig's \\DDD and \\X escapes."""
    raw = re.sub(r"\\(\d{3}|.)",
                 lambda m: chr(int(m[1])) if len(m[1]) == 3 else m[1], text)
    try:
        return raw.encode("latin-1").decode("utf-8")
    except UnicodeError:
        return raw


def get_txt(name, resolver=None):
    """Return the TXT records at name, joining multi-part strings."""
    cmd = ["dig"]
    if resolver:
        cmd.append(f"@{resolver}")
    cmd += ["+noall", "+comments", "+answer", "+time=3", "+tries=2",
            "-t", "TXT", "-q", name]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True,
                             errors="replace", timeout=30).stdout
    except subprocess.TimeoutExpired:
        raise LookupFailed("DNS query timed out")
    status = re.search(r"status: (\w+)", out)
    if not status:
        raise LookupFailed("no response from DNS server")
    if status[1] not in ("NOERROR", "NXDOMAIN"):
        raise LookupFailed(f"DNS server returned {status[1]}")

    records = []
    for line in out.splitlines():
        if line.startswith(";"):
            continue
        fields = line.split(None, 4)
        if len(fields) == 5 and fields[3] == "TXT":
            parts = re.findall(r'"((?:[^"\\]|\\.)*)"', fields[4])
            records.append(unescape("".join(parts)))
    return records


def find(name, version, resolver):
    """Return TXT records at name that start with the given version tag."""
    pattern = re.compile(version, re.I)
    return [r for r in get_txt(name, resolver) if pattern.match(r)]


def find_with_parents(prefix, domain, version, resolver):
    """Check domain, then each parent domain. Return (domain, records)."""
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:])
        records = find(f"{prefix}.{candidate}", version, resolver)
        if records:
            return candidate, records
    return domain, []


def parse_tags(record):
    pairs = (p.split("=", 1) for p in record.split(";") if "=" in p)
    return {k.strip().lower(): v.strip() for k, v in pairs}


def show(records, name):
    for record in records:
        print(f"  {GREEN}Found{RESET} at {name}\n  {record}")
    if not records:
        print(f"  {RED}No record found{RESET}")
    elif len(records) > 1:
        warn("Multiple records found; only one is allowed")


def warn(text):
    print(f"  {YELLOW}Warning:{RESET} {text}")


def check_spf(domain, resolver):
    records = find(domain, r"v=spf1(\s|$)", resolver)
    show(records, domain)
    if len(records) != 1:
        return
    match = re.search(r"(?:^|\s)([-~?+]?)all(?:\s|$)", records[0], re.I)
    if match:
        meaning = {"-": "fail (-all)", "~": "softfail (~all)",
                   "?": "neutral (?all)"}.get(match[1], "pass (+all)")
        print(f"  Unlisted senders: {meaning}")
        if match[1] in ("", "+"):
            warn("+all lets anyone send as this domain")
    elif "redirect=" in records[0].lower():
        print("  Policy is set by the redirect= domain")
    else:
        warn("No 'all' mechanism; unlisted senders are treated as neutral")


def check_dmarc(domain, resolver):
    found, records = find_with_parents(
        "_dmarc", domain, r"v\s*=\s*DMARC1\s*(;|$)", resolver)
    show(records, f"_dmarc.{found}")
    if len(records) != 1:
        return
    tags = parse_tags(records[0])
    policy = tags.get("p")
    if found != domain:
        print(f"  Inherited from parent domain {found}")
        policy = tags.get("sp", policy)
    print(f"  Policy: {policy or 'missing'}")
    if (policy or "").lower() == "none":
        warn("p=none only monitors; failing mail is not blocked")
    if "rua" in tags:
        print(f"  Aggregate reports: {tags['rua']}")


def check_bimi(domain, selector, resolver):
    found, records = find_with_parents(
        f"{selector}._bimi", domain, r"v\s*=\s*BIMI1\s*(;|$)", resolver)
    show(records, f"{selector}._bimi.{found}")
    if len(records) != 1:
        return
    tags = parse_tags(records[0])
    if found != domain:
        print(f"  Inherited from parent domain {found}")
    print(f"  Logo (l=): {tags.get('l') or 'none'}")
    print(f"  Certificate (a=): {tags.get('a') or 'none'}")


def lookup(text, selector, resolver):
    """Look up all three records. Return False if anything failed."""
    try:
        domain = clean_domain(text)
    except ValueError as err:
        print(f"{RED}{text!r}: {err}{RESET}")
        return False

    ok = True
    print(f"\n{BOLD}=== {domain} ==={RESET}")
    for title, check in (
        ("SPF", lambda: check_spf(domain, resolver)),
        ("DMARC", lambda: check_dmarc(domain, resolver)),
        ("BIMI", lambda: check_bimi(domain, selector, resolver)),
    ):
        print(f"\n{BOLD}{title}{RESET}")
        try:
            check()
        except LookupFailed as err:
            print(f"  {RED}Lookup failed:{RESET} {err}")
            ok = False
    print()
    return ok


def main():
    parser = argparse.ArgumentParser(
        description="Look up SPF, DMARC and BIMI records for a domain.")
    parser.add_argument("domains", nargs="*",
                        help="domains to check (omit to be prompted)")
    parser.add_argument("-s", "--selector", default="default",
                        help="BIMI selector (default: %(default)s)")
    parser.add_argument("-r", "--resolver",
                        help="DNS server to query, e.g. 1.1.1.1")
    args = parser.parse_args()

    if not re.fullmatch(LABEL, args.selector, re.I):
        parser.error("invalid BIMI selector")
    if not shutil.which("dig"):
        sys.exit("Error: 'dig' is required but was not found.")

    if args.domains:
        results = [lookup(d, args.selector, args.resolver)
                   for d in args.domains]
        sys.exit(0 if all(results) else 1)

    print("SPF / DMARC / BIMI lookup")
    while True:
        try:
            text = input("Enter a domain (or q to quit): ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if text.lower() in ("q", "quit", "exit"):
            break
        if text:
            lookup(text, args.selector, args.resolver)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
