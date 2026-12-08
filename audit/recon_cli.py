"""
CLI for the subdomain / DNS recon tool.
"""

from __future__ import annotations

import argparse
import os
import sys
import webbrowser
from datetime import datetime

from . import __version__, recon, report

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich import box
    _HAS_RICH = True
except ImportError:  # pragma: no cover
    _HAS_RICH = False

TEAL = "#64988a"
CREAM = "#edd5b1"
GOLD = "#c29152"
GREEN = "#8fb98a"
ORANGE = "#f7a647"
YELLOW = "#ecc773"

BANNER = r"""
  ____  _   _ ____    ____  _____ ____ ___  _   _
 |  _ \| \ | / ___|  |  _ \| ____/ ___/ _ \| \ | |
 | | | |  \| \___ \  | |_) |  _|| |  | | | |  \| |
 | |_| | |\  |___) | |  _ <| |__| |__| |_| | |\  |
 |____/|_| \_|____/  |_| \_\_____\____\___/|_| \_|
   S U B D O M A I N   /   D N S   R E C O N
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dns-recon",
        description="Subdomain + DNS reconnaissance: Certificate Transparency "
                    "(crt.sh), DNS records, and subdomain-takeover detection. "
                    "Scan only domains you are authorised to test.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="example:\n  dns-recon example.com -o recon.html --open\n")
    p.add_argument("domain", help="target domain (e.g. example.com)")
    p.add_argument("--no-crtsh", action="store_true",
                   help="do not query crt.sh (DNS-only, fully local)")
    p.add_argument("--brute", action="store_true",
                   help="also resolve a built-in list of common subdomain names")
    p.add_argument("--no-takeover-http", action="store_true",
                   help="skip HTTP fingerprinting for takeover (DNS heuristic only)")
    p.add_argument("-k", "--insecure", action="store_true",
                   help="do not verify TLS certificates for HTTP checks")
    p.add_argument("--timeout", type=float, default=8.0, metavar="SECS",
                   help="per-query timeout (default 8)")
    p.add_argument("-A", "--user-agent", metavar="UA", help="custom User-Agent")
    p.add_argument("-o", "--output", metavar="PATH",
                   help="HTML report path (default dns_recon_<timestamp>.html)")
    p.add_argument("--open", dest="open_browser", action="store_true",
                   help="open the report when done")
    p.add_argument("-t", "--title", default="Subdomain / DNS Recon",
                   help="report title")
    p.add_argument("--no-html", action="store_true", help="terminal output only")
    p.add_argument("--no-banner", action="store_true")
    p.add_argument("-V", "--version", action="version",
                   version=f"dns-recon {__version__}")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    con = Console(highlight=False) if _HAS_RICH else None

    if con and not args.no_banner:
        con.print(Text(BANNER, style=f"bold {TEAL}"))
        con.print(Text(f"  v{__version__}  ·  authorised testing only\n",
                       style=GOLD))

    def progress(msg):
        if con:
            con.print(Text(f"  {msg}", style=GOLD))

    rr = recon.run_recon(
        args.domain, timeout=args.timeout, verify=not args.insecure,
        use_crtsh=not args.no_crtsh, brute=args.brute,
        http_takeover=not args.no_takeover_http, user_agent=args.user_agent,
        progress=progress)

    if rr.errors:
        for e in rr.errors:
            if con:
                con.print(Text(f"[!] {e}", style=ORANGE))
            else:
                print(f"[!] {e}", file=sys.stderr)
        if not rr.subdomains and not rr.records:
            return 1

    # Terminal output
    if con:
        st = rr.stats
        head = Text()
        head.append(f"{st.get('total', 0)} subdomains  ", style=f"bold {TEAL}")
        head.append(f"{st.get('live', 0)} live  ", style=GREEN)
        head.append(f"{st.get('from_crtsh', 0)} from crt.sh  ", style=GOLD)
        tk = st.get("takeovers", 0)
        head.append(f"{tk} takeover risk(s)", style=ORANGE if tk else GOLD)
        con.print(Panel(head, title=f"[bold {TEAL}]{rr.domain}",
                        title_align="left", border_style=GOLD, box=box.HEAVY))

        if rr.records:
            rt = Table(box=box.SIMPLE_HEAD, border_style=GOLD, expand=True)
            rt.add_column("TYPE", style=TEAL, width=6)
            rt.add_column("VALUE", style=CREAM)
            for rtype in ("A", "AAAA", "MX", "NS", "SOA", "CAA", "TXT"):
                for v in rr.records.get(rtype, []):
                    rt.add_row(rtype, v)
            con.print(rt)

        if rr.subdomains:
            stbl = Table(box=box.SIMPLE_HEAD, border_style=GOLD, expand=True)
            stbl.add_column("SUBDOMAIN", style=CREAM)
            stbl.add_column("STATUS", width=8)
            stbl.add_column("ADDRESSES / CNAME")
            for s in rr.subdomains:
                stat = Text(s.status, style=GREEN if s.status == "live" else GOLD)
                target = ", ".join(s.addresses[:3]) if s.addresses else \
                    (f"CNAME {s.cname}" if s.cname else "—")
                name = s.name + (f"  [{s.takeover}]" if s.takeover else "")
                stbl.add_row(Text(name, style=ORANGE if s.takeover else CREAM),
                             stat, Text(target, style="#b9a98a"))
            con.print(stbl)

        for f in rr.takeover_findings:
            con.print(Text(f"[!] {f.title}", style=ORANGE))
    else:
        print(f"{rr.domain}: {rr.stats.get('total', 0)} subdomains, "
              f"{rr.stats.get('live', 0)} live, "
              f"{rr.stats.get('takeovers', 0)} takeover risk(s)")
        for s in rr.subdomains:
            print(f"  {s.status:5} {s.name} "
                  f"{','.join(s.addresses) or ('CNAME ' + s.cname)}")

    if not args.no_html:
        out = args.output or f"dns_recon_{datetime.now():%Y%m%d_%H%M%S}.html"
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(report.build_recon_html(rr, title=args.title))
        abspath = os.path.abspath(out)
        if con:
            con.print(Text(f"[+] report written: {abspath}",
                           style=f"bold {GREEN}"))
        else:
            print(f"[+] report written: {abspath}")
        if args.open_browser:
            webbrowser.open("file://" + abspath)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
