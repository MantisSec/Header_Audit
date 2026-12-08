"""
CLI for website mode: crawl a site and build a full security report.
"""

from __future__ import annotations

import argparse
import os
import sys
import webbrowser
from datetime import datetime

from . import __version__, crawler, site_checks, report
from .checks import (SEV_HIGH, SEV_MEDIUM, SEV_LOW, SEV_INFO, SEV_GOOD,
                     SEVERITY_ORDER)
from .site_checks import CATEGORY_TITLES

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
SEV_STYLE = {SEV_HIGH: "#f7a647", SEV_MEDIUM: "#ecc773", SEV_LOW: "#c29152",
             SEV_INFO: "#64988a", SEV_GOOD: "#8fb98a"}

BANNER = r"""
 __        _______ ____  ____ ___ _____ _____
 \ \      / / ____| __ )/ ___|_ _|_   _| ____|
  \ \ /\ / /|  _| |  _ \\___ \| |  | | |  _|
   \ V  V / | |___| |_) |___) | |  | | | |___
    \_/\_/  |_____|____/|____/___| |_| |_____|
   W E B S I T E   S E C U R I T Y   A U D I T
"""


def _grade_style(grade: str) -> str:
    return {"A": SEV_STYLE[SEV_GOOD], "B": SEV_STYLE[SEV_GOOD],
            "C": SEV_STYLE[SEV_LOW], "D": SEV_STYLE[SEV_MEDIUM],
            "E": SEV_STYLE[SEV_MEDIUM]}.get(grade, SEV_STYLE[SEV_HIGH])


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="website-audit",
        description="Crawl a website and audit its security posture "
                    "(headers, TLS, exposed files, CORS, methods, HTTPS "
                    "hygiene, info disclosure). Scan only what you are "
                    "authorised to test.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="example:\n  website-audit https://example.com -o site.html --open\n")
    p.add_argument("url", help="base URL of the site to scan")
    p.add_argument("--depth", type=int, default=2, help="crawl depth (default 2)")
    p.add_argument("--max-pages", type=int, default=100,
                   help="max pages to crawl (default 100)")
    p.add_argument("--rate", type=int, default=0, metavar="MS",
                   help="delay between requests in ms (politeness, default 0)")
    p.add_argument("--scope", action="append", default=[], metavar="HOST",
                   help="extra in-scope host (repeatable)")
    p.add_argument("--respect-robots", action="store_true",
                   help="obey robots.txt disallow rules while crawling")
    p.add_argument("--no-active", action="store_true",
                   help="disable active probing (no known-path/CORS/OPTIONS requests)")
    p.add_argument("-k", "--insecure", action="store_true",
                   help="do not verify TLS certificates")
    p.add_argument("--timeout", type=float, default=10.0, metavar="SECS",
                   help="per-request timeout (default 10)")
    p.add_argument("-A", "--user-agent", metavar="UA", help="custom User-Agent")
    p.add_argument("-o", "--output", metavar="PATH",
                   help="HTML report path (default website_audit_<timestamp>.html)")
    p.add_argument("--open", dest="open_browser", action="store_true",
                   help="open the report when done")
    p.add_argument("-t", "--title", default="Website Security Audit",
                   help="report title")
    p.add_argument("--no-banner", action="store_true")
    p.add_argument("-V", "--version", action="version",
                   version=f"website-audit {__version__}")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    con = Console(highlight=False) if _HAS_RICH else None

    if con and not args.no_banner:
        con.print(Text(BANNER, style=f"bold {TEAL}"))
        con.print(Text(f"  v{__version__}  ·  authorised testing only\n",
                       style=GOLD))

    verify = not args.insecure

    def progress(n, url):
        if con:
            con.print(Text(f"  [{n:>3}] {url}", style=GOLD))

    result, sess = crawler.crawl(
        args.url, depth=args.depth, max_pages=args.max_pages, rate_ms=args.rate,
        timeout=args.timeout, verify=verify, user_agent=args.user_agent,
        respect_robots=args.respect_robots, scope_hosts=set(args.scope),
        progress=progress)

    if not result.pages:
        msg = f"Could not crawl {args.url} (no pages fetched)."
        if con:
            con.print(Text(msg, style=SEV_STYLE[SEV_HIGH]))
        else:
            print(msg, file=sys.stderr)
        return 1

    sr = site_checks.build_site_result(
        result, sess, timeout=args.timeout, active=not args.no_active)

    # Terminal summary
    if con:
        gstyle = _grade_style(sr.grade)
        head = Text()
        head.append(f"{sr.score}/100  ", style=f"bold {gstyle}")
        head.append(f"GRADE {sr.grade}", style=f"bold {gstyle}")
        head.append(f"   {sr.stats['pages_crawled']} pages", style=GOLD)
        head.append("\n")
        for sev, label in ((SEV_HIGH, "High"), (SEV_MEDIUM, "Med"),
                           (SEV_LOW, "Low"), (SEV_INFO, "Info"), (SEV_GOOD, "Pass")):
            n = sr.counts.get(sev, 0)
            head.append(f"{label}:{n}  ",
                        style=SEV_STYLE[sev] if n else GOLD)
        if sr.tech:
            head.append(f"\ntech: {', '.join(sr.tech)}", style=TEAL)
        con.print(Panel(head, title=f"[bold {TEAL}]{sr.base_url}",
                        title_align="left", border_style=GOLD, box=box.HEAVY))

        tbl = Table(box=box.SIMPLE_HEAD, show_header=True, expand=True,
                    border_style=GOLD)
        tbl.add_column("", width=3)
        tbl.add_column("CATEGORY")
        tbl.add_column("RESULT")
        for key, title in CATEGORY_TITLES.items():
            flist = sr.categories.get(key, [])
            issues = [f for f in flist if f.status in ("fail", "warn")]
            if issues:
                worst = min(issues, key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
                res = Text(f"{len(issues)} issue(s)  [worst: {worst.severity}]",
                           style=SEV_STYLE.get(worst.severity, GOLD))
            elif flist:
                res = Text("OK", style=SEV_STYLE[SEV_GOOD])
            else:
                res = Text("not checked", style=GOLD)
            tbl.add_row(Text(key, style="#f7a647"), Text(title), res)
        con.print(tbl)
    else:
        print(f"{sr.base_url}  {sr.score}/100  GRADE {sr.grade}  "
              f"({sr.stats['pages_crawled']} pages)")
        for key, title in CATEGORY_TITLES.items():
            issues = [f for f in sr.categories.get(key, [])
                      if f.status in ("fail", "warn")]
            print(f"  {key} {title}: "
                  f"{str(len(issues)) + ' issue(s)' if issues else 'OK'}")

    out = args.output or f"website_audit_{datetime.now():%Y%m%d_%H%M%S}.html"
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(report.build_site_html(sr, title=args.title))
    abspath = os.path.abspath(out)
    if con:
        con.print(Text(f"[+] report written: {abspath}",
                       style=f"bold {SEV_STYLE[SEV_GOOD]}"))
    else:
        print(f"[+] report written: {abspath}")
    if args.open_browser:
        webbrowser.open("file://" + abspath)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
