"""
Command-line interface + amber-terminal output for the header auditor.
"""

from __future__ import annotations

import argparse
import os
import sys
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from . import __version__, checks, report
from .checks import (SEV_HIGH, SEV_MEDIUM, SEV_LOW, SEV_INFO, SEV_GOOD,
                     SEVERITY_ORDER)

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich import box
    _HAS_RICH = True
except ImportError:  # pragma: no cover
    _HAS_RICH = False


# Cyberdeck palette for the terminal (teal / cream / amber on dark).
AMBER = "#64988a"          # primary / brand accent (teal)
AMBER_BRIGHT = "#edd5b1"   # cream (bright text)
AMBER_DIM = "#c29152"      # gold (dim labels)
SEV_STYLE = {
    SEV_HIGH: "#f7a647",
    SEV_MEDIUM: "#ecc773",
    SEV_LOW: "#c29152",
    SEV_INFO: "#64988a",
    SEV_GOOD: "#8fb98a",
}
STATUS_ICON = {"pass": "[+]", "warn": "[!]", "fail": "[-]", "info": "[i]"}

BANNER = r"""
  ____  ___  ____    _   _   _ ____ ___ _____
 / ___|/ _ \|  _ \  | | | | | |  _ \_ _|_   _|
 \___ \ (_) | | | | | |_| | | | | | | |  | |
  ___) \__, | |_| | |  _  | |_| | |_| | |  | |
 |____/  /_/|____/  |_| |_|\___/|____/___| |_|
   S E C U R I T Y   H E A D E R   A U D I T
"""


def _console() -> "Console":
    return Console(highlight=False)


def _read_targets_file(path: str) -> list[str]:
    out = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            out.append(line)
    return out


def _gather_targets(args) -> list[str]:
    targets: list[str] = list(args.urls)
    if args.file:
        targets.extend(_read_targets_file(args.file))
    # De-duplicate while preserving order.
    seen, uniq = set(), []
    for t in targets:
        if t not in seen:
            seen.add(t)
            uniq.append(t)
    return uniq


def _print_banner(con) -> None:
    con.print(Text(BANNER, style=f"bold {AMBER}"))
    con.print(Text(f"  v{__version__}  ·  defensive header reconnaissance\n",
                   style=AMBER_DIM))


def _grade_style(grade: str) -> str:
    return {
        "A": SEV_STYLE[SEV_GOOD], "B": SEV_STYLE[SEV_GOOD],
        "C": SEV_STYLE[SEV_LOW], "D": SEV_STYLE[SEV_MEDIUM],
        "E": SEV_STYLE[SEV_MEDIUM],
    }.get(grade, SEV_STYLE[SEV_HIGH])


def _render_result(con, r: checks.AuditResult, idx: int) -> None:
    if not r.ok:
        con.print(Panel(
            Text(r.error, style=SEV_STYLE[SEV_HIGH]),
            title=f"[bold]#{idx:02d}  {r.input_url}",
            title_align="left", border_style="#5a2a1c", box=box.HEAVY))
        return

    gstyle = _grade_style(r.grade)
    head = Text()
    head.append(f"{r.score}/100  ", style=f"bold {gstyle}")
    head.append(f"GRADE {r.grade}", style=f"bold {gstyle}")
    head.append(f"   HTTP {r.status_code}", style=AMBER_DIM)
    counts = Text("   ")
    for sev, label in ((SEV_HIGH, "High"), (SEV_MEDIUM, "Med"),
                       (SEV_LOW, "Low"), (SEV_INFO, "Info"), (SEV_GOOD, "Pass")):
        n = r.counts.get(sev, 0)
        style = SEV_STYLE[sev] if n else AMBER_DIM
        counts.append(f"{label}:{n}  ", style=style)
    head.append("\n")
    head.append(counts)
    if r.final_url and r.final_url != r.input_url:
        head.append(f"\nfinal: {r.final_url}", style=AMBER_DIM)

    table = Table(box=box.SIMPLE_HEAD, show_header=True, expand=True,
                  border_style=AMBER_DIM, pad_edge=False)
    table.add_column("", width=4)
    table.add_column("SEV", width=7)
    table.add_column("CHECK", style=AMBER_BRIGHT, no_wrap=False)
    table.add_column("DETAIL", no_wrap=False)

    findings = sorted(
        r.findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 9),
                       0 if f.status in ("fail", "warn") else 1))
    for f in findings:
        style = SEV_STYLE.get(f.severity, AMBER)
        detail = f.detail
        if f.attack:
            detail += f"\n⚡ attack: {f.attack}"
        if f.remediation:
            detail += f"\n→ fix: {f.remediation}"
        table.add_row(
            Text(STATUS_ICON.get(f.status, "[?]"), style=style),
            Text(f.severity, style=style),
            Text(f.title),
            Text(detail, style="#cdb98a"))

    con.print(Panel(
        head,
        title=f"[bold {AMBER}]#{idx:02d}  {r.input_url}",
        title_align="left", border_style=AMBER_DIM, box=box.HEAVY))
    con.print(table)
    con.print()


def _plain_result(r: checks.AuditResult, idx: int) -> None:
    if not r.ok:
        print(f"#{idx:02d} {r.input_url}  SCAN FAILED: {r.error}")
        return
    print(f"#{idx:02d} {r.input_url}  ->  {r.score}/100  GRADE {r.grade}  "
          f"(HTTP {r.status_code})")
    findings = sorted(r.findings,
                      key=lambda f: (SEVERITY_ORDER.get(f.severity, 9),
                                     0 if f.status in ("fail", "warn") else 1))
    for f in findings:
        print(f"   {STATUS_ICON.get(f.status, '[?]')} [{f.severity}] {f.title}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="header-audit",
        description="Audit HTTP security headers and build an amber-terminal "
                    "HTML report. Pass one URL, several URLs, or a list file.",
        epilog="examples:\n"
               "  header-audit https://example.com\n"
               "  header-audit example.com https://test.com -o report.html --open\n"
               "  header-audit -f targets.txt -o engagement.html --open\n",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("urls", nargs="*", help="one or more target URLs")
    p.add_argument("-f", "--file", metavar="PATH",
                   help="read targets from a .txt file (one per line, # = comment)")
    p.add_argument("-o", "--output", metavar="PATH",
                   help="HTML report path (default: header_audit_<timestamp>.html)")
    p.add_argument("--open", dest="open_browser", action="store_true",
                   help="open the HTML report in the browser when done")
    p.add_argument("-k", "--insecure", action="store_true",
                   help="do not verify TLS certificates")
    p.add_argument("--timeout", type=float, default=10.0, metavar="SECS",
                   help="per-request timeout in seconds (default: 10)")
    p.add_argument("-A", "--user-agent", metavar="UA",
                   help="custom User-Agent header")
    p.add_argument("-w", "--workers", type=int, default=6, metavar="N",
                   help="concurrent scan workers (default: 6)")
    p.add_argument("-t", "--title", default="Security Header Audit",
                   help="title shown in the report")
    p.add_argument("--no-html", action="store_true",
                   help="terminal output only, do not write an HTML file")
    p.add_argument("--no-banner", action="store_true", help="suppress the banner")
    p.add_argument("-V", "--version", action="version",
                   version=f"header-audit {__version__}")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    targets = _gather_targets(args)

    use_rich = _HAS_RICH and sys.stdout.isatty()
    con = _console() if _HAS_RICH else None

    if not targets:
        msg = "No targets. Provide URL(s) or -f targets.txt. See --help."
        if con:
            con.print(Text(msg, style=SEV_STYLE[SEV_HIGH]))
        else:
            print(msg, file=sys.stderr)
        return 2

    if con and not args.no_banner:
        _print_banner(con)
    elif not args.no_banner and not _HAS_RICH:
        print("SECURITY HEADER AUDIT  v" + __version__)

    verify = not args.insecure

    def scan(url):
        return checks.fetch(url, timeout=args.timeout, verify=verify,
                            user_agent=args.user_agent)

    workers = max(1, min(args.workers, len(targets)))
    if con:
        with con.status(Text(f"scanning {len(targets)} target(s)…",
                             style=AMBER)):
            with ThreadPoolExecutor(max_workers=workers) as ex:
                results = list(ex.map(scan, targets))
    else:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            results = list(ex.map(scan, targets))

    for i, r in enumerate(results, 1):
        if con:
            _render_result(con, r, i)
        else:
            _plain_result(r, i)

    if not args.no_html:
        out = args.output or f"header_audit_{datetime.now():%Y%m%d_%H%M%S}.html"
        html_doc = report.build_html(results, title=args.title)
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(html_doc)
        abspath = os.path.abspath(out)
        if con:
            con.print(Text(f"[+] report written: {abspath}",
                           style=f"bold {SEV_STYLE[SEV_GOOD]}"))
        else:
            print(f"[+] report written: {abspath}")
        if args.open_browser:
            webbrowser.open("file://" + abspath)

    failed = sum(1 for r in results if not r.ok)
    return 1 if failed == len(results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
