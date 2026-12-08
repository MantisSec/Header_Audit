#!/usr/bin/env python3
"""
pentk — unified launcher for the security toolkit.

One entry point for every tool. Usage:

    python pentk.py <mode> [options...]

Modes (a leading "--" is also accepted, e.g. --website):
    headers   https://site.com [...]      single-response security-header audit
    website   https://site.com            full crawl + site security audit
    dns       example.com                  subdomain / DNS recon

Each mode forwards the remaining arguments to that tool unchanged, so every
per-tool flag still works. Run a mode with -h for its own help, e.g.:

    python pentk.py website -h
"""

from __future__ import annotations

import sys

from audit import __version__

# mode name (and aliases) -> lazy importer returning that tool's main()
_MODES = {
    "headers": ("audit.cli", ("header", "head", "h")),
    "website": ("audit.site_cli", ("site", "web", "w")),
    "dns": ("audit.recon_cli", ("recon", "subdomains", "subs", "r")),
}


def _resolve(mode: str):
    mode = mode.lstrip("-").lower()
    for canonical, (module, aliases) in _MODES.items():
        if mode == canonical or mode in aliases:
            mod = __import__(module, fromlist=["main"])
            return mod.main
    return None


def _usage() -> None:
    print(__doc__.strip())
    print(f"\npentk {__version__}")


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        _usage()
        return 0
    if argv[0] in ("-V", "--version", "version"):
        print(f"pentk {__version__}")
        return 0

    entry = _resolve(argv[0])
    if entry is None:
        print(f"unknown mode: {argv[0]!r}\n", file=sys.stderr)
        _usage()
        return 2
    return entry(argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
