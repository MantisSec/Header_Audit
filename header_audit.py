#!/usr/bin/env python3
"""Entry point: python header_audit.py <url> [url ...] [options]"""

from audit.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
