#!/usr/bin/env python3
"""Entry point: python website_audit.py <url> [options]"""

from audit.site_cli import main

if __name__ == "__main__":
    raise SystemExit(main())
