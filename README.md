<div align="center">

<img src="assets/banner.svg" alt="PENTK — security audit toolkit" width="100%"/>

![Python](https://img.shields.io/badge/python-3.9%2B-1f8a8a?style=for-the-badge&logo=python&logoColor=efe6d2)
![Version](https://img.shields.io/badge/version-1.0.0-f2b134?style=for-the-badge)
![License](https://img.shields.io/badge/license-MIT-8fd18a?style=for-the-badge)
![Use](https://img.shields.io/badge/use-authorised%20only-e0635a?style=for-the-badge)

**Three recon tools, one launcher, cyberdeck-style HTML reports.**

</div>

---

## ✨ Features

| Mode | What it does |
|---|---|
| 🛡️ **headers** | Audits the HTTP security headers of a single response and gives a score from 0 to 100 and a grade |
| 🕸️ **website** | Crawls a whole site and runs 11 check families (A–K) |
| 🌐 **dns** | Subdomain and DNS recon, plus subdomain-takeover detection |

Every report is a **single self-contained HTML file** in a dark teal, cream and amber terminal theme. Each finding comes with a concrete **`attack`** line.

> [!WARNING]
> This is reconnaissance tooling. **Only scan hosts and domains you are authorised to test.**

---

## 🚀 Install

```bash
git clone https://github.com/MantisSec/Header_Audit.git
cd Header_Audit
python -m pip install -r requirements.txt
```

Requires **Python 3.9+**. Dependencies: `requests`, `rich`, `dnspython`.

## ⚡ Quick start

```bash
python pentk.py headers https://example.com --open
python pentk.py website https://example.com -o site.html --open
python pentk.py dns example.com --open
```

`<mode>` is `headers`, `website` or `dns` (`--website` works too). The launcher passes any remaining arguments on to the tool, so `python pentk.py website -h` shows that mode's help. You can also run `header_audit.py`, `website_audit.py` and `dns_recon.py` directly.

---

## 🛡️ Headers mode

```bash
python header_audit.py example.com https://test.com --open     # several URLs, one report
python header_audit.py -f targets.txt -o engagement.html       # targets from a file
```

<details>
<summary><b>What it checks</b></summary>

- **Transport**: whether HTTPS is in use
- **Content-Security-Policy**: `unsafe-inline`/`unsafe-eval`, wildcards, and missing `default-src` or `frame-ancestors`
- **HSTS**: `max-age` and `includeSubDomains`
- **X-Frame-Options** / `frame-ancestors` (clickjacking)
- **X-Content-Type-Options**, **Referrer-Policy**, **Permissions-Policy**
- **COOP / COEP / CORP**
- **X-XSS-Protection**: flags the deprecated `1` value
- **Cookie flags**: `Secure`, `HttpOnly`, `SameSite`
- **Info disclosure**: `Server`, `X-Powered-By`, `X-AspNet-Version`, …

</details>

<details>
<summary><b>Scoring</b></summary>

Each positive check has a weight. The score is the weighted percentage of points earned, minus small penalties for information-disclosure headers.

| Score | 90–100 | 80–89 | 70–79 | 60–69 | 50–59 | < 50 |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| Grade | 🟢 A | 🟢 B | 🟡 C | 🟡 D | 🟠 E | 🔴 F |

Scores are a guide for deciding what to fix first. They are not a compliance certification.

</details>

<details>
<summary><b>Options</b></summary>

| Option | Purpose |
|---|---|
| `urls...` | one or more target URLs (the scheme defaults to https) |
| `-f, --file PATH` | read targets from a `.txt` list (`#` starts a comment) |
| `-o, --output PATH` | HTML report path |
| `--open` | open the report in the browser when done |
| `-k, --insecure` | skip TLS certificate verification |
| `--timeout SECS` | per-request timeout (default 10) |
| `-A, --user-agent UA` | custom User-Agent |
| `-w, --workers N` | concurrent workers (default 6) |
| `-t, --title` | report title |
| `--no-html` / `--no-banner` | terminal output only / no ASCII banner |
| `-V, --version` | print the version |

</details>

---

## 🕸️ Website mode

```bash
python website_audit.py https://example.com -o site.html --open
```

```mermaid
flowchart LR
    A[robots.txt + sitemap] --> B[Same-domain crawl]
    B --> C[Checks A–K]
    C --> D[HTML report + score]
```

| | Family | | Family |
|---|---|---|---|
| **A** | Security headers + matrix | **G** | HTTPS hygiene, mixed content |
| **B** | TLS / certificate | **H** | Info disclosure |
| **C** | Cookies | **I** | security.txt / robots.txt |
| **D** | Exposed files (`.git`, `.env`, …) | **J** | Secrets in JavaScript |
| **E** | CORS misconfiguration | **K** | SPF, DKIM, DMARC, DNSSEC, CAA |
| **F** | HTTP methods (TRACE/PUT/DELETE) | | |

> [!NOTE]
> Website mode uses a fixed list of well-known paths and sends one CORS probe and one OPTIONS request. It does **no fuzzing, no payloads and no auth bypass**. Use `--no-active` for passive-only scans.

<details>
<summary><b>Options</b></summary>

| Option | Purpose |
|---|---|
| `--depth N` | crawl depth (default 2) |
| `--max-pages N` | page limit (default 100) |
| `--rate MS` | delay between requests |
| `--scope HOST` | extra in-scope host (can be repeated) |
| `--respect-robots` | obey robots.txt |
| `--no-active` | passive only |

</details>

---

## 🌐 DNS mode

```bash
python pentk.py dns example.com -o recon.html --open
```

1. **Discovery**: Certificate Transparency through crt.sh, with certspotter as a fallback. `--brute` also tries a built-in list of common names.
2. **Records**: A, AAAA, MX, NS, TXT, SOA and CAA.
3. **Resolution**: A/AAAA/CNAME and liveness for each subdomain.
4. **Takeover**: flags dangling CNAMEs that point to GitHub Pages, Heroku, S3, Azure, Fastly and similar services, then confirms them with an HTTP fingerprint.

| Option | Purpose |
|---|---|
| `--no-crtsh` | DNS only, no CT lookup |
| `--brute` | resolve the common-subdomain list |
| `--no-takeover-http` | DNS heuristic only |

---

## 📁 Project layout

```
├── pentk.py            # unified launcher
├── header_audit.py     # headers entry point
├── website_audit.py    # website entry point
├── dns_recon.py        # dns entry point
└── audit/
    ├── checks.py       # header checks + scoring
    ├── crawler.py      # discovery + crawl
    ├── site_checks.py  # site families B–K
    ├── recon.py        # subdomains + takeover
    ├── report.py       # HTML reports
    └── *_cli.py        # terminal UIs
```

## 📜 License

[MIT](LICENSE). Use it responsibly, and only against systems you own or have written permission to test.
