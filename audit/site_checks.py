"""
Site-level security checks (families B-I) + site scoring/aggregation.

Family A (security headers) is produced per page by audit.checks during the
crawl; here we aggregate it and add:

  B  TLS / certificate       E  CORS misconfiguration     H  Info disclosure
  C  Cookies (site-wide)     F  HTTP methods              I  security.txt / robots
  D  Exposed sensitive files G  HTTPS hygiene

Active requests are bounded: a fixed list of well-known paths, one CORS probe,
one OPTIONS request, security.txt, and an http->https redirect test. No
fuzzing, no payloads, no auth-bypass attempts.
"""

from __future__ import annotations

import re
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import requests

from .checks import (Finding, grade_for, SEV_HIGH, SEV_MEDIUM, SEV_LOW,
                     SEV_INFO, SEV_GOOD)
from .crawler import CrawlResult, PageData

# Category keys -> titles (report order).
CATEGORY_TITLES = {
    "A": "Security Headers",
    "B": "TLS / Certificate",
    "C": "Cookies",
    "D": "Exposed Sensitive Files",
    "E": "CORS Configuration",
    "F": "HTTP Methods",
    "G": "HTTPS Hygiene",
    "H": "Information Disclosure",
    "I": "security.txt / robots.txt",
    "J": "Secrets in JavaScript",
    "K": "DNS / Email Security",
}

_SEV_PENALTY = {SEV_HIGH: 12, SEV_MEDIUM: 6, SEV_LOW: 3, SEV_INFO: 1, SEV_GOOD: 0}


@dataclass
class SiteResult:
    base_url: str
    host: str = ""
    timestamp: str = ""
    pages: list = field(default_factory=list)
    categories: dict = field(default_factory=dict)     # key -> [Finding]
    tech: list = field(default_factory=list)
    score: int = 0
    grade: str = "F"
    counts: dict = field(default_factory=dict)
    stats: dict = field(default_factory=dict)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _score_findings(findings: list[Finding]) -> int:
    tw = sum(f.weight for f in findings)
    earned = sum(f.earned for f in findings)
    pen = sum(f.penalty for f in findings)
    base = (earned / tw * 100.0) if tw > 0 else 0.0
    return int(round(max(0.0, min(100.0, base - pen))))


def _is_html(ct: str) -> bool:
    ct = (ct or "").lower()
    return "text/html" in ct or "application/xhtml" in ct


# --------------------------------------------------------------------------- #
# A - aggregate per-page header findings
# --------------------------------------------------------------------------- #

def aggregate_headers(pages: list[PageData]) -> list[Finding]:
    html_pages = [p for p in pages if p.ok and _is_html(p.content_type)]
    group: dict[tuple, Finding] = {}
    for p in html_pages:
        for f in p.header_findings:
            if f.status not in ("fail", "warn"):
                continue
            key = (f.key, f.severity)
            if key not in group:
                group[key] = Finding(
                    key=f.key, title=f.title, status=f.status,
                    severity=f.severity, present=f.present, detail=f.detail,
                    remediation=f.remediation, example=f.example,
                    attack=f.attack, weight=0, earned=0)
            group[key].locations.append(p.final_url or p.url)
    out = list(group.values())
    for f in out:
        n = len(f.locations)
        f.title = f"{f.title}  ({n} page{'s' if n != 1 else ''})"
    return out


# --------------------------------------------------------------------------- #
# B - TLS / certificate
# --------------------------------------------------------------------------- #

def _tls_supports(host: str, port: int, version) -> bool:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
    except (ValueError, OSError):
        return False
    try:
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except Exception:
        return False


def check_tls(result: CrawlResult) -> list[Finding]:
    if result.scheme != "https":
        return [Finding(
            key="tls", title="TLS not in use", status="fail", severity=SEV_HIGH,
            present=False, detail="The base URL is not HTTPS.",
            attack="MITM: all traffic can be read/modified on the network.",
            remediation="Serve the site over HTTPS.", locations=[result.base_url])]

    host = result.host
    port = urlparse(result.base_url).port or 443
    findings: list[Finding] = []

    # Certificate validity + expiry.
    try:
        vctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=6) as sock:
            with vctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
        not_after = cert.get("notAfter")
        days = None
        if not_after:
            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
        if days is not None and days < 0:
            findings.append(Finding(
                key="cert-expiry", title="Certificate expired", status="fail",
                severity=SEV_HIGH, present=True, value=f"expired {-days} days ago",
                detail="The TLS certificate has expired.",
                attack="Users get security warnings; attackers can present their "
                       "own cert and MITM those who click through.",
                remediation="Renew the certificate.", locations=[host]))
        elif days is not None and days < 21:
            findings.append(Finding(
                key="cert-expiry", title="Certificate expiring soon",
                status="warn", severity=SEV_LOW, present=True,
                value=f"{days} days left",
                detail="The TLS certificate expires in under 3 weeks.",
                remediation="Renew/automate renewal.", locations=[host]))
        else:
            findings.append(Finding(
                key="cert", title="Certificate valid", status="pass",
                severity=SEV_GOOD, present=True,
                value=f"valid, {days} days left" if days is not None else "valid",
                detail="The certificate is trusted and not near expiry.",
                locations=[host]))
    except ssl.SSLCertVerificationError as exc:
        findings.append(Finding(
            key="cert", title="Certificate not trusted", status="fail",
            severity=SEV_HIGH, present=True, value=str(exc.verify_message or exc),
            detail="The certificate failed validation (untrusted, self-signed, "
                   "or hostname mismatch).",
            attack="MITM: users are trained to click through warnings, or an "
                   "attacker substitutes their own certificate.",
            remediation="Install a valid certificate from a trusted CA that "
                        "matches the hostname.", locations=[host]))
    except Exception as exc:
        findings.append(Finding(
            key="cert", title="TLS handshake failed", status="warn",
            severity=SEV_INFO, present=False, value=str(exc),
            detail="Could not complete a TLS handshake to read the certificate.",
            locations=[host]))

    # Legacy protocol support.
    legacy = []
    for label, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1),
                       ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        if _tls_supports(host, port, ver):
            legacy.append(label)
    if legacy:
        findings.append(Finding(
            key="tls-legacy", title="Legacy TLS versions enabled", status="fail",
            severity=SEV_MEDIUM, present=True, value=", ".join(legacy),
            detail=f"The server still negotiates {', '.join(legacy)}, which are "
                   "deprecated and have known weaknesses.",
            attack="Protocol downgrade: an attacker forces the weaker version and "
                   "attacks the cipher/record layer (e.g. BEAST/POODLE-class).",
            remediation="Disable TLS 1.0/1.1; allow only TLS 1.2+.",
            locations=[host]))
    else:
        findings.append(Finding(
            key="tls-modern", title="No legacy TLS", status="pass",
            severity=SEV_GOOD, present=True, value="TLS 1.2+ only",
            detail="TLS 1.0/1.1 are not negotiable.", locations=[host]))
    return findings


# --------------------------------------------------------------------------- #
# C - cookies across the site
# --------------------------------------------------------------------------- #

def check_cookies_site(pages: list[PageData]) -> list[Finding]:
    insecure, nohttp, noss = {}, {}, {}
    names = set()
    for p in pages:
        for c in p.cookies:
            names.add(c["name"])
            where = p.final_url or p.url
            if not c["secure"]:
                insecure.setdefault(c["name"], set()).add(where)
            if not c["httponly"]:
                nohttp.setdefault(c["name"], set()).add(where)
            if not c["samesite"]:
                noss.setdefault(c["name"], set()).add(where)
    if not names:
        return []
    issues = []
    if insecure:
        issues.append(f"missing Secure: {', '.join(sorted(insecure))}")
    if nohttp:
        issues.append(f"missing HttpOnly: {', '.join(sorted(nohttp))}")
    if noss:
        issues.append(f"missing SameSite: {', '.join(sorted(noss))}")
    if not issues:
        return [Finding(
            key="cookies", title=f"Cookie flags ({len(names)} cookie(s))",
            status="pass", severity=SEV_GOOD, present=True,
            detail="All observed cookies carry Secure, HttpOnly and SameSite.")]
    locs = set()
    for d in (insecure, nohttp, noss):
        for s in d.values():
            locs |= s
    return [Finding(
        key="cookies", title=f"Insecure cookie flags ({len(names)} cookie(s))",
        status="fail", severity=SEV_MEDIUM, present=True,
        detail="Cookie security flags are missing: " + "; ".join(issues) + ".",
        attack="Session hijacking + CSRF: no Secure allows network sniffing, no "
               "HttpOnly allows theft via XSS, no SameSite allows forged "
               "authenticated requests.",
        remediation="Set Secure, HttpOnly and SameSite on session/auth cookies.",
        example="Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax",
        locations=sorted(locs))]


# --------------------------------------------------------------------------- #
# D - exposed sensitive files (bounded active)
# --------------------------------------------------------------------------- #

def _v_git_head(b, ct): return b.strip().startswith("ref:") or \
    bool(re.fullmatch(r"[0-9a-f]{40}", b.strip()))
def _v_git_config(b, ct): return "[core]" in b
def _v_env(b, ct): return not _is_html(ct) and bool(re.search(r"(?m)^[A-Z][A-Z0-9_]*=", b))
def _v_svn(b, ct): return not _is_html(ct) and len(b) > 0
def _v_status(b, ct): return "Apache Server Status" in b
def _v_phpinfo(b, ct): return "phpinfo()" in b or "PHP Version" in b
def _v_sql(b, ct): return not _is_html(ct) and bool(
    re.search(r"(?i)(INSERT INTO|CREATE TABLE|DROP TABLE)", b))
def _v_bin(b, ct): return not _is_html(ct) and len(b) > 0

# path, validator, title, severity, attack
_EXPOSED = [
    ("/.git/HEAD", _v_git_head, "Git repository exposed", SEV_HIGH,
     "Source-code/secret disclosure: the full repo (and its history) can be "
     "downloaded and mined for credentials and logic flaws."),
    ("/.git/config", _v_git_config, "Git config exposed", SEV_HIGH,
     "Reveals remotes/credentials and confirms a downloadable .git directory."),
    ("/.env", _v_env, "Environment file (.env) exposed", SEV_HIGH,
     "Direct secret disclosure: DB passwords, API keys and app secrets, often "
     "leading to full compromise."),
    ("/.svn/entries", _v_svn, "SVN metadata exposed", SEV_MEDIUM,
     "Source-code disclosure via exposed Subversion metadata."),
    ("/server-status", _v_status, "Apache server-status exposed", SEV_MEDIUM,
     "Leaks live requests, client IPs and internal URLs for reconnaissance."),
    ("/phpinfo.php", _v_phpinfo, "phpinfo() exposed", SEV_HIGH,
     "Leaks full PHP/server config, paths and modules for targeted exploitation."),
    ("/backup.sql", _v_sql, "SQL dump exposed", SEV_HIGH,
     "Database dump disclosure: user data and password hashes."),
    ("/backup.zip", _v_bin, "Backup archive exposed", SEV_MEDIUM,
     "Source/backup disclosure via a downloadable archive."),
    ("/.DS_Store", _v_bin, ".DS_Store exposed", SEV_LOW,
     "Leaks directory/file names that aid further enumeration."),
]


def check_exposed_files(result: CrawlResult, sess: requests.Session,
                        timeout: float) -> list[Finding]:
    root = f"{result.scheme}://{result.host}"
    # Baseline: how does a non-existent path respond (catch-all detection)?
    base_status, base_len = 404, 0
    try:
        rnd = sess.get(urljoin(root + "/",
                       "zzz-404-probe-9a7f2c.html"), timeout=timeout)
        base_status, base_len = rnd.status_code, len(rnd.content)
    except requests.RequestException:
        pass
    catch_all = base_status == 200

    findings: list[Finding] = []
    for path, validator, title, sev, attack in _EXPOSED:
        url = urljoin(root, path)
        try:
            r = sess.get(url, timeout=timeout, allow_redirects=False)
        except requests.RequestException:
            continue
        if r.status_code != 200:
            continue
        body = r.text[:50_000]
        ct = r.headers.get("Content-Type", "")
        if not validator(body, ct):
            continue
        if catch_all and abs(len(r.content) - base_len) < 64:
            continue  # looks like the catch-all page, not a real file
        findings.append(Finding(
            key=f"exposed:{path}", title=title, status="fail", severity=sev,
            present=True, value=url, detail=f"{url} is reachable and returns "
            "content consistent with a real exposed file.",
            attack=attack,
            remediation=f"Block access to {path} at the web server/proxy and "
                        "remove it from the web root.", locations=[url]))
    if not findings:
        findings.append(Finding(
            key="exposed", title="No common sensitive files exposed",
            status="pass", severity=SEV_GOOD, present=False,
            detail="None of the checked well-known paths returned real content."))
    return findings


# --------------------------------------------------------------------------- #
# E - CORS
# --------------------------------------------------------------------------- #

def check_cors(result: CrawlResult, sess: requests.Session,
               timeout: float) -> list[Finding]:
    probe = "https://evil.example"
    try:
        r = sess.get(result.base_url, timeout=timeout,
                     headers={"Origin": probe})
    except requests.RequestException:
        return []
    acao = r.headers.get("Access-Control-Allow-Origin")
    acac = (r.headers.get("Access-Control-Allow-Credentials") or "").lower()
    if not acao:
        return [Finding(
            key="cors", title="No permissive CORS", status="pass",
            severity=SEV_GOOD, present=False,
            detail="No Access-Control-Allow-Origin reflected for a foreign origin.")]
    if acao == "*" and acac == "true":
        sev, title = SEV_HIGH, "CORS allows any origin with credentials"
    elif acao == probe:
        sev, title = (SEV_HIGH if acac == "true" else SEV_MEDIUM), \
            "CORS reflects arbitrary Origin"
    elif acao == "*":
        sev, title = SEV_LOW, "CORS allows any origin (*)"
    else:
        return [Finding(
            key="cors", title="CORS restricted", status="pass",
            severity=SEV_GOOD, present=True, value=f"ACAO: {acao}",
            detail="CORS does not reflect the foreign origin.")]
    return [Finding(
        key="cors", title=title, status="fail", severity=sev, present=True,
        value=f"ACAO: {acao}; ACAC: {acac or 'absent'}",
        detail="The server returns a permissive CORS policy for a foreign origin.",
        attack="Cross-origin data theft: a malicious site can read authenticated "
               "responses (user data, tokens) via the victim's browser.",
        remediation="Reflect only an allow-list of trusted origins and avoid "
                    "'*' together with Allow-Credentials.",
        locations=[result.base_url])]


# --------------------------------------------------------------------------- #
# F - HTTP methods
# --------------------------------------------------------------------------- #

def check_http_methods(result: CrawlResult, sess: requests.Session,
                       timeout: float) -> list[Finding]:
    try:
        r = sess.request("OPTIONS", result.base_url, timeout=timeout)
    except requests.RequestException:
        return []
    allow = r.headers.get("Allow") or r.headers.get("Access-Control-Allow-Methods")
    if not allow:
        return [Finding(
            key="methods", title="HTTP methods not advertised", status="pass",
            severity=SEV_GOOD, present=False,
            detail="The server did not advertise an Allow header via OPTIONS.")]
    methods = {m.strip().upper() for m in allow.split(",")}
    risky = methods & {"TRACE", "PUT", "DELETE", "CONNECT", "PATCH"}
    if not risky:
        return [Finding(
            key="methods", title="Safe HTTP methods", status="pass",
            severity=SEV_GOOD, present=True, value=allow,
            detail="No risky HTTP methods advertised.")]
    sev = SEV_MEDIUM if (risky & {"PUT", "DELETE", "CONNECT"}) else SEV_LOW
    attack = ("Cross-Site Tracing (XST) via TRACE can expose headers/cookies; "
              if "TRACE" in risky else "")
    attack += ("PUT/DELETE may allow uploading or removing files without auth."
               if (risky & {"PUT", "DELETE"}) else "")
    return [Finding(
        key="methods", title=f"Risky HTTP methods: {', '.join(sorted(risky))}",
        status="fail", severity=sev, present=True, value=allow,
        detail="The server advertises potentially dangerous HTTP methods.",
        attack=attack or "Expanded attack surface via non-standard methods.",
        remediation="Disable methods the application does not require (especially "
                    "TRACE, PUT, DELETE).", locations=[result.base_url])]


# --------------------------------------------------------------------------- #
# G - HTTPS hygiene
# --------------------------------------------------------------------------- #

def check_https_hygiene(result: CrawlResult, sess: requests.Session,
                        timeout: float) -> list[Finding]:
    findings: list[Finding] = []
    # http -> https redirect
    if result.scheme == "https":
        http_url = "http://" + result.host + "/"
        try:
            r = sess.get(http_url, timeout=timeout, allow_redirects=True)
            if r.url.startswith("https://"):
                findings.append(Finding(
                    key="redirect", title="HTTP redirects to HTTPS",
                    status="pass", severity=SEV_GOOD, present=True,
                    detail="Plain HTTP is redirected to HTTPS."))
            else:
                findings.append(Finding(
                    key="redirect", title="No HTTP->HTTPS redirect",
                    status="fail", severity=SEV_MEDIUM, present=False,
                    value=r.url, detail="The HTTP site does not redirect to HTTPS.",
                    attack="SSL-strip: users on HTTP stay on HTTP and their "
                           "session can be intercepted.",
                    remediation="301-redirect all HTTP traffic to HTTPS and set HSTS.",
                    locations=[http_url]))
        except requests.RequestException:
            pass

    # mixed content + insecure forms
    mixed, insecure_forms = set(), set()
    for p in result.pages:
        if not (p.ok and (p.final_url or p.url).startswith("https://")):
            continue
        for res in p.resources:
            if res.startswith("http://"):
                mixed.add(p.final_url or p.url)
                break
        for form in p.forms:
            if form.get("insecure"):
                insecure_forms.add(p.final_url or p.url)
    if mixed:
        findings.append(Finding(
            key="mixed", title=f"Mixed content ({len(mixed)} page(s))",
            status="fail", severity=SEV_LOW, present=True,
            detail="HTTPS pages load sub-resources over plain HTTP.",
            attack="Active MITM can tamper with the HTTP-loaded script/resource "
                   "and inject code into the secure page.",
            remediation="Load all sub-resources over HTTPS.",
            locations=sorted(mixed)))
    if insecure_forms:
        findings.append(Finding(
            key="insecure-form", title=f"Insecure form action ({len(insecure_forms)} page(s))",
            status="fail", severity=SEV_MEDIUM, present=True,
            detail="Forms submit to an http:// URL.",
            attack="Credential interception: data typed into the form is sent in "
                   "clear text and can be sniffed/modified.",
            remediation="Point every form action to an https:// URL.",
            locations=sorted(insecure_forms)))
    if not findings:
        findings.append(Finding(
            key="https", title="HTTPS hygiene OK", status="pass",
            severity=SEV_GOOD, present=True,
            detail="No mixed content or insecure form actions found."))
    return findings


# --------------------------------------------------------------------------- #
# H - information disclosure + tech fingerprint
# --------------------------------------------------------------------------- #

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_ERROR_SIGS = ("Traceback (most recent call last)", "Fatal error:",
               "Warning: ", "Stack trace:", "SQLSTATE", "Microsoft OLE DB",
               "Uncaught exception", "ORA-0")


def fingerprint(result: CrawlResult) -> list[str]:
    tech = set()
    for p in result.pages:
        hdrs = {k.lower(): v for k, v in p.headers}
        for h in ("server", "x-powered-by", "x-generator", "x-aspnet-version"):
            if hdrs.get(h):
                tech.add(f"{hdrs[h]}")
        for c in p.cookies:
            n = c["name"].lower()
            if n == "phpsessid":
                tech.add("PHP")
            elif n.startswith("asp.net") or n == "asp.net_sessionid":
                tech.add("ASP.NET")
            elif n == "jsessionid":
                tech.add("Java")
            elif n.startswith("wordpress") or n.startswith("wp-"):
                tech.add("WordPress")
        b = p.body or ""
        if "/wp-content/" in b or "/wp-includes/" in b:
            tech.add("WordPress")
        if "Drupal" in b or hdrs.get("x-drupal-cache"):
            tech.add("Drupal")
        m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)',
                      b, re.I)
        if m:
            tech.add(m.group(1).strip())
    return sorted(tech)


def check_info_disclosure(result: CrawlResult) -> list[Finding]:
    findings: list[Finding] = []
    listing, errors, emails = set(), set(), set()
    for p in result.pages:
        b = p.body or ""
        where = p.final_url or p.url
        if "<title>Index of /" in b or ">Index of /" in b:
            listing.add(where)
        if any(sig in b for sig in _ERROR_SIGS):
            errors.add(where)
        for e in _EMAIL_RE.findall(b):
            if not e.lower().endswith(("example.com", "sentry.io", "w3.org")):
                emails.add(e)
    if listing:
        findings.append(Finding(
            key="dirlist", title=f"Directory listing enabled ({len(listing)})",
            status="fail", severity=SEV_MEDIUM, present=True,
            detail="Directory indexes are served, exposing file names.",
            attack="Enumeration: attackers browse files/backups not meant to be "
                   "public and find further entry points.",
            remediation="Disable automatic directory indexing.",
            locations=sorted(listing)))
    if errors:
        findings.append(Finding(
            key="errors", title=f"Verbose error output ({len(errors)} page(s))",
            status="fail", severity=SEV_MEDIUM, present=True,
            detail="Pages leak stack traces / framework error details.",
            attack="Reconnaissance: internal paths, queries and versions help an "
                   "attacker craft targeted exploits (e.g. SQLi).",
            remediation="Disable debug mode and show generic error pages in prod.",
            locations=sorted(errors)))
    if emails:
        sample = ", ".join(sorted(emails)[:8])
        findings.append(Finding(
            key="emails", title=f"Email addresses exposed ({len(emails)})",
            status="warn", severity=SEV_LOW, present=True, value=sample,
            detail="Email addresses are published in page content.",
            attack="Phishing / credential-stuffing targets and spam.",
            remediation="Obfuscate or remove unnecessary addresses; use forms.",
            locations=[]))
    if not findings:
        findings.append(Finding(
            key="infodisc", title="No obvious information disclosure",
            status="pass", severity=SEV_GOOD, present=False,
            detail="No directory listings, verbose errors or email leaks found."))
    return findings


# --------------------------------------------------------------------------- #
# I - security.txt / robots.txt
# --------------------------------------------------------------------------- #

_ROBOTS_SENSITIVE = ("admin", "backup", "private", "secret", "config", "db",
                     "sql", "login", "wp-admin", "phpmyadmin", ".git")


def check_security_txt(result: CrawlResult, sess: requests.Session,
                       timeout: float) -> list[Finding]:
    root = f"{result.scheme}://{result.host}"
    found = False
    for path in ("/.well-known/security.txt", "/security.txt"):
        try:
            r = sess.get(urljoin(root, path), timeout=timeout)
            if r.ok and ("contact" in r.text.lower()):
                found = True
                break
        except requests.RequestException:
            pass
    findings = []
    if found:
        findings.append(Finding(
            key="securitytxt", title="security.txt present", status="pass",
            severity=SEV_GOOD, present=True,
            detail="A security.txt contact policy is published."))
    else:
        findings.append(Finding(
            key="securitytxt", title="No security.txt", status="fail",
            severity=SEV_INFO, present=False,
            detail="No /.well-known/security.txt found.",
            attack="Not a direct attack, but researchers have no clear channel "
                   "to report vulnerabilities, slowing disclosure.",
            remediation="Publish /.well-known/security.txt with a contact.",
            locations=[root]))

    sens = [d for d in result.robots_disallow
            if any(s in d.lower() for s in _ROBOTS_SENSITIVE)]
    if sens:
        findings.append(Finding(
            key="robots", title=f"Sensitive paths in robots.txt ({len(sens)})",
            status="warn", severity=SEV_LOW, present=True,
            value=", ".join(sens[:10]),
            detail="robots.txt Disallow entries point at sensitive areas.",
            attack="robots.txt is public: it hands attackers a map of admin/"
                   "backup/config paths to probe.",
            remediation="Protect sensitive paths with auth instead of relying on "
                        "robots.txt to hide them.", locations=[]))
    return findings


# --------------------------------------------------------------------------- #
# J - secrets in JavaScript (inline + external .js)
# --------------------------------------------------------------------------- #

# (name, compiled regex, severity, short note used in the attack line)
_SECRET_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), SEV_HIGH,
     "authenticate to the AWS account and reach its resources"),
    ("AWS Secret Access Key",
     re.compile(r"(?i)aws.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]"), SEV_HIGH,
     "combined with the key ID, gives full AWS API access"),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), SEV_HIGH,
     "call Google APIs billed to / scoped for the owner"),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), SEV_HIGH,
     "post/read messages and data in the Slack workspace"),
    ("Slack Webhook",
     re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+"), SEV_MEDIUM,
     "post messages into the workspace channel"),
    ("GitHub Token",
     re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36}\b|"
                r"\bgithub_pat_[0-9A-Za-z_]{80,}\b"), SEV_HIGH,
     "access the GitHub account/repositories"),
    ("Stripe Secret Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"), SEV_HIGH,
     "perform live Stripe API/payment operations"),
    ("Stripe Publishable Key", re.compile(r"\bpk_live_[0-9a-zA-Z]{24,}\b"),
     SEV_LOW, "is client-side by design, but confirms the live Stripe account"),
    ("Twilio API Key", re.compile(r"\bSK[a-f0-9]{32}\b"), SEV_HIGH,
     "use the Twilio account (send SMS/calls on the owner's bill)"),
    ("SendGrid API Key",
     re.compile(r"\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}\b"), SEV_HIGH,
     "send email as the owner via SendGrid"),
    ("Mailgun API Key", re.compile(r"\bkey-[0-9a-zA-Z]{32}\b"), SEV_HIGH,
     "send email via the Mailgun account"),
    ("Private Key",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
     SEV_HIGH, "impersonate the server/identity the key belongs to"),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
                       r"\.[A-Za-z0-9_-]{8,}\b"), SEV_MEDIUM,
     "may be a valid session/identity token that can be replayed"),
    ("Basic-auth credentials in URL",
     re.compile(r"https?://[^/\s:@\"']{1,64}:[^/\s:@\"']{1,64}@"), SEV_MEDIUM,
     "reuse the embedded username:password"),
    ("Generic API key / secret assignment",
     re.compile(r"(?i)(?:api[_-]?key|apikey|secret|access[_-]?token|auth[_-]?"
                r"token|client[_-]?secret|password|passwd)['\"]?\s*[:=]\s*"
                r"['\"]([0-9a-zA-Z\-_./+]{16,})['\"]"), SEV_MEDIUM,
     "reuse the hard-coded secret to access the related service"),
]

_PLACEHOLDERS = ("your", "example", "xxxx", "dummy", "placeholder", "changeme",
                 "sample", "redacted", "insert", "<", "{{", "yourkey",
                 "apikeyhere", "token_here", "replace")

_INLINE_JS = re.compile(r"<script\b(?![^>]*\bsrc=)[^>]*>(.*?)</script>",
                        re.I | re.S)


def _mask(s: str) -> str:
    s = s.strip()
    if len(s) <= 10:
        return s[:2] + "****"
    return s[:4] + "****" + s[-4:]


def _likely_placeholder(value: str) -> bool:
    lv = value.lower()
    if any(p in lv for p in _PLACEHOLDERS):
        return True
    if len(set(value)) <= 3:          # e.g. aaaaaaaa / 00000000
        return True
    return False


def _scan_text(text: str, where: str, hits: dict) -> None:
    for name, rx, sev, note in _SECRET_PATTERNS:
        for m in rx.finditer(text):
            raw = m.group(1) if m.groups() else m.group(0)
            if not raw:
                continue
            if name.startswith("Generic") and _likely_placeholder(raw):
                continue
            entry = hits.setdefault(name, {"sev": sev, "note": note,
                                           "samples": set(), "urls": set()})
            entry["samples"].add(_mask(raw))
            entry["urls"].add(where)


def _same_host(url: str, base_host: str) -> bool:
    h = (urlparse(url).hostname or "").lower()
    return h == base_host or h.endswith("." + base_host)


def check_js_secrets(result: CrawlResult, sess: requests.Session,
                     timeout: float, active: bool = True) -> list[Finding]:
    hits: dict = {}

    # Inline scripts (no extra requests needed).
    for p in result.pages:
        if not p.body:
            continue
        where = p.final_url or p.url
        for m in _INLINE_JS.finditer(p.body):
            _scan_text(m.group(1), where, hits)

    # External same-site .js files (bounded; counts as reading linked resources).
    if active:
        js_urls = []
        seen = set()
        for p in result.pages:
            for res in p.resources:
                base = res.split("?", 1)[0].split("#", 1)[0]
                if not base.lower().endswith(".js"):
                    continue
                if res in seen or not _same_host(res, result.host):
                    continue
                seen.add(res)
                js_urls.append(res)
        for url in js_urls[:60]:
            try:
                r = sess.get(url, timeout=timeout, stream=True)
                body = r.raw.read(1_500_000, decode_content=True)
                text = body.decode(r.encoding or "utf-8", "replace")
            except Exception:
                continue
            _scan_text(text, url, hits)

    if not hits:
        return [Finding(
            key="js-secrets", title="No secrets found in JavaScript",
            status="pass", severity=SEV_GOOD, present=False,
            detail="No API keys/tokens matched in inline or same-site JS.")]

    findings = []
    for name, e in hits.items():
        samples = sorted(e["samples"])
        shown = ", ".join(samples[:4])
        extra = f"  (+{len(samples) - 4} more)" if len(samples) > 4 else ""
        findings.append(Finding(
            key=f"js-secret:{name}", title=f"{name} exposed in JavaScript",
            status="fail", severity=e["sev"], present=True,
            value=f"{shown}{extra}",
            detail=f"A value matching a {name} pattern was found in site "
                   "JavaScript served to every visitor.",
            attack=f"Direct secret leak: anyone viewing the page can extract "
                   f"this value and {e['note']}.",
            remediation="Remove the secret from client-side code, rotate it "
                        "immediately, and keep secrets server-side only.",
            locations=sorted(e["urls"])))
    return findings


# --------------------------------------------------------------------------- #
# K - DNS / email security (SPF, DKIM, DMARC, DNSSEC, CAA, MX)
# --------------------------------------------------------------------------- #

_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "k2",
                   "dkim", "mail", "s1", "s2", "smtp", "mandrill", "mxvault",
                   "zoho", "pm", "fm1", "fm2", "fm3")


def _txt(resolver, name):
    """Return list of TXT strings, [] for no answer, None for NXDOMAIN/error."""
    import dns.resolver as dr
    try:
        ans = resolver.resolve(name, "TXT")
    except (dr.NoAnswer,):
        return []
    except (dr.NXDOMAIN, dr.NoNameservers, dr.LifetimeTimeout, Exception):
        return None
    out = []
    for rr in ans:
        try:
            out.append(b"".join(rr.strings).decode("utf-8", "replace"))
        except Exception:
            out.append(str(rr))
    return out


def _has_rr(resolver, name, rtype) -> bool:
    try:
        ans = resolver.resolve(name, rtype)
        return len(ans) > 0
    except Exception:
        return False


def check_dns_email(result: CrawlResult) -> list[Finding]:
    try:
        import dns.resolver  # noqa: F401
    except ImportError:
        return [Finding(
            key="dns", title="DNS checks skipped", status="info",
            severity=SEV_INFO, present=False,
            detail="dnspython is not installed; run `pip install dnspython` to "
                   "enable SPF/DKIM/DMARC/DNSSEC/CAA checks.")]

    import dns.resolver
    domain = result.host[4:] if result.host.startswith("www.") else result.host
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 6
    findings: list[Finding] = []

    # MX (context)
    try:
        mx = resolver.resolve(domain, "MX")
        mx_hosts = sorted(str(r.exchange).rstrip(".") for r in mx)
    except Exception:
        mx_hosts = []
    has_mail = bool(mx_hosts)

    # --- SPF ---
    txts = _txt(resolver, domain)
    spf = [t for t in (txts or []) if t.lower().startswith("v=spf1")]
    if not spf:
        findings.append(Finding(
            key="spf", title="No SPF record", status="fail", severity=SEV_MEDIUM,
            present=False, detail=f"No v=spf1 TXT record for {domain}.",
            attack="Email spoofing: anyone can send mail appearing to come from "
                   f"@{domain} (phishing, BEC).",
            remediation="Publish an SPF record listing authorised senders, ending "
                        "in -all.",
            example="v=spf1 include:_spf.google.com -all", locations=[domain]))
    else:
        rec = spf[0]
        low = rec.lower()
        if len(spf) > 1:
            findings.append(Finding(
                key="spf", title="Multiple SPF records", status="fail",
                severity=SEV_MEDIUM, present=True, value=" | ".join(spf),
                detail="More than one SPF record; RFC 7208 makes this PermError "
                       "and SPF is ignored.",
                attack="SPF is treated as invalid, so spoofing protection fails.",
                remediation="Keep exactly one SPF TXT record.", locations=[domain]))
        elif "+all" in low:
            findings.append(Finding(
                key="spf", title="SPF allows any sender (+all)", status="fail",
                severity=SEV_MEDIUM, present=True, value=rec,
                detail="The SPF record authorises any host to send.",
                attack="Email spoofing: the permissive policy lets attackers send "
                       f"as @{domain}.",
                remediation="End the SPF record with -all (fail) or ~all (softfail).",
                example="v=spf1 include:_spf.google.com -all", locations=[domain]))
        elif "-all" in low or "~all" in low:
            findings.append(Finding(
                key="spf", title="SPF present", status="pass", severity=SEV_GOOD,
                present=True, value=rec,
                detail="A restrictive SPF record is published.", locations=[domain]))
        else:
            # "?all" neutral, or no 'all' mechanism at all -> defaults to neutral.
            findings.append(Finding(
                key="spf", title="SPF has no enforcement (neutral)", status="warn",
                severity=SEV_LOW, present=True, value=rec,
                detail="The SPF record is neutral (?all or no 'all' mechanism), so "
                       "it does not tell receivers to reject unlisted senders.",
                attack="Receivers get no clear signal, so spoofed mail may pass.",
                remediation="End the SPF record with -all (fail) or ~all (softfail).",
                example="v=spf1 include:_spf.google.com -all", locations=[domain]))

    # --- DMARC ---
    dtxts = _txt(resolver, "_dmarc." + domain)
    dmarc = [t for t in (dtxts or []) if t.lower().startswith("v=dmarc1")]
    if not dmarc:
        findings.append(Finding(
            key="dmarc", title="No DMARC record", status="fail",
            severity=SEV_MEDIUM, present=False,
            detail=f"No v=DMARC1 TXT record at _dmarc.{domain}.",
            attack="Phishing: without DMARC, spoofed mail is not reported or "
                   "rejected, even with SPF/DKIM in place.",
            remediation="Publish a DMARC record; start with p=none to monitor, "
                        "then move to quarantine/reject.",
            example="v=DMARC1; p=reject; rua=mailto:dmarc@" + domain,
            locations=["_dmarc." + domain]))
    else:
        rec = dmarc[0]
        pol = ""
        for part in rec.split(";"):
            part = part.strip().lower()
            if part.startswith("p="):
                pol = part.split("=", 1)[1].strip()
        if pol in ("reject", "quarantine"):
            findings.append(Finding(
                key="dmarc", title=f"DMARC enforced (p={pol})", status="pass",
                severity=SEV_GOOD, present=True, value=rec,
                detail="DMARC is published with an enforcing policy.",
                locations=["_dmarc." + domain]))
        else:
            findings.append(Finding(
                key="dmarc", title="DMARC policy is p=none", status="warn",
                severity=SEV_LOW, present=True, value=rec,
                detail="DMARC exists but p=none only monitors; it does not block "
                       "spoofed mail.",
                attack="Phishing: spoofed messages are not quarantined/rejected.",
                remediation="Move to p=quarantine then p=reject after monitoring.",
                locations=["_dmarc." + domain]))

    # --- DKIM (best-effort selector probe) ---
    def _is_dkim(x: str) -> bool:
        xl = x.lower()
        if xl.startswith("v=spf1") or xl.startswith("v=dmarc1"):
            return False
        # Must look like a DKIM record, not just any "p=" (DMARC also has p=).
        if not ("v=dkim1" in xl or "k=rsa" in xl or "k=ed25519" in xl):
            return False
        # Require a non-empty public key (empty p= means a revoked/placeholder key).
        m = re.search(r"p=([a-z0-9+/=]*)", xl)
        return bool(m and m.group(1))

    found_sel = []
    for sel in _DKIM_SELECTORS:
        t = _txt(resolver, f"{sel}._domainkey.{domain}")
        if t and any(_is_dkim(x) for x in t):
            found_sel.append(sel)
    if found_sel:
        findings.append(Finding(
            key="dkim", title=f"DKIM found ({', '.join(found_sel)})",
            status="pass", severity=SEV_GOOD, present=True,
            detail="At least one DKIM selector is published.",
            locations=[f"{s}._domainkey.{domain}" for s in found_sel]))
    elif has_mail:
        findings.append(Finding(
            key="dkim", title="DKIM not confirmed", status="warn",
            severity=SEV_LOW, present=False,
            detail="No DKIM record found for common selectors (the real selector "
                   "may differ, so this is not conclusive).",
            attack="Without DKIM, receivers cannot verify message integrity/"
                   "authenticity, weakening anti-spoofing.",
            remediation="Enable DKIM signing and publish the selector's public key.",
            locations=[domain]))

    # --- DNSSEC ---
    if _has_rr(resolver, domain, "DNSKEY"):
        findings.append(Finding(
            key="dnssec", title="DNSSEC enabled", status="pass",
            severity=SEV_GOOD, present=True, detail="DNSKEY records are present.",
            locations=[domain]))
    else:
        findings.append(Finding(
            key="dnssec", title="No DNSSEC", status="warn", severity=SEV_LOW,
            present=False, detail="No DNSKEY records; DNS responses are unsigned.",
            attack="DNS spoofing / cache poisoning could redirect users to "
                   "attacker infrastructure.",
            remediation="Enable DNSSEC at the DNS provider/registrar.",
            locations=[domain]))

    # --- CAA ---
    if _has_rr(resolver, domain, "CAA"):
        findings.append(Finding(
            key="caa", title="CAA record present", status="pass",
            severity=SEV_GOOD, present=True,
            detail="CAA restricts which CAs may issue certificates.",
            locations=[domain]))
    else:
        findings.append(Finding(
            key="caa", title="No CAA record", status="warn", severity=SEV_INFO,
            present=False, detail="No CAA record restricting certificate issuance.",
            attack="Any CA could be induced to issue a certificate for the domain, "
                   "aiding MITM with a rogue-but-valid cert.",
            remediation="Publish a CAA record naming only your CA(s).",
            example=f'{domain}. CAA 0 issue "letsencrypt.org"', locations=[domain]))

    # MX note
    if not has_mail:
        findings.append(Finding(
            key="mx", title="No MX records", status="info", severity=SEV_INFO,
            present=False,
            detail=f"{domain} has no MX records (likely does not receive email). "
                   "SPF/DMARC are still recommended to stop spoofing of the domain.",
            locations=[domain]))
    return findings


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #

def build_site_result(result: CrawlResult, sess: requests.Session,
                      timeout: float = 10.0, active: bool = True) -> SiteResult:
    sr = SiteResult(base_url=result.base_url, host=result.host)
    sr.timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    sr.pages = result.pages

    cats: dict[str, list[Finding]] = {}
    cats["A"] = aggregate_headers(result.pages)
    cats["B"] = check_tls(result)
    cats["C"] = check_cookies_site(result.pages)
    cats["D"] = check_exposed_files(result, sess, timeout) if active else []
    cats["E"] = check_cors(result, sess, timeout) if active else []
    cats["F"] = check_http_methods(result, sess, timeout) if active else []
    cats["G"] = check_https_hygiene(result, sess, timeout)
    cats["H"] = check_info_disclosure(result)
    cats["I"] = check_security_txt(result, sess, timeout) if active else []
    cats["J"] = check_js_secrets(result, sess, timeout, active=active)
    cats["K"] = check_dns_email(result)
    sr.categories = cats
    sr.tech = fingerprint(result)

    # Scoring: average per-page header score minus site-finding penalties.
    html_pages = [p for p in result.pages
                  if p.ok and _is_html(p.content_type)]
    if html_pages:
        avg = sum(_score_findings(p.header_findings) for p in html_pages) \
            / len(html_pages)
    else:
        avg = 0.0
    penalty = 0.0
    counts = {SEV_HIGH: 0, SEV_MEDIUM: 0, SEV_LOW: 0, SEV_INFO: 0, SEV_GOOD: 0}
    for key, flist in cats.items():
        for f in flist:
            if f.status in ("fail", "warn"):
                counts[f.severity] = counts.get(f.severity, 0) + 1
                # Headers (A) already reflected in avg; don't double-penalise hard.
                w = 0.4 if key == "A" else 1.0
                penalty += _SEV_PENALTY.get(f.severity, 0) * w
            elif f.status == "pass":
                counts[SEV_GOOD] += 1
    sr.score = int(round(max(0.0, min(100.0, avg - penalty))))
    sr.grade = grade_for(sr.score)
    sr.counts = counts
    sr.stats = {
        "pages_crawled": len(result.pages),
        "ok_pages": sum(1 for p in result.pages if p.ok),
        "from_sitemap": len(result.sitemap_urls),
        "active": active,
    }
    return sr
