"""
Security header checks + scoring engine.

Each check inspects the HTTP response of a target and returns a Finding.
Findings carry a weight (how much the check can contribute to the 0-100
score) and either `earned` points (for positive checks) or a `penalty`
(for things that should NOT be present, e.g. info-disclosure headers).

The design is intentionally data-driven so the website scanner we build
later can reuse the same Finding model and HTML report.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #

SEV_HIGH = "High"
SEV_MEDIUM = "Medium"
SEV_LOW = "Low"
SEV_INFO = "Info"
SEV_GOOD = "Good"

SEVERITY_ORDER = {SEV_HIGH: 0, SEV_MEDIUM: 1, SEV_LOW: 2, SEV_INFO: 3, SEV_GOOD: 4}


@dataclass
class Finding:
    key: str                  # header / check key, e.g. "Content-Security-Policy"
    title: str                # human title
    status: str               # "pass" | "warn" | "fail" | "info"
    severity: str             # High | Medium | Low | Info | Good
    present: bool             # was the header observed on the response
    value: str = ""           # observed value (truncated for display elsewhere)
    detail: str = ""          # what it is / why it matters
    remediation: str = ""     # how to fix it
    example: str = ""         # example header to set
    attack: str = ""          # what kind of attack this weakness enables
    locations: list = field(default_factory=list)  # affected URLs (site mode)
    weight: float = 0.0       # max score contribution
    earned: float = 0.0       # points earned (<= weight)
    penalty: float = 0.0      # points deducted from the final score


@dataclass
class AuditResult:
    input_url: str
    final_url: str = ""
    scheme: str = ""
    status_code: int = 0
    ok: bool = False
    error: str = ""
    redirect_chain: list = field(default_factory=list)
    raw_headers: list = field(default_factory=list)   # list[(name, value)]
    findings: list = field(default_factory=list)       # list[Finding]
    score: int = 0
    grade: str = "F"
    counts: dict = field(default_factory=dict)         # severity -> count
    timestamp: str = ""


# --------------------------------------------------------------------------- #
# Fetch
# --------------------------------------------------------------------------- #

def fetch(url: str, timeout: float = 10.0, verify: bool = True,
          user_agent: str | None = None) -> AuditResult:
    """Fetch a URL and build a (not-yet-scored) AuditResult."""
    if "://" not in url:
        url = "https://" + url

    result = AuditResult(input_url=url)
    result.timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    headers = {"User-Agent": user_agent or (
        "Mozilla/5.0 (SecurityHeaderAudit/1.0; +pentest)"
    )}

    try:
        resp = requests.get(
            url, timeout=timeout, verify=verify, allow_redirects=True,
            headers=headers,
        )
    except requests.exceptions.SSLError as exc:
        result.error = f"TLS error: {exc}. Retry with -k/--insecure to ignore."
        return result
    except requests.exceptions.ConnectionError as exc:
        result.error = f"Connection failed: {exc}"
        return result
    except requests.exceptions.Timeout:
        result.error = f"Timed out after {timeout}s"
        return result
    except requests.exceptions.RequestException as exc:
        result.error = f"Request error: {exc}"
        return result

    result.ok = True
    result.status_code = resp.status_code
    result.final_url = resp.url
    result.scheme = urlparse(resp.url).scheme.lower()
    result.redirect_chain = [
        {"status": r.status_code, "url": r.url} for r in resp.history
    ]
    # Preserve header order / duplicates where possible.
    result.raw_headers = list(resp.headers.items())

    result.findings = run_checks(resp)
    _score(result)
    return result


# --------------------------------------------------------------------------- #
# Check helpers
# --------------------------------------------------------------------------- #

def _get(resp: requests.Response, name: str) -> str | None:
    return resp.headers.get(name)


def _truncate(value: str, n: int = 240) -> str:
    value = value.strip()
    return value if len(value) <= n else value[: n - 1] + "…"


# --------------------------------------------------------------------------- #
# Individual checks
# --------------------------------------------------------------------------- #

def check_https(resp: requests.Response) -> Finding:
    scheme = urlparse(resp.url).scheme.lower()
    if scheme == "https":
        return Finding(
            key="Transport", title="HTTPS / TLS", status="pass", severity=SEV_GOOD,
            present=True, value=resp.url,
            detail="The final response is served over HTTPS.",
            weight=10, earned=10,
        )
    return Finding(
        key="Transport", title="HTTPS / TLS", status="fail", severity=SEV_HIGH,
        present=False, value=resp.url,
        detail="The site is served over plain HTTP. All traffic, including "
               "session cookies and credentials, can be read and modified by "
               "any network attacker (MITM).",
        remediation="Serve the site exclusively over HTTPS and redirect all "
                    "HTTP traffic to HTTPS with a 301.",
        example="Redirect 301 http://site -> https://site, then add HSTS.",
        weight=10, earned=0,
    )


def check_csp(resp: requests.Response) -> Finding:
    v = _get(resp, "Content-Security-Policy")
    remediation = ("Define a strict policy. Avoid 'unsafe-inline' and "
                   "'unsafe-eval'; prefer nonces/hashes. Set a restrictive "
                   "default-src and an explicit frame-ancestors.")
    example = ("Content-Security-Policy: default-src 'self'; "
               "object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
    if not v:
        return Finding(
            key="Content-Security-Policy", title="Content-Security-Policy",
            status="fail", severity=SEV_HIGH, present=False,
            detail="No CSP is set. CSP is the primary defence-in-depth control "
                   "against XSS and data-injection by restricting which sources "
                   "scripts, styles and other resources may load from.",
            remediation=remediation, example=example, weight=20, earned=0,
        )

    lv = v.lower()
    issues = []
    earned = 20.0
    if "unsafe-inline" in lv:
        issues.append("allows 'unsafe-inline' (weakens XSS protection)")
        earned -= 7
    if "unsafe-eval" in lv:
        issues.append("allows 'unsafe-eval'")
        earned -= 4
    if "default-src" not in lv and "script-src" not in lv:
        issues.append("no default-src or script-src directive")
        earned -= 5
    # Wildcard source on a fetch directive.
    if " *" in (" " + lv) or lv.strip().endswith("*") or "src *" in lv:
        issues.append("uses a wildcard (*) source")
        earned -= 4
    if "frame-ancestors" not in lv:
        issues.append("no frame-ancestors (clickjacking relies on X-Frame-Options)")
        earned -= 2

    earned = max(earned, 0.0)
    if not issues:
        return Finding(
            key="Content-Security-Policy", title="Content-Security-Policy",
            status="pass", severity=SEV_GOOD, present=True, value=_truncate(v),
            detail="A Content-Security-Policy is present with no obvious weak "
                   "directives.",
            weight=20, earned=20,
        )
    return Finding(
        key="Content-Security-Policy", title="Content-Security-Policy",
        status="warn", severity=SEV_MEDIUM, present=True, value=_truncate(v),
        detail="CSP is present but has weaknesses: " + "; ".join(issues) + ".",
        remediation=remediation, example=example, weight=20, earned=earned,
    )


def check_hsts(resp: requests.Response) -> Finding:
    scheme = urlparse(resp.url).scheme.lower()
    v = _get(resp, "Strict-Transport-Security")
    example = "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload"
    if scheme != "https":
        return Finding(
            key="Strict-Transport-Security", title="HSTS",
            status="fail", severity=SEV_MEDIUM, present=bool(v),
            detail="HSTS is only effective over HTTPS; the site is not served "
                   "over HTTPS.",
            remediation="Move the site to HTTPS, then set HSTS.",
            example=example, weight=0, earned=0,
        )
    if not v:
        return Finding(
            key="Strict-Transport-Security", title="HSTS",
            status="fail", severity=SEV_MEDIUM, present=False,
            detail="No HTTP Strict-Transport-Security header. Browsers may be "
                   "downgraded to HTTP, enabling SSL-strip style attacks on the "
                   "first or subsequent visits.",
            remediation="Set HSTS with a long max-age (>= 6 months) once you are "
                        "confident all subdomains support HTTPS.",
            example=example, weight=15, earned=0,
        )

    lv = v.lower()
    earned = 15.0
    issues = []
    max_age = 0
    for part in lv.split(";"):
        part = part.strip()
        if part.startswith("max-age="):
            try:
                max_age = int(part.split("=", 1)[1])
            except ValueError:
                max_age = 0
    if max_age < 15768000:  # ~6 months
        issues.append(f"max-age is low ({max_age}s; recommend >= 15768000)")
        earned -= 6
    if "includesubdomains" not in lv:
        issues.append("missing includeSubDomains")
        earned -= 3
    earned = max(earned, 0.0)

    if not issues:
        return Finding(
            key="Strict-Transport-Security", title="HSTS",
            status="pass", severity=SEV_GOOD, present=True, value=_truncate(v),
            detail="HSTS is set with a strong max-age and includeSubDomains.",
            weight=15, earned=15,
        )
    return Finding(
        key="Strict-Transport-Security", title="HSTS",
        status="warn", severity=SEV_LOW, present=True, value=_truncate(v),
        detail="HSTS is present but could be stronger: " + "; ".join(issues) + ".",
        remediation="Increase max-age and add includeSubDomains (and preload when "
                    "all subdomains are HTTPS-ready).",
        example=example, weight=15, earned=earned,
    )


def check_xfo(resp: requests.Response) -> Finding:
    v = _get(resp, "X-Frame-Options")
    csp = (_get(resp, "Content-Security-Policy") or "").lower()
    has_fa = "frame-ancestors" in csp
    example = "X-Frame-Options: DENY"
    if has_fa:
        return Finding(
            key="X-Frame-Options", title="Clickjacking protection",
            status="pass", severity=SEV_GOOD, present=bool(v),
            value=v or "(via CSP frame-ancestors)",
            detail="Framing is controlled via CSP frame-ancestors, the modern "
                   "replacement for X-Frame-Options.",
            weight=12, earned=12,
        )
    if not v:
        return Finding(
            key="X-Frame-Options", title="Clickjacking protection",
            status="fail", severity=SEV_MEDIUM, present=False,
            detail="Neither X-Frame-Options nor CSP frame-ancestors is set. The "
                   "page can be embedded in a frame on an attacker site, enabling "
                   "clickjacking.",
            remediation="Set X-Frame-Options: DENY (or SAMEORIGIN) and/or a CSP "
                        "frame-ancestors directive.",
            example=example, weight=12, earned=0,
        )
    lv = v.lower().strip()
    if lv in ("deny", "sameorigin"):
        return Finding(
            key="X-Frame-Options", title="Clickjacking protection",
            status="pass", severity=SEV_GOOD, present=True, value=v,
            detail="X-Frame-Options restricts framing of the page.",
            weight=12, earned=12,
        )
    return Finding(
        key="X-Frame-Options", title="Clickjacking protection",
        status="warn", severity=SEV_LOW, present=True, value=v,
        detail=f"X-Frame-Options has an unusual/deprecated value ('{v}'). "
               "ALLOW-FROM is obsolete and ignored by modern browsers.",
        remediation="Use DENY or SAMEORIGIN, or move to CSP frame-ancestors.",
        example=example, weight=12, earned=6,
    )


def check_xcto(resp: requests.Response) -> Finding:
    v = _get(resp, "X-Content-Type-Options")
    example = "X-Content-Type-Options: nosniff"
    if v and v.strip().lower() == "nosniff":
        return Finding(
            key="X-Content-Type-Options", title="MIME sniffing protection",
            status="pass", severity=SEV_GOOD, present=True, value=v,
            detail="nosniff prevents browsers from MIME-sniffing responses away "
                   "from the declared Content-Type.",
            weight=10, earned=10,
        )
    return Finding(
        key="X-Content-Type-Options", title="MIME sniffing protection",
        status="fail", severity=SEV_LOW, present=bool(v), value=v or "",
        detail="X-Content-Type-Options: nosniff is not set. Browsers may MIME-"
               "sniff responses, which can turn benign uploads into executable "
               "content (e.g. a text file treated as script).",
        remediation="Set X-Content-Type-Options: nosniff on all responses.",
        example=example, weight=10, earned=0,
    )


def check_referrer(resp: requests.Response) -> Finding:
    v = _get(resp, "Referrer-Policy")
    example = "Referrer-Policy: strict-origin-when-cross-origin"
    strong = {
        "no-referrer", "strict-origin", "strict-origin-when-cross-origin",
        "same-origin", "no-referrer-when-downgrade",
    }
    if not v:
        return Finding(
            key="Referrer-Policy", title="Referrer-Policy",
            status="fail", severity=SEV_LOW, present=False,
            detail="No Referrer-Policy set. Full URLs (which may contain tokens "
                   "or IDs) can leak to third-party sites via the Referer header.",
            remediation="Set a privacy-preserving Referrer-Policy.",
            example=example, weight=8, earned=0,
        )
    lv = v.strip().lower()
    if lv in strong:
        return Finding(
            key="Referrer-Policy", title="Referrer-Policy",
            status="pass", severity=SEV_GOOD, present=True, value=v,
            detail="A privacy-preserving Referrer-Policy is set.",
            weight=8, earned=8,
        )
    if lv in ("unsafe-url", "no-referrer-when-downgrade"):
        return Finding(
            key="Referrer-Policy", title="Referrer-Policy",
            status="warn", severity=SEV_LOW, present=True, value=v,
            detail=f"Referrer-Policy '{v}' is weak and can leak full URLs.",
            remediation="Prefer strict-origin-when-cross-origin.",
            example=example, weight=8, earned=4,
        )
    return Finding(
        key="Referrer-Policy", title="Referrer-Policy",
        status="pass", severity=SEV_GOOD, present=True, value=v,
        detail="A Referrer-Policy is set.", weight=8, earned=7,
    )


def check_permissions_policy(resp: requests.Response) -> Finding:
    v = _get(resp, "Permissions-Policy") or _get(resp, "Feature-Policy")
    example = "Permissions-Policy: geolocation=(), camera=(), microphone=()"
    if v:
        return Finding(
            key="Permissions-Policy", title="Permissions-Policy",
            status="pass", severity=SEV_GOOD, present=True, value=_truncate(v),
            detail="Permissions-Policy limits access to powerful browser features.",
            weight=6, earned=6,
        )
    return Finding(
        key="Permissions-Policy", title="Permissions-Policy",
        status="fail", severity=SEV_LOW, present=False,
        detail="No Permissions-Policy set. Powerful features (camera, mic, "
               "geolocation, etc.) are not explicitly restricted.",
        remediation="Disable features the site does not use.",
        example=example, weight=6, earned=0,
    )


def _coop_coep_corp(resp, header, title, key, example, detail, weight):
    v = _get(resp, header)
    if v:
        return Finding(
            key=key, title=title, status="pass", severity=SEV_GOOD,
            present=True, value=v, detail=f"{title} is set.", weight=weight,
            earned=weight,
        )
    return Finding(
        key=key, title=title, status="fail", severity=SEV_INFO, present=False,
        detail=detail, remediation=f"Set {header} where applicable.",
        example=example, weight=weight, earned=0,
    )


def check_coop(resp):
    return _coop_coep_corp(
        resp, "Cross-Origin-Opener-Policy", "Cross-Origin-Opener-Policy",
        "Cross-Origin-Opener-Policy",
        "Cross-Origin-Opener-Policy: same-origin",
        "COOP isolates the browsing context from cross-origin windows, "
        "mitigating cross-window attacks (e.g. XS-Leaks).", 5)


def check_coep(resp):
    return _coop_coep_corp(
        resp, "Cross-Origin-Embedder-Policy", "Cross-Origin-Embedder-Policy",
        "Cross-Origin-Embedder-Policy",
        "Cross-Origin-Embedder-Policy: require-corp",
        "COEP is required (with COOP) for cross-origin isolation.", 4)


def check_corp(resp):
    return _coop_coep_corp(
        resp, "Cross-Origin-Resource-Policy", "Cross-Origin-Resource-Policy",
        "Cross-Origin-Resource-Policy",
        "Cross-Origin-Resource-Policy: same-origin",
        "CORP controls which origins may embed this resource.", 4)


def check_xss_protection(resp: requests.Response) -> Finding:
    """X-XSS-Protection is deprecated; value 1 can introduce vulnerabilities."""
    v = _get(resp, "X-XSS-Protection")
    if not v:
        return Finding(
            key="X-XSS-Protection", title="X-XSS-Protection (legacy)",
            status="pass", severity=SEV_GOOD, present=False,
            detail="The deprecated X-XSS-Protection header is absent, which is "
                   "the recommended state for modern browsers.",
            weight=0, earned=0,
        )
    lv = v.strip().lower()
    if lv.startswith("1"):
        return Finding(
            key="X-XSS-Protection", title="X-XSS-Protection (legacy)",
            status="warn", severity=SEV_LOW, present=True, value=v,
            detail="X-XSS-Protection is enabled. The legacy XSS auditor is "
                   "deprecated and has itself been a source of vulnerabilities.",
            remediation="Set 'X-XSS-Protection: 0' (or remove it) and rely on CSP.",
            example="X-XSS-Protection: 0", weight=0, earned=0, penalty=2,
        )
    return Finding(
        key="X-XSS-Protection", title="X-XSS-Protection (legacy)",
        status="pass", severity=SEV_GOOD, present=True, value=v,
        detail="X-XSS-Protection is explicitly disabled, which is recommended.",
        weight=0, earned=0,
    )


# Info-disclosure headers (penalties only).
_DISCLOSURE = {
    "Server": "Reveals the web server software/version, aiding targeted attacks.",
    "X-Powered-By": "Reveals the backend technology/version.",
    "X-AspNet-Version": "Reveals the ASP.NET framework version.",
    "X-AspNetMvc-Version": "Reveals the ASP.NET MVC version.",
    "X-Generator": "Reveals the generator/CMS.",
    "X-Drupal-Cache": "Reveals Drupal is in use.",
    "X-Runtime": "Can reveal backend timing / framework.",
}


def check_info_disclosure(resp: requests.Response) -> list[Finding]:
    findings = []
    for header, why in _DISCLOSURE.items():
        v = _get(resp, header)
        if not v:
            continue
        # A bare "Server: cloudflare" with no version is low value; still note it.
        has_version = any(ch.isdigit() for ch in v)
        penalty = 2 if has_version else 1
        findings.append(Finding(
            key=header, title=f"Info disclosure: {header}",
            status="fail", severity=SEV_LOW if has_version else SEV_INFO,
            present=True, value=v,
            detail=f"{why} Observed value: '{v}'.",
            remediation=f"Remove or obfuscate the {header} header at the server/"
                        "proxy level.",
            example=f"(unset {header})", weight=0, earned=0, penalty=penalty,
        ))
    return findings


def check_cookies(resp: requests.Response) -> list[Finding]:
    """Inspect Set-Cookie flags via the response cookie jar."""
    cookies = list(resp.cookies)
    if not cookies:
        return []  # not applicable -> no weight added

    findings = []
    total = len(cookies)
    insecure = []
    no_httponly = []
    no_samesite = []
    for c in cookies:
        rest = {k.lower(): v for k, v in (c._rest or {}).items()}
        if not c.secure:
            insecure.append(c.name)
        if "httponly" not in rest:
            no_httponly.append(c.name)
        if "samesite" not in rest:
            no_samesite.append(c.name)

    weight = 10.0
    earned = 10.0
    issues = []
    if insecure:
        issues.append(f"missing Secure: {', '.join(insecure[:6])}")
        earned -= 4
    if no_httponly:
        issues.append(f"missing HttpOnly: {', '.join(no_httponly[:6])}")
        earned -= 4
    if no_samesite:
        issues.append(f"missing SameSite: {', '.join(no_samesite[:6])}")
        earned -= 2
    earned = max(earned, 0.0)

    if not issues:
        findings.append(Finding(
            key="Set-Cookie", title=f"Cookie flags ({total} cookie(s))",
            status="pass", severity=SEV_GOOD, present=True,
            detail="All cookies set on this response carry Secure, HttpOnly and "
                   "SameSite flags.",
            weight=weight, earned=weight,
        ))
    else:
        findings.append(Finding(
            key="Set-Cookie", title=f"Cookie flags ({total} cookie(s))",
            status="fail", severity=SEV_MEDIUM, present=True,
            detail="Cookie security flags are missing: " + "; ".join(issues) + ".",
            remediation="Set Secure, HttpOnly and SameSite (Lax or Strict) on "
                        "session/auth cookies.",
            example="Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax",
            weight=weight, earned=earned,
        ))
    return findings


# --------------------------------------------------------------------------- #
# Orchestration + scoring
# --------------------------------------------------------------------------- #

_SINGLE_CHECKS = [
    check_https, check_csp, check_hsts, check_xfo, check_xcto, check_referrer,
    check_permissions_policy, check_coop, check_coep, check_corp,
    check_xss_protection,
]

_MULTI_CHECKS = [check_info_disclosure, check_cookies]


# What a real attacker can do with each weakness. Shown per finding so the
# report reads as a threat assessment, not just a checklist.
_ATTACKS = {
    "Transport":
        "Man-in-the-Middle / SSL-strip: an attacker on the same network "
        "(public Wi-Fi, rogue access point, ARP spoofing) reads and alters the "
        "traffic in real time, stealing session cookies and credentials.",
    "Content-Security-Policy": {
        "fail": "Cross-Site Scripting (XSS): an injected script runs with no "
                "restriction — session hijacking, credential and keystroke "
                "theft, page defacement, and silent requests as the victim.",
        "warn": "XSS policy bypass: 'unsafe-inline' lets injected inline "
                "scripts execute and wildcard sources let the attacker load "
                "script from their own host, defeating the CSP.",
    },
    "Strict-Transport-Security":
        "SSL-strip / protocol downgrade: the attacker forces the victim onto "
        "plain HTTP and intercepts the session before it upgrades to HTTPS.",
    "X-Frame-Options":
        "Clickjacking: the page is framed invisibly over attacker content so "
        "the victim's clicks land on hidden sensitive actions (change email, "
        "confirm a payment, grant access).",
    "X-Content-Type-Options":
        "MIME-sniffing → stored XSS: a file served as text or an image is "
        "reinterpreted by the browser as HTML/JavaScript and executed.",
    "Referrer-Policy":
        "Sensitive data leak: secret URL parameters (password-reset tokens, "
        "session IDs, internal paths) leak to third-party sites through the "
        "Referer header.",
    "Permissions-Policy":
        "Browser-feature abuse: a compromised or malicious embedded script can "
        "silently reach the camera, microphone or geolocation.",
    "Cross-Origin-Opener-Policy":
        "XS-Leaks / cross-window attacks: cross-origin windows keep a reference "
        "to this page and probe its state through side channels.",
    "Cross-Origin-Embedder-Policy":
        "Loss of cross-origin isolation, enabling Spectre-style side-channel "
        "reads of data in the page's process.",
    "Cross-Origin-Resource-Policy":
        "Side-channel resource inclusion: other origins embed this resource and "
        "infer its contents (Spectre / XS-Leaks).",
    "X-XSS-Protection":
        "The deprecated XSS auditor can be weaponised to selectively disable "
        "legitimate scripts or act as an information-leak oracle.",
    "Set-Cookie":
        "Session hijacking + CSRF: no Secure lets the cookie be sniffed on the "
        "network, no HttpOnly lets XSS steal it, and no SameSite lets another "
        "site forge authenticated requests on the victim's behalf.",
}

_RECON_ATTACK = (
    "Targeted exploitation via fingerprinting: the exposed software and version "
    "let an attacker look up and fire known CVEs / public exploits for that "
    "exact component."
)


def _attach_attacks(findings: list[Finding]) -> None:
    for f in findings:
        if f.status not in ("fail", "warn") or f.attack:
            continue
        spec = _ATTACKS.get(f.key)
        if spec is None:
            if f.key in _DISCLOSURE:
                f.attack = _RECON_ATTACK
            continue
        f.attack = spec.get(f.status, spec.get("fail", "")) \
            if isinstance(spec, dict) else spec


def run_checks(resp: requests.Response) -> list[Finding]:
    findings: list[Finding] = []
    for fn in _SINGLE_CHECKS:
        findings.append(fn(resp))
    for fn in _MULTI_CHECKS:
        findings.extend(fn(resp))
    _attach_attacks(findings)
    return findings


def grade_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    if score >= 50:
        return "E"
    return "F"


def _score(result: AuditResult) -> None:
    total_weight = sum(f.weight for f in result.findings)
    earned = sum(f.earned for f in result.findings)
    penalties = sum(f.penalty for f in result.findings)

    if total_weight <= 0:
        base = 0.0
    else:
        base = earned / total_weight * 100.0

    score = max(0.0, min(100.0, base - penalties))
    result.score = int(round(score))
    result.grade = grade_for(result.score)

    counts = {SEV_HIGH: 0, SEV_MEDIUM: 0, SEV_LOW: 0, SEV_INFO: 0, SEV_GOOD: 0}
    for f in result.findings:
        if f.status in ("fail", "warn"):
            counts[f.severity] = counts.get(f.severity, 0) + 1
        elif f.status == "pass":
            counts[SEV_GOOD] += 1
    result.counts = counts
