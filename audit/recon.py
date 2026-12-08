"""
Subdomain / DNS reconnaissance (standalone tool).

- Passive subdomain discovery via Certificate Transparency (crt.sh).
- Apex DNS records (A/AAAA/MX/NS/TXT/SOA/CAA) via the system resolver.
- Per-subdomain resolution (A/AAAA/CNAME) + liveness.
- Subdomain-takeover detection (dangling CNAME to a known service + optional
  HTTP fingerprint confirmation).

Reuses the shared Finding model and the cyberdeck HTML report.

Only crt.sh is contacted over HTTP (it receives just the domain name); DNS uses
your normal resolver. Use --no-crtsh to stay DNS-only. Scan only domains you are
authorised to test.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

import requests

from .checks import Finding, SEV_HIGH, SEV_MEDIUM, SEV_LOW, SEV_INFO, SEV_GOOD

_UA = "Mozilla/5.0 (SecurityHeaderAudit/1.0; +pentest)"

# CNAME suffix -> (service name, [HTTP fingerprints indicating an unclaimed target])
_TAKEOVER = {
    "github.io": ("GitHub Pages", ["There isn't a GitHub Pages site here"]),
    "herokuapp.com": ("Heroku", ["No such app", "herokucdn.com/error-pages/no-such-app"]),
    "s3.amazonaws.com": ("AWS S3", ["NoSuchBucket", "The specified bucket does not exist"]),
    "s3-website": ("AWS S3", ["NoSuchBucket", "The specified bucket does not exist"]),
    "cloudfront.net": ("CloudFront", ["Bad request", "ERROR: The request could not be satisfied"]),
    "azurewebsites.net": ("Azure App Service", ["404 Web Site not found"]),
    "cloudapp.net": ("Azure", ["404 Web Site not found"]),
    "trafficmanager.net": ("Azure Traffic Manager", ["404 Web Site not found"]),
    "pantheonsite.io": ("Pantheon", ["The gods are wise", "404 error unknown site"]),
    "wpengine.com": ("WP Engine", ["The site you were looking for couldn't be found"]),
    "zendesk.com": ("Zendesk", ["Help Center Closed"]),
    "surge.sh": ("Surge", ["project not found"]),
    "bitbucket.io": ("Bitbucket", ["Repository not found"]),
    "ghost.io": ("Ghost", ["The thing you were looking for is no longer here"]),
    "readme.io": ("Readme.io", ["Project doesnt exist"]),
    "fastly.net": ("Fastly", ["Fastly error: unknown domain"]),
    "netlify.app": ("Netlify", ["Not Found - Request ID"]),
}

_BRUTE_WORDS = [
    "www", "mail", "webmail", "smtp", "pop", "imap", "ftp", "ns1", "ns2",
    "dev", "test", "staging", "stage", "qa", "uat", "beta", "demo",
    "api", "api-dev", "admin", "portal", "dashboard", "app", "apps",
    "vpn", "remote", "secure", "sso", "auth", "login", "m", "mobile",
    "blog", "shop", "store", "cdn", "assets", "static", "img", "images",
    "git", "gitlab", "jenkins", "jira", "confluence", "wiki", "docs",
    "cpanel", "autodiscover", "autoconfig", "mx", "mx1", "email",
    "internal", "intranet", "corp", "db", "database", "backup", "old",
]


@dataclass
class SubdomainInfo:
    name: str
    addresses: list = field(default_factory=list)
    cname: str = ""
    status: str = "no-dns"            # live | no-dns
    sources: set = field(default_factory=set)
    takeover: str = ""                 # service name if potential takeover


@dataclass
class ReconResult:
    domain: str
    timestamp: str = ""
    records: dict = field(default_factory=dict)        # type -> [str]
    subdomains: list = field(default_factory=list)      # [SubdomainInfo]
    takeover_findings: list = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Discovery
# --------------------------------------------------------------------------- #

def _clean_name(n: str, domain: str, names: set) -> None:
    n = n.strip().lower().lstrip("*.")
    if n and n.endswith(domain) and "@" not in n and " " not in n:
        names.add(n)


def ct_subdomains(domain: str, timeout: float,
                  sess: requests.Session) -> tuple[set, list]:
    """Passive subdomain discovery from Certificate Transparency.

    Tries crt.sh first (often slow); falls back to certspotter. Returns the
    set of names plus a list of human-readable warnings for sources that failed.
    """
    names: set = set()
    errors: list = []

    # crt.sh
    try:
        r = sess.get(f"https://crt.sh/?q=%25.{domain}&output=json",
                     timeout=max(timeout, 30))
        if r.ok and r.text.strip():
            for row in r.json():
                for key in ("name_value", "common_name"):
                    for n in str(row.get(key) or "").splitlines():
                        _clean_name(n, domain, names)
        else:
            errors.append(f"crt.sh returned HTTP {r.status_code}")
    except Exception as exc:
        errors.append(f"crt.sh unavailable ({type(exc).__name__})")

    # certspotter fallback/supplement (faster, more reliable)
    if not names:
        try:
            r = sess.get(
                f"https://api.certspotter.com/v1/issuances?domain={domain}"
                "&include_subdomains=true&expand=dns_names",
                timeout=max(timeout, 20))
            if r.ok:
                for row in r.json():
                    for n in row.get("dns_names", []):
                        _clean_name(n, domain, names)
            elif r.status_code == 429:
                errors.append("certspotter rate-limited (HTTP 429)")
            else:
                errors.append(f"certspotter returned HTTP {r.status_code}")
        except Exception as exc:
            errors.append(f"certspotter unavailable ({type(exc).__name__})")

    return names, errors


def _resolver(timeout: float):
    import dns.resolver
    r = dns.resolver.Resolver()
    r.timeout = timeout
    r.lifetime = timeout + 2
    return r


def dns_records(resolver, domain: str) -> dict:
    out: dict = {}
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA"):
        try:
            ans = resolver.resolve(domain, rtype)
        except Exception:
            continue
        vals = []
        for rr in ans:
            if rtype == "TXT":
                try:
                    vals.append(b"".join(rr.strings).decode("utf-8", "replace"))
                except Exception:
                    vals.append(str(rr))
            else:
                vals.append(str(rr).rstrip("."))
        if vals:
            out[rtype] = sorted(vals)
    return out


def _resolve_sub(resolver, name: str) -> SubdomainInfo:
    info = SubdomainInfo(name=name)
    try:
        cn = resolver.resolve(name, "CNAME")
        info.cname = str(cn[0].target).rstrip(".")
    except Exception:
        pass
    for rtype in ("A", "AAAA"):
        try:
            ans = resolver.resolve(name, rtype)
            info.addresses.extend(str(r) for r in ans)
        except Exception:
            pass
    info.status = "live" if info.addresses else "no-dns"
    return info


# --------------------------------------------------------------------------- #
# Takeover
# --------------------------------------------------------------------------- #

def _check_takeover(info: SubdomainInfo, sess: requests.Session,
                    timeout: float, http_check: bool) -> Finding | None:
    if not info.cname:
        return None
    cn = info.cname.lower()
    service = None
    fingerprints: list = []
    for suffix, (svc, fps) in _TAKEOVER.items():
        if suffix in cn:
            service, fingerprints = svc, fps
            break
    if not service:
        return None

    dangling = not info.addresses          # CNAME present but nothing resolves
    confirmed = False
    evidence = ""
    if http_check:
        for scheme in ("https", "http"):
            try:
                r = sess.get(f"{scheme}://{info.name}", timeout=timeout,
                             allow_redirects=True)
                body = r.text[:20000]
                for fp in fingerprints:
                    if fp.lower() in body.lower():
                        confirmed = True
                        evidence = fp
                        break
                if confirmed:
                    break
            except requests.RequestException:
                continue

    if confirmed:
        info.takeover = service
        return Finding(
            key=f"takeover:{info.name}",
            title=f"Subdomain takeover — {info.name} ({service})",
            status="fail", severity=SEV_HIGH, present=True,
            value=f"CNAME -> {info.cname}; fingerprint: \"{evidence}\"",
            detail=f"{info.name} points to {service} via CNAME but the target "
                   "appears unclaimed (service returned an unassigned-resource "
                   "page).",
            attack="Subdomain takeover: an attacker registers the unclaimed "
                   f"{service} resource and serves content from {info.name} — "
                   "phishing on your domain, cookie theft, OAuth abuse.",
            remediation=f"Remove the dangling CNAME or re-claim the {service} "
                        "resource.", locations=[info.name])
    if dangling:
        info.takeover = service + " (possible)"
        return Finding(
            key=f"takeover:{info.name}",
            title=f"Possible subdomain takeover — {info.name} ({service})",
            status="warn", severity=SEV_MEDIUM, present=True,
            value=f"CNAME -> {info.cname}; does not resolve to an address",
            detail=f"{info.name} has a dangling CNAME to {service} that does not "
                   "resolve. It may be claimable by an attacker.",
            attack="Subdomain takeover: if the pointed-to resource is free, an "
                   f"attacker can claim it and control {info.name}.",
            remediation=f"Remove the CNAME or re-claim the {service} resource, "
                        "then verify.", locations=[info.name])
    return None


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #

def run_recon(domain: str, timeout: float = 8.0, verify: bool = True,
              use_crtsh: bool = True, brute: bool = False,
              http_takeover: bool = True, user_agent: str | None = None,
              progress=None) -> ReconResult:
    domain = domain.strip().lower().lstrip(".")
    if "://" in domain:
        from urllib.parse import urlparse
        domain = (urlparse(domain).hostname or domain)
    if domain.startswith("www."):
        domain = domain[4:]

    rr = ReconResult(domain=domain)
    rr.timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    try:
        import dns.resolver  # noqa: F401
    except ImportError:
        rr.errors.append("dnspython not installed — run `pip install dnspython`.")
        return rr

    sess = requests.Session()
    sess.verify = verify
    sess.headers.update({"User-Agent": user_agent or _UA})
    resolver = _resolver(timeout)

    rr.records = dns_records(resolver, domain)

    names: set = {domain}
    ct_found: set = set()
    if use_crtsh:
        if progress:
            progress("querying certificate transparency (crt.sh / certspotter)…")
        ct_found, ct_errors = ct_subdomains(domain, timeout, sess)
        names |= ct_found
        rr.errors.extend(ct_errors)
        if ct_errors and not ct_found:
            rr.errors.append("CT discovery found nothing — try --brute, or the "
                             "CT services may be slow/down right now.")
    brute_set: set = set()
    if brute:
        if progress:
            progress(f"brute-forcing {len(_BRUTE_WORDS)} common names…")
        brute_set = {f"{w}.{domain}" for w in _BRUTE_WORDS}
        names |= brute_set

    infos: list[SubdomainInfo] = []
    for i, name in enumerate(sorted(names), 1):
        if progress and i % 20 == 0:
            progress(f"resolving {i}/{len(names)}…")
        info = _resolve_sub(resolver, name)
        if name in ct_found:
            info.sources.add("crt.sh/CT")
        if name in brute_set:
            info.sources.add("brute")
        if name == domain:
            info.sources.add("apex")
        # Keep names that resolve, or that came from CT (historical interest).
        if info.status == "live" or "crt.sh/CT" in info.sources:
            infos.append(info)
            f = _check_takeover(info, sess, timeout, http_takeover)
            if f:
                rr.takeover_findings.append(f)

    infos.sort(key=lambda s: (s.status != "live", s.name))
    rr.subdomains = infos
    rr.stats = {
        "total": len(infos),
        "live": sum(1 for s in infos if s.status == "live"),
        "from_crtsh": sum(1 for s in infos if "crt.sh/CT" in s.sources),
        "takeovers": len(rr.takeover_findings),
        "crtsh": use_crtsh,
        "brute": brute,
    }
    return rr
