"""
Same-domain crawler for website mode.

Discovery: robots.txt + sitemap.xml  ->  BFS crawl within scope.
Politeness: scope lock to the base host (+ extra --scope hosts), optional
robots.txt respect, and a rate-limit delay between requests. The crawl is
sequential on purpose so we never hammer a target.

For every page we keep the response body (truncated), extracted links, forms
and external resources, cookie flags, and the per-page security-header
findings (reusing audit.checks), so the header family (A) comes for free.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, urldefrag
from urllib.robotparser import RobotFileParser
from xml.etree import ElementTree as ET

import requests

from . import checks

MAX_BODY = 300_000  # bytes of HTML kept per page for later inspection

_HTML_CT = ("text/html", "application/xhtml")


@dataclass
class PageData:
    url: str
    final_url: str = ""
    status: int = 0
    ok: bool = False
    error: str = ""
    content_type: str = ""
    headers: list = field(default_factory=list)       # [(k, v)]
    body: str = ""
    links: set = field(default_factory=set)
    forms: list = field(default_factory=list)          # [{action, method, insecure}]
    resources: list = field(default_factory=list)      # external/sub resource urls
    cookies: list = field(default_factory=list)        # [{name, secure, httponly, samesite}]
    header_findings: list = field(default_factory=list)


@dataclass
class CrawlResult:
    base_url: str
    host: str = ""
    scheme: str = ""
    pages: list = field(default_factory=list)          # [PageData]
    robots_txt: str = ""
    robots_disallow: list = field(default_factory=list)
    sitemap_urls: list = field(default_factory=list)
    seen: set = field(default_factory=set)


class _LinkParser(HTMLParser):
    """Pull <a href>, forms, and external resources from a page."""

    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.links: set = set()
        self.forms: list = []
        self.resources: list = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            href, _ = urldefrag(urljoin(self.base_url, a["href"].strip()))
            if href.startswith(("http://", "https://")):
                self.links.add(href)
        elif tag == "form":
            action = urljoin(self.base_url, (a.get("action") or "").strip())
            method = (a.get("method") or "get").lower()
            insecure = action.startswith("http://")
            self.forms.append({"action": action or self.base_url,
                               "method": method, "insecure": insecure})
        elif tag in ("script", "img", "iframe", "link", "source") and \
                (a.get("src") or a.get("href")):
            ref = a.get("src") or a.get("href")
            full = urljoin(self.base_url, ref.strip())
            self.resources.append(full)


def _same_scope(url: str, base_host: str, scope_hosts: set) -> bool:
    host = urlparse(url).hostname or ""
    host = host.lower()
    if host == base_host:
        return True
    if host.endswith("." + base_host):      # subdomain of base
        return True
    return host in scope_hosts


def _session(verify: bool, user_agent: str | None) -> requests.Session:
    s = requests.Session()
    s.verify = verify
    s.headers.update({"User-Agent": user_agent or
                      "Mozilla/5.0 (SecurityHeaderAudit/1.0; +pentest)"})
    return s


# --------------------------------------------------------------------------- #
# Discovery
# --------------------------------------------------------------------------- #

def _discover(base_url: str, sess: requests.Session, timeout: float,
              result: CrawlResult) -> list[str]:
    seeds: list[str] = [base_url]
    root = f"{result.scheme}://{result.host}"

    # robots.txt
    try:
        r = sess.get(urljoin(root + "/", "robots.txt"), timeout=timeout)
        if r.ok and "text" in r.headers.get("Content-Type", ""):
            result.robots_txt = r.text[:20_000]
            for line in result.robots_txt.splitlines():
                line = line.strip()
                if line.lower().startswith("disallow:"):
                    path = line.split(":", 1)[1].strip()
                    if path and path != "/":
                        result.robots_disallow.append(path)
                        seeds.append(urljoin(root, path))
                elif line.lower().startswith("sitemap:"):
                    seeds.extend(_read_sitemap(line.split(":", 1)[1].strip(),
                                               sess, timeout, result))
    except requests.RequestException:
        pass

    # sitemap.xml (default location)
    seeds.extend(_read_sitemap(urljoin(root + "/", "sitemap.xml"),
                               sess, timeout, result))
    return seeds


def _read_sitemap(url: str, sess: requests.Session, timeout: float,
                  result: CrawlResult, _depth: int = 0) -> list[str]:
    if _depth > 2:
        return []
    urls: list[str] = []
    try:
        r = sess.get(url.strip(), timeout=timeout)
        if not r.ok:
            return []
        root = ET.fromstring(r.content)
    except (requests.RequestException, ET.ParseError):
        return []
    ns = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
    for sm in root.findall(f"{ns}sitemap/{ns}loc"):   # sitemap index
        if sm.text:
            urls.extend(_read_sitemap(sm.text, sess, timeout, result, _depth + 1))
    for loc in root.findall(f"{ns}url/{ns}loc"):
        if loc.text:
            urls.append(loc.text.strip())
            result.sitemap_urls.append(loc.text.strip())
    return urls


# --------------------------------------------------------------------------- #
# Page fetch
# --------------------------------------------------------------------------- #

def fetch_page(url: str, sess: requests.Session, timeout: float,
               parse_links: bool = True) -> PageData:
    pd = PageData(url=url)
    try:
        r = sess.get(url, timeout=timeout, allow_redirects=True)
    except requests.RequestException as exc:
        pd.error = str(exc)
        return pd

    pd.ok = True
    pd.status = r.status_code
    pd.final_url = r.url
    pd.content_type = r.headers.get("Content-Type", "")
    pd.headers = list(r.headers.items())
    pd.header_findings = checks.run_checks(r)

    for c in r.cookies:
        rest = {k.lower(): v for k, v in (c._rest or {}).items()}
        pd.cookies.append({"name": c.name, "secure": bool(c.secure),
                           "httponly": "httponly" in rest,
                           "samesite": rest.get("samesite", "")})

    is_html = any(h in pd.content_type.lower() for h in _HTML_CT)
    if is_html:
        pd.body = r.text[:MAX_BODY]
        if parse_links:
            parser = _LinkParser(pd.final_url)
            try:
                parser.feed(pd.body)
            except Exception:
                pass
            pd.links = parser.links
            pd.forms = parser.forms
            pd.resources = parser.resources
    return pd


# --------------------------------------------------------------------------- #
# Crawl
# --------------------------------------------------------------------------- #

def crawl(base_url: str, depth: int = 2, max_pages: int = 100,
          rate_ms: int = 0, timeout: float = 10.0, verify: bool = True,
          user_agent: str | None = None, respect_robots: bool = False,
          scope_hosts: set | None = None,
          progress=None) -> tuple[CrawlResult, requests.Session]:
    if "://" not in base_url:
        base_url = "https://" + base_url
    parsed = urlparse(base_url)
    result = CrawlResult(base_url=base_url,
                         host=(parsed.hostname or "").lower(),
                         scheme=parsed.scheme or "https")
    scope_hosts = {h.lower() for h in (scope_hosts or set())}
    sess = _session(verify, user_agent)

    rp = None
    if respect_robots:
        rp = RobotFileParser()
        try:
            rp.set_url(f"{result.scheme}://{result.host}/robots.txt")
            rp.read()
        except Exception:
            rp = None

    seeds = _discover(base_url, sess, timeout, result)
    # BFS queue of (url, depth)
    queue: list[tuple[str, int]] = []
    for s in seeds:
        if _same_scope(s, result.host, scope_hosts):
            queue.append((s, 0))

    rate = max(0, rate_ms) / 1000.0
    while queue and len(result.pages) < max_pages:
        url, d = queue.pop(0)
        norm, _ = urldefrag(url)
        if norm in result.seen:
            continue
        result.seen.add(norm)
        if rp is not None and not rp.can_fetch("*", norm):
            continue
        if rate:
            time.sleep(rate)
        if progress:
            progress(len(result.pages) + 1, norm)
        pd = fetch_page(norm, sess, timeout, parse_links=(d < depth))
        result.pages.append(pd)
        if pd.ok and d < depth:
            for link in pd.links:
                nl, _ = urldefrag(link)
                if nl not in result.seen and _same_scope(nl, result.host,
                                                          scope_hosts):
                    queue.append((nl, d + 1))
    return result, sess
