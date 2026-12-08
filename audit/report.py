"""
Self-contained HTML report generator (single-response + website mode).

Theme: dark "cyberdeck" terminal — teal + cream + amber palette, CRT scanlines.
No external CSS/JS, so a report can be archived per-engagement or emailed.
"""

from __future__ import annotations

import html
from datetime import datetime, timezone

from .checks import (AuditResult, Finding, SEVERITY_ORDER, SEV_HIGH, SEV_MEDIUM,
                     SEV_LOW, SEV_INFO, SEV_GOOD)

_SEV_CLASS = {
    SEV_HIGH: "high", SEV_MEDIUM: "medium", SEV_LOW: "low",
    SEV_INFO: "info", SEV_GOOD: "good",
}
_STATUS_ICON = {"pass": "[+]", "warn": "[!]", "fail": "[-]", "info": "[i]"}

# Header keys shown in the website-mode matrix.
_MATRIX_KEYS = [
    ("Content-Security-Policy", "CSP"),
    ("Strict-Transport-Security", "HSTS"),
    ("X-Frame-Options", "XFO"),
    ("X-Content-Type-Options", "XCTO"),
    ("Referrer-Policy", "Ref"),
    ("Permissions-Policy", "PP"),
]


def esc(s) -> str:
    return html.escape(str(s if s is not None else ""))


def _grade_class(grade: str) -> str:
    return {"A": "good", "B": "good", "C": "low",
            "D": "medium", "E": "medium", "F": "high"}.get(grade, "high")


# --------------------------------------------------------------------------- #
# Shared theme CSS (palette: teal / cream / amber on dark)
# --------------------------------------------------------------------------- #

_THEME_CSS = """
  :root {
    --bg:#0e1513; --panel:#15201c; --panel2:#1b2822; --line:#2f4038;
    --teal:#64988a; --teal-dark:#4c6963; --cream:#edd5b1; --cream-dim:#c6b393;
    --yellow:#ecc773; --orange:#f7a647; --gold:#c29152;
    --text:#edd5b1; --muted:#8a9a90;
    --high:#f7a647; --medium:#ecc773; --low:#c29152; --info:#64988a; --good:#8fb98a;
  }
  * { box-sizing:border-box; }
  html,body { margin:0; background:var(--bg); color:var(--text);
    font-family:"SFMono-Regular",Consolas,"Liberation Mono",Menlo,monospace;
    font-size:14px; line-height:1.5; }
  body::before { content:""; position:fixed; inset:0; pointer-events:none; z-index:9999;
    background:repeating-linear-gradient(0deg, rgba(0,0,0,0) 0px,
      rgba(0,0,0,0) 2px, rgba(0,0,0,0.16) 3px, rgba(0,0,0,0) 4px);
    mix-blend-mode:multiply; }
  .wrap { max-width:980px; margin:0 auto; padding:24px 16px 64px; }
  a { color:var(--teal); }
  code { color:var(--orange); word-break:break-all; }

  header.top { border:1px solid var(--line); background:var(--panel);
    padding:18px 20px; border-radius:6px; box-shadow:0 0 26px rgba(100,152,138,.10); }
  .brand { color:var(--teal); text-shadow:0 0 10px rgba(100,152,138,.45);
    font-weight:700; letter-spacing:2px; font-size:18px; }
  .prompt { color:var(--orange); }
  .meta { color:var(--muted); margin-top:10px; font-size:12.5px; }
  .meta b { color:var(--cream); }

  section.target, section.cat { margin-top:22px; border:1px solid var(--line);
    background:var(--panel); border-radius:6px; overflow:hidden; }
  section.target.error { border-color:#6a4a24; }
  .t-head { padding:14px 18px; background:var(--panel2);
    border-bottom:1px solid var(--line); }
  .t-url { display:flex; gap:10px; align-items:baseline; flex-wrap:wrap; }
  .t-index { color:var(--orange); font-weight:700; }
  .t-link { color:var(--cream); word-break:break-all; font-weight:600;
    text-shadow:0 0 6px rgba(237,213,177,.18); }
  .t-code { color:var(--muted); font-size:12px; }
  .t-final { color:var(--muted); font-size:12px; margin-top:4px; }
  .t-error { color:var(--high); font-weight:700; }
  .t-errmsg { padding:14px 18px; color:var(--high); }

  .scoreboard { display:flex; gap:22px; align-items:center; padding:18px;
    flex-wrap:wrap; border-bottom:1px solid var(--line); }
  .score { min-width:180px; }
  .score-num { font-size:40px; font-weight:800; line-height:1;
    text-shadow:0 0 14px currentColor; }
  .score-max { font-size:16px; color:var(--muted); font-weight:400; }
  .score-grade { margin-top:4px; font-weight:700; letter-spacing:1px; }
  .score-bar { margin-top:8px; height:8px; background:#23302a; border-radius:4px;
    overflow:hidden; }
  .score-fill { height:100%; }
  .fill-good { background:var(--good); box-shadow:0 0 10px var(--good); }
  .fill-low { background:var(--low); box-shadow:0 0 10px var(--low); }
  .fill-medium { background:var(--medium); box-shadow:0 0 10px var(--medium); }
  .fill-high { background:var(--high); box-shadow:0 0 10px var(--high); }
  .grade-good { color:var(--good); } .grade-low { color:var(--low); }
  .grade-medium { color:var(--medium); } .grade-high { color:var(--high); }

  .chips { display:flex; gap:8px; flex-wrap:wrap; }
  .chip { border:1px solid var(--line); border-radius:4px; padding:4px 10px;
    font-size:12px; font-weight:600; }
  .chip-zero { opacity:.4; }
  .chip-high { color:var(--high); border-color:#6a4a24; }
  .chip-medium { color:var(--medium); }
  .chip-low { color:var(--low); }
  .chip-info { color:var(--info); }
  .chip-good { color:var(--good); border-color:#35543a; }
  .tech { display:flex; gap:8px; flex-wrap:wrap; padding:0 18px 16px; }
  .tech .t { border:1px solid var(--teal-dark); color:var(--teal);
    border-radius:4px; padding:3px 9px; font-size:12px; }
  .tech-label { color:var(--muted); font-size:12px; padding:0 18px 6px; }

  .redirects { padding:10px 18px; color:var(--muted); font-size:12px;
    border-bottom:1px solid var(--line); }
  .redirects .k { color:var(--gold); margin-right:8px; }

  table.findings { width:100%; border-collapse:collapse; }
  table.findings td { padding:12px 14px; border-bottom:1px solid var(--line);
    vertical-align:top; }
  .c-status { width:34px; font-weight:700; }
  .c-status.good { color:var(--good); } .c-status.high { color:var(--high); }
  .c-status.medium { color:var(--medium); } .c-status.low { color:var(--low); }
  .c-status.info { color:var(--info); }
  .c-sev { width:84px; }
  .sev { font-size:11px; font-weight:700; padding:2px 7px; border-radius:3px;
    border:1px solid currentColor; }
  .sev-high { color:var(--high); } .sev-medium { color:var(--medium); }
  .sev-low { color:var(--low); } .sev-info { color:var(--info); }
  .sev-good { color:var(--good); }
  .f-title { color:var(--cream); font-weight:700; }
  .f-detail { color:var(--text); margin-top:3px; }
  .kv { margin-top:6px; font-size:12.5px; }
  .kv .k { display:inline-block; min-width:72px; color:var(--gold);
    text-transform:uppercase; font-size:11px; letter-spacing:.5px;
    vertical-align:top; }
  .kv-attack { margin-top:8px; padding:7px 10px; border-left:3px solid var(--orange);
    background:rgba(247,166,71,.09); border-radius:0 3px 3px 0; }
  .kv-attack .k { color:var(--orange); }
  .kv-attack span:last-child { color:#f3c58f; }
  tr.row-good { background:rgba(143,185,138,.04); }
  tr.row-high { background:rgba(247,166,71,.06); }

  details.raw, details.locs { padding:12px 18px; }
  details.raw summary, details.locs summary { cursor:pointer;
    color:var(--gold); font-size:12px; }
  .raw-body, .locs-body { margin-top:10px; background:#0c1210;
    border:1px solid var(--line); border-radius:4px; padding:12px; font-size:12px;
    max-height:320px; overflow:auto; }
  .rh-k { color:var(--teal); } .rh-v { color:var(--muted); }
  .raw-line, .loc-line { padding:1px 0; word-break:break-all; }
  .t-ts { padding:0 18px 14px; color:var(--muted); font-size:11px; }
  footer { margin-top:30px; color:var(--muted); font-size:11px; text-align:center; }

  /* website mode */
  .cat-head { padding:12px 18px; background:var(--panel2);
    border-bottom:1px solid var(--line); display:flex; justify-content:space-between;
    align-items:center; gap:10px; }
  .cat-title { color:var(--teal); font-weight:700; letter-spacing:1px; }
  .cat-key { color:var(--orange); font-weight:700; margin-right:8px; }
  .cat-ok { padding:12px 18px; color:var(--good); font-size:13px; }
  .fblock { padding:14px 18px; border-bottom:1px solid var(--line); }
  .fblock:last-child { border-bottom:none; }
  .fblock-head { display:flex; gap:10px; align-items:baseline; flex-wrap:wrap; }
  .locs-body .loc-line { color:var(--cream-dim); }
  table.matrix { width:100%; border-collapse:collapse; font-size:12px; }
  table.matrix th, table.matrix td { padding:6px 8px; border:1px solid var(--line);
    text-align:center; }
  table.matrix th { background:var(--panel2); color:var(--teal); }
  table.matrix td.url { text-align:left; color:var(--cream-dim); max-width:360px;
    word-break:break-all; }
  .cell-ok { color:var(--good); } .cell-bad { color:var(--high); font-weight:700; }
  .cell-type { color:var(--orange); font-weight:700; width:70px; }

  /* --- v2 UI: gauge, toolbar, nav, copy, collapsible --- */
  .ring { --p:0; width:104px; height:104px; border-radius:50%; flex:none;
    background:conic-gradient(currentColor calc(var(--p)*1%), #23302a 0);
    display:grid; place-items:center; box-shadow:0 0 22px rgba(0,0,0,.4); }
  .ring-in { width:84px; height:84px; border-radius:50%; background:var(--panel);
    display:grid; place-items:center; text-align:center; }
  .ring-num { font-size:28px; font-weight:800; line-height:1; color:var(--cream);
    text-shadow:0 0 12px currentColor; }
  .ring-g { font-size:11px; letter-spacing:2px; margin-top:3px; }
  .score { display:flex; gap:16px; align-items:center; }
  .score-txt .score-grade { font-size:18px; }
  .score-txt .verdict { color:var(--muted); font-size:12px; margin-top:2px; }

  .toolbar { position:sticky; top:0; z-index:50; margin-top:16px;
    background:rgba(14,21,19,.92); backdrop-filter:blur(6px);
    border:1px solid var(--line); border-radius:6px; padding:10px 12px;
    display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
  .toolbar input[type=search] { flex:1 1 200px; min-width:0; background:#0c1210;
    color:var(--cream); border:1px solid var(--line); border-radius:4px;
    padding:7px 10px; font:inherit; font-size:13px; }
  .toolbar input[type=search]:focus { outline:none; border-color:var(--teal);
    box-shadow:0 0 0 2px rgba(100,152,138,.25); }
  .btn { background:transparent; color:var(--cream-dim); border:1px solid var(--line);
    border-radius:4px; padding:6px 10px; font:inherit; font-size:12px; cursor:pointer; }
  .btn:hover { border-color:var(--teal); color:var(--cream); }
  .btn.on { background:var(--panel2); }
  .btn.f-high.on { color:var(--high); border-color:var(--high); }
  .btn.f-medium.on { color:var(--medium); border-color:var(--medium); }
  .btn.f-low.on { color:var(--low); border-color:var(--low); }
  .btn.f-info.on { color:var(--info); border-color:var(--info); }
  .btn.f-good.on { color:var(--good); border-color:var(--good); }
  .btn:not(.on).sevbtn { opacity:.45; }
  .tb-count { color:var(--muted); font-size:12px; margin-left:auto; }
  .nav { display:flex; flex-wrap:wrap; gap:6px; margin-top:12px; }
  .nav a { text-decoration:none; font-size:12px; color:var(--cream-dim);
    border:1px solid var(--line); border-radius:4px; padding:4px 9px;
    background:var(--panel); }
  .nav a:hover { border-color:var(--teal); color:var(--cream); }
  .nav a .n { color:var(--high); font-weight:700; margin-left:6px; }
  .nav a .n.z { color:var(--good); }
  .f-hidden { display:none !important; }
  .no-match { padding:12px 18px; color:var(--muted); font-size:12px; display:none; }
  .cat-head, .t-head { cursor:pointer; user-select:none; }
  .cat-head::after, .t-head::after { content:"▾"; color:var(--muted); margin-left:8px; }
  section.collapsed > *:not(.cat-head):not(.t-head) { display:none; }
  section.collapsed .cat-head::after, section.collapsed .t-head::after { content:"▸"; }
  .t-head { display:flex; justify-content:space-between; align-items:flex-start; }
  .copy { margin-left:8px; font-size:10.5px; padding:1px 7px; vertical-align:middle; }
  .copy.ok { color:var(--good); border-color:var(--good); }
  .mwrap { overflow-x:auto; }
  section { scroll-margin-top:80px; }
  .top-btn { position:fixed; right:16px; bottom:16px; z-index:60; }
  @media (max-width:600px) {
    .c-sev { display:none; } .score-num { font-size:32px; }
    .tb-count { margin-left:0; width:100%; }
  }
  @media print {
    body::before, .toolbar, .nav, .top-btn, .copy { display:none !important; }
    section.collapsed > * { display:block !important; }
    html,body { background:#fff; color:#111; }
    section.target, section.cat, header.top { break-inside:avoid-page; }
  }
"""

# Inline JS: filtering, search, collapse, copy. No external deps.
_JS = """
(function(){
  var q=document.getElementById('q'), cnt=document.getElementById('cnt');
  var issuesOnly=document.getElementById('iss');
  var sevs={high:1,medium:1,low:1,info:1,good:1};
  function apply(){
    var term=(q.value||'').toLowerCase(), shown=0, total=0;
    document.querySelectorAll('.f-item').forEach(function(el){
      total++;
      var ok=sevs[el.dataset.sev] &&
        (!issuesOnly.classList.contains('on') || el.dataset.st==='fail' || el.dataset.st==='warn') &&
        (!term || el.textContent.toLowerCase().indexOf(term)>-1);
      el.classList.toggle('f-hidden',!ok); if(ok) shown++;
    });
    document.querySelectorAll('section').forEach(function(s){
      var items=s.querySelectorAll('.f-item'); if(!items.length) return;
      var vis=s.querySelectorAll('.f-item:not(.f-hidden)').length;
      var nm=s.querySelector('.no-match'); if(nm) nm.style.display=vis?'none':'block';
    });
    cnt.textContent=shown+' / '+total+' findings';
  }
  document.querySelectorAll('.sevbtn').forEach(function(b){
    b.addEventListener('click',function(){
      b.classList.toggle('on'); sevs[b.dataset.sev]=b.classList.contains('on'); apply();});
  });
  issuesOnly.addEventListener('click',function(){issuesOnly.classList.toggle('on');apply();});
  q.addEventListener('input',apply);
  document.addEventListener('keydown',function(e){
    if(e.key==='/' && document.activeElement!==q){e.preventDefault();q.focus();}
    if(e.key==='Escape'){q.value='';apply();q.blur();}
  });
  document.querySelectorAll('.cat-head, .t-head').forEach(function(h){
    h.addEventListener('click',function(e){
      if(e.target.closest('a,button')) return;
      h.parentElement.classList.toggle('collapsed');});
  });
  var allOpen=true;
  document.getElementById('tog').addEventListener('click',function(){
    allOpen=!allOpen;
    document.querySelectorAll('section.cat, section.target').forEach(function(s){
      s.classList.toggle('collapsed',!allOpen);});
    this.textContent=allOpen?'collapse all':'expand all';
  });
  document.querySelectorAll('.copy').forEach(function(b){
    b.addEventListener('click',function(){
      var t=b.previousElementSibling.textContent;
      var done=function(){b.textContent='copied';b.classList.add('ok');
        setTimeout(function(){b.textContent='copy';b.classList.remove('ok');},1200);};
      if(navigator.clipboard){navigator.clipboard.writeText(t).then(done,done);}
      else{var a=document.createElement('textarea');a.value=t;document.body.appendChild(a);
        a.select();try{document.execCommand('copy');}catch(_){}a.remove();done();}
    });
  });
  window.addEventListener('beforeprint',function(){
    document.querySelectorAll('details').forEach(function(d){d.open=true;});});
  apply();
})();
"""


def _toolbar(nav_links: str = "") -> str:
    sev_btns = "".join(
        f'<button class="btn sevbtn f-{s} on" data-sev="{s}">{s}</button>'
        for s in ("high", "medium", "low", "info", "good"))
    nav = f'<nav class="nav">{nav_links}</nav>' if nav_links else ""
    return f"""
  {nav}
  <div class="toolbar">
    <input id="q" type="search" placeholder="filter findings…  ( / )"
           aria-label="Filter findings">
    {sev_btns}
    <button class="btn" id="iss">issues only</button>
    <button class="btn" id="tog">collapse all</button>
    <span class="tb-count" id="cnt"></span>
  </div>"""


def _page(title: str, meta: str, body: str, footer: str, nav_links: str = "",
          toolbar: bool = True) -> str:
    tb = _toolbar(nav_links) if toolbar else (
        f'<nav class="nav">{nav_links}</nav>' if nav_links else "")
    js = f"<script>{_JS}</script>" if toolbar else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<style>{_THEME_CSS}</style></head>
<body><div class="wrap" id="top">
  <header class="top">
    <div class="brand"><span class="prompt">&gt;_</span> {esc(title)}</div>
    <div class="meta">{meta}</div>
  </header>
  {tb}
  {body}
  <footer>{footer}</footer>
</div>
<a class="btn top-btn" href="#top" aria-label="Back to top">↑ top</a>
{js}</body></html>"""


_VERDICT = {"A": "strong posture", "B": "good, minor gaps", "C": "needs work",
            "D": "weak", "E": "poor", "F": "critical gaps"}


def _score_block(score: int, grade: str) -> str:
    gcls = _grade_class(grade)
    return f"""
        <div class="score">
          <div class="ring grade-{gcls}" style="--p:{int(score)}">
            <div class="ring-in"><div>
              <div class="ring-num">{int(score)}</div>
              <div class="ring-g">/100</div></div></div></div>
          <div class="score-txt">
            <div class="score-grade grade-{gcls}">GRADE {esc(grade)}</div>
            <div class="verdict">{esc(_VERDICT.get(grade, ""))}</div>
          </div>
        </div>"""


def _code_kv(k: str, v) -> str:
    return (f'<div class="kv"><span class="k">{k}</span><code>{esc(v)}</code>'
            f'<button class="btn copy" type="button">copy</button></div>')


# --------------------------------------------------------------------------- #
# Single-response report (header-audit)
# --------------------------------------------------------------------------- #

def _finding_row(f: Finding) -> str:
    sev = _SEV_CLASS.get(f.severity, "info")
    icon = _STATUS_ICON.get(f.status, "[?]")
    attack = (f'<div class="kv kv-attack"><span class="k">attack</span>'
              f'<span>{esc(f.attack)}</span></div>' if f.attack else "")
    value = (f'<div class="kv"><span class="k">observed</span>'
             f'<code>{esc(f.value)}</code></div>' if f.value else "")
    remediation = (f'<div class="kv"><span class="k">fix</span>'
                   f'<span>{esc(f.remediation)}</span></div>'
                   if f.remediation else "")
    example = _code_kv("example", f.example) if f.example else ""
    return f"""
      <tr class="row-{sev} f-item" data-sev="{sev}" data-st="{esc(f.status)}">
        <td class="c-status {sev}">{esc(icon)}</td>
        <td class="c-sev"><span class="sev sev-{sev}">{esc(f.severity)}</span></td>
        <td class="c-body">
          <div class="f-title">{esc(f.title)}</div>
          <div class="f-detail">{esc(f.detail)}</div>
          {attack}{value}{remediation}{example}
        </td>
      </tr>"""


def _chip(label: str, n: int, cls: str) -> str:
    dim = "" if n else " chip-zero"
    return f'<span class="chip chip-{cls}{dim}">{esc(label)}: {n}</span>'


def _target_section(r: AuditResult, idx: int) -> str:
    if not r.ok:
        return f"""
    <section class="target error">
      <div class="t-head"><div class="t-url">
        <span class="t-index">#{idx:02d}</span>
        <span class="t-link">{esc(r.input_url)}</span></div>
        <div class="t-error">SCAN FAILED</div></div>
      <div class="t-errmsg">{esc(r.error)}</div>
    </section>"""

    findings = sorted(r.findings, key=lambda f: (
        SEVERITY_ORDER.get(f.severity, 9),
        0 if f.status in ("fail", "warn") else 1))
    rows = "".join(_finding_row(f) for f in findings)

    redirect_html = ""
    if r.redirect_chain:
        hops = " &rarr; ".join(f'{esc(h["status"])} {esc(h["url"])}'
                               for h in r.redirect_chain)
        redirect_html = (f'<div class="redirects"><span class="k">redirects</span>'
                         f'<code>{hops} &rarr; {esc(r.final_url)}</code></div>')

    raw = "".join(
        f'<div class="raw-line"><span class="rh-k">{esc(k)}:</span> '
        f'<span class="rh-v">{esc(v)}</span></div>' for k, v in r.raw_headers)

    final_line = (f'<div class="t-final">final: {esc(r.final_url)}</div>'
                  if r.final_url and r.final_url != r.input_url else "")

    return f"""
    <section class="target" id="t{idx}">
      <div class="t-head"><div>
        <div class="t-url"><span class="t-index">#{idx:02d}</span>
          <span class="t-link">{esc(r.input_url)}</span>
          <span class="t-code">HTTP {esc(r.status_code)}</span></div>
        {final_line}
      </div></div>
      <div class="scoreboard">
        {_score_block(r.score, r.grade)}
        <div class="chips">
          {_chip("High", r.counts.get(SEV_HIGH, 0), "high")}
          {_chip("Medium", r.counts.get(SEV_MEDIUM, 0), "medium")}
          {_chip("Low", r.counts.get(SEV_LOW, 0), "low")}
          {_chip("Info", r.counts.get(SEV_INFO, 0), "info")}
          {_chip("Passed", r.counts.get(SEV_GOOD, 0), "good")}
        </div>
      </div>
      {redirect_html}
      <table class="findings"><tbody>{rows}</tbody></table>
      <div class="no-match">[i] no findings match the current filter.</div>
      <details class="raw"><summary>raw response headers ({len(r.raw_headers)})</summary>
        <div class="raw-body">{raw}</div></details>
      <div class="t-ts">scanned {esc(r.timestamp)}</div>
    </section>"""


def build_html(results: list[AuditResult], title: str = "Security Header Audit") -> str:
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    ok_results = [r for r in results if r.ok]
    avg = int(round(sum(r.score for r in ok_results) / len(ok_results))) \
        if ok_results else 0
    sections = "".join(_target_section(r, i + 1) for i, r in enumerate(results))
    nav = ""
    if len(results) > 1:
        for i, r in enumerate(results):
            label = esc(r.input_url.split("//")[-1][:40])
            tail = (f'<span class="n">{esc(r.grade)}</span>' if r.ok
                    else '<span class="n">ERR</span>')
            nav += f'<a href="#t{i + 1}">#{i + 1:02d} {label}{tail}</a>'
    meta = (f"generated <b>{esc(generated)}</b> &nbsp;|&nbsp; targets "
            f"<b>{len(results)}</b> &nbsp;|&nbsp; scanned <b>{len(ok_results)}</b>"
            f" &nbsp;|&nbsp; avg score <b>{avg}/100</b>")
    return _page(title, meta, sections,
                 "Security Header Audit &middot; defensive reconnaissance &middot; "
                 "scores are heuristic guidance, not a compliance certification.",
                 nav_links=nav)


# --------------------------------------------------------------------------- #
# Website-mode report
# --------------------------------------------------------------------------- #

def _locations_block(f: Finding) -> str:
    if not f.locations:
        return ""
    n = len(f.locations)
    lines = "".join(f'<div class="loc-line">{esc(u)}</div>' for u in f.locations[:200])
    return (f'<details class="locs"><summary>affected URLs ({n})</summary>'
            f'<div class="locs-body">{lines}</div></details>')


def _site_finding_block(f: Finding) -> str:
    sev = _SEV_CLASS.get(f.severity, "info")
    icon = _STATUS_ICON.get(f.status, "[?]")
    def kv(k, v, code=False):
        if not v:
            return ""
        inner = f"<code>{esc(v)}</code>" if code else f"<span>{esc(v)}</span>"
        return f'<div class="kv"><span class="k">{k}</span>{inner}</div>'
    attack = (f'<div class="kv kv-attack"><span class="k">attack</span>'
              f'<span>{esc(f.attack)}</span></div>' if f.attack else "")
    return f"""
      <div class="fblock f-item" data-sev="{sev}" data-st="{esc(f.status)}">
        <div class="fblock-head">
          <span class="c-status {sev}">{esc(icon)}</span>
          <span class="sev sev-{sev}">{esc(f.severity)}</span>
          <span class="f-title">{esc(f.title)}</span>
        </div>
        <div class="f-detail">{esc(f.detail)}</div>
        {attack}{kv("observed", f.value, True)}{kv("fix", f.remediation)}
        {_code_kv("example", f.example) if f.example else ""}{_locations_block(f)}
      </div>"""


def _matrix(pages) -> str:
    html_pages = [p for p in pages if p.ok and
                  ("text/html" in (p.content_type or "").lower())][:40]
    if not html_pages:
        return ""
    head = "".join(f"<th>{esc(short)}</th>" for _, short in _MATRIX_KEYS)
    rows = ""
    for p in html_pages:
        status = {f.key: f.status for f in p.header_findings}
        cells = ""
        for key, _ in _MATRIX_KEYS:
            st = status.get(key, "fail")
            if st == "pass":
                cells += '<td class="cell-ok">&#10003;</td>'
            else:
                cells += '<td class="cell-bad">&#10007;</td>'
        rows += f'<tr><td class="url">{esc(p.final_url or p.url)}</td>{cells}</tr>'
    return (f'<div class="mwrap" style="padding:14px 18px"><table class="matrix">'
            f'<thead><tr><th class="url">URL</th>{head}'
            f'</tr></thead><tbody>{rows}</tbody></table></div>')


def _category_section(key: str, title: str, findings: list,
                      extra_top: str = "") -> str:
    issues = [f for f in findings if f.status in ("fail", "warn")]
    passes = [f for f in findings if f.status == "pass"]
    if issues:
        body = "".join(_site_finding_block(f) for f in sorted(
            issues, key=lambda f: SEVERITY_ORDER.get(f.severity, 9)))
    elif key == "A":
        body = '<div class="cat-ok">[+] No header issues across crawled pages.</div>'
    elif passes:
        body = f'<div class="cat-ok">[+] {esc(passes[0].detail)}</div>'
    else:
        body = '<div class="cat-ok">[i] not checked.</div>'
    n = len(issues)
    badge = (f'<span class="sev sev-high">{n} issue{"s" if n != 1 else ""}</span>'
             if n else '<span class="sev sev-good">OK</span>')
    nomatch = ('<div class="no-match">[i] no findings match the current filter.</div>'
               if issues else "")
    return f"""
    <section class="cat" id="cat-{esc(key)}">
      <div class="cat-head">
        <span><span class="cat-key">{esc(key)}</span>
          <span class="cat-title">{esc(title)}</span></span>
        {badge}
      </div>
      {extra_top}{body}{nomatch}
    </section>"""


def build_site_html(sr, title: str = "Website Security Audit") -> str:
    from .site_checks import CATEGORY_TITLES
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    tech_html = ""
    if sr.tech:
        chips = "".join(f'<span class="t">{esc(t)}</span>' for t in sr.tech)
        tech_html = (f'<div class="tech-label">detected technology</div>'
                     f'<div class="tech">{chips}</div>')

    summary = f"""
    <section class="target">
      <div class="t-head"><div class="t-url">
        <span class="t-index">&#9608;</span>
        <span class="t-link">{esc(sr.base_url)}</span>
        <span class="t-code">{sr.stats.get('pages_crawled', 0)} pages crawled</span>
      </div></div>
      <div class="scoreboard">
        {_score_block(sr.score, sr.grade)}
        <div class="chips">
          {_chip("High", sr.counts.get(SEV_HIGH, 0), "high")}
          {_chip("Medium", sr.counts.get(SEV_MEDIUM, 0), "medium")}
          {_chip("Low", sr.counts.get(SEV_LOW, 0), "low")}
          {_chip("Info", sr.counts.get(SEV_INFO, 0), "info")}
          {_chip("Passed", sr.counts.get(SEV_GOOD, 0), "good")}
        </div>
      </div>
      {tech_html}
    </section>"""

    # Category A gets the per-page matrix prepended to its section.
    sections, nav = [], ""
    for key, ctitle in CATEGORY_TITLES.items():
        findings = sr.categories.get(key, [])
        extra = _matrix(sr.pages) if key == "A" else ""
        sections.append(_category_section(key, ctitle, findings, extra_top=extra))
        n = sum(1 for f in findings if f.status in ("fail", "warn"))
        nav += (f'<a href="#cat-{esc(key)}">{esc(key)} &middot; {esc(ctitle)}'
                f'<span class="n{"" if n else " z"}">{n if n else "OK"}</span></a>')

    active = "active probing ON" if sr.stats.get("active") else "passive only"
    meta = (f"generated <b>{esc(generated)}</b> &nbsp;|&nbsp; host <b>{esc(sr.host)}</b>"
            f" &nbsp;|&nbsp; pages <b>{sr.stats.get('pages_crawled', 0)}</b>"
            f" &nbsp;|&nbsp; from sitemap <b>{sr.stats.get('from_sitemap', 0)}</b>"
            f" &nbsp;|&nbsp; mode <b>{active}</b>")
    return _page(title, meta, summary + "".join(sections),
                 "Website Security Audit &middot; bounded passive/active reconnaissance"
                 " &middot; scan only systems you are authorised to test.",
                 nav_links=nav)


# --------------------------------------------------------------------------- #
# Subdomain / DNS recon report
# --------------------------------------------------------------------------- #

def build_recon_html(rr, title: str = "Subdomain / DNS Recon") -> str:
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    st = rr.stats

    # Apex DNS records table
    rec_rows = ""
    for rtype in ("A", "AAAA", "MX", "NS", "SOA", "CAA", "TXT"):
        for v in rr.records.get(rtype, []):
            rec_rows += (f'<tr><td class="cell-type">{esc(rtype)}</td>'
                         f'<td class="url">{esc(v)}</td></tr>')
    records_tbl = (f'<table class="matrix"><thead><tr><th>TYPE</th>'
                   f'<th class="url">VALUE</th></tr></thead><tbody>{rec_rows}'
                   f'</tbody></table>') if rec_rows else \
        '<div class="cat-ok">[i] no DNS records resolved.</div>'

    # Takeover findings
    takeover_html = ""
    if rr.takeover_findings:
        blocks = "".join(_site_finding_block(f) for f in rr.takeover_findings)
        takeover_html = f"""
    <section class="cat">
      <div class="cat-head"><span><span class="cat-key">!</span>
        <span class="cat-title">Subdomain Takeover</span></span>
        <span class="sev sev-high">{len(rr.takeover_findings)} finding(s)</span></div>
      {blocks}
    </section>"""

    # Subdomains table
    sub_rows = ""
    for s in rr.subdomains:
        st_cls = "cell-ok" if s.status == "live" else "cell-bad"
        addr = ", ".join(s.addresses[:4]) if s.addresses else "—"
        cname = esc(s.cname) if s.cname else "—"
        src = ", ".join(sorted(s.sources)) or "—"
        tk = (f'<span class="sev sev-high">{esc(s.takeover)}</span>'
              if s.takeover else "")
        sub_rows += (f'<tr><td class="url">{esc(s.name)} {tk}</td>'
                     f'<td class="{st_cls}">{esc(s.status)}</td>'
                     f'<td class="url">{esc(addr)}</td>'
                     f'<td class="url">{cname}</td>'
                     f'<td>{esc(src)}</td></tr>')
    subs_tbl = (f'<table class="matrix"><thead><tr><th class="url">SUBDOMAIN</th>'
                f'<th>STATUS</th><th class="url">ADDRESSES</th>'
                f'<th class="url">CNAME</th><th>SOURCE</th></tr></thead>'
                f'<tbody>{sub_rows}</tbody></table>') if sub_rows else \
        '<div class="cat-ok">[i] no subdomains found.</div>'

    errors = ""
    if rr.errors:
        errors = ('<div class="t-errmsg">' +
                  "<br>".join(esc(e) for e in rr.errors) + "</div>")

    meta = (f"generated <b>{esc(generated)}</b> &nbsp;|&nbsp; domain "
            f"<b>{esc(rr.domain)}</b> &nbsp;|&nbsp; crt.sh "
            f"<b>{'on' if st.get('crtsh') else 'off'}</b> &nbsp;|&nbsp; brute "
            f"<b>{'on' if st.get('brute') else 'off'}</b>")
    body = f"""
  {errors}
  <section class="target">
    <div class="t-head"><div class="t-url">
      <span class="t-index">&#9608;</span>
      <span class="t-link">{esc(rr.domain)}</span></div></div>
    <div class="scoreboard"><div class="chips">
      {_chip("Subdomains", st.get('total', 0), "info")}
      {_chip("Live", st.get('live', 0), "good")}
      {_chip("From crt.sh", st.get('from_crtsh', 0), "info")}
      {_chip("Takeover risks", st.get('takeovers', 0), "high")}
    </div></div>
  </section>
  {takeover_html}
  <section class="cat">
    <div class="cat-head"><span><span class="cat-key">#</span>
      <span class="cat-title">Apex DNS Records</span></span></div>
    <div style="padding:14px 18px">{records_tbl}</div>
  </section>
  <section class="cat">
    <div class="cat-head"><span><span class="cat-key">#</span>
      <span class="cat-title">Subdomains ({st.get('total', 0)})</span></span></div>
    <div class="mwrap" style="padding:14px 18px">{subs_tbl}</div>
  </section>"""
    return _page(title, meta, body,
                 "Subdomain / DNS Recon &middot; passive (crt.sh) + DNS &middot; "
                 "scan only domains you are authorised to test.",
                 toolbar=bool(rr.takeover_findings))
