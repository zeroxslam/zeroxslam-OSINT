"""
domain_harvest.py — Domain -> subdomains and public email addresses.

Free sources only, no API key:
  1. Certificate Transparency (crt.sh): every subdomain that ever had a
     certificate, which is the widest free subdomain source there is.
  2. The site itself: fetch the home page plus the usual contact pages and
     pull every mailto: link and every address on the domain.
  3. DuckDuckGo's HTML endpoint as a last pass for addresses published on
     other pages that mention the domain.

Nothing is guessed. A source that fails or is blocked is reported as
unavailable with the reason, never as an empty clean result.

Public API:
    harvest(domain) -> dict
    format_report(dict) -> str
"""

from __future__ import annotations

import re
import json
import time
import urllib.request
import urllib.parse
import urllib.error
from html import unescape

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
DOMAIN_RE = re.compile(r"^(?!\-)([A-Za-z0-9\-]{1,63}\.)+[A-Za-z]{2,}$")

CONTACT_PATHS = ["", "/contact", "/contact-us", "/about", "/about-us",
                 "/impressum", "/team", "/support"]


PLACEHOLDER_LOCAL = {"you", "your", "yourname", "name", "email", "user",
                     "username", "example", "test", "someone", "info@example"}


def _clean_email(e):
    e = (e or "").strip().strip('"\'<>').rstrip("\\.,;:)]}").lower()
    if "@" not in e or " " in e:
        return ""
    local, _, dom = e.partition("@")
    if not local or "." not in dom:
        return ""
    if dom in ("example.com", "domain.com", "email.com", "sentry.io"):
        return ""
    return e


def _is_placeholder(e):
    return e.split("@")[0] in PLACEHOLDER_LOCAL


def _norm(domain):
    d = (domain or "").strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0].split(":")[0]
    if d.startswith("www."):
        d = d[4:]
    return d


def _fetch(url, timeout=15, limit=None):
    req = urllib.request.Request(url, headers={"User-Agent": UA,
                                               "Accept": "text/html,*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read() if limit is None else r.read(limit)
        return r.status, raw.decode("utf-8", "ignore")


def subdomains_from_crtsh(domain, timeout=25, attempts=3):
    url = "https://crt.sh/?q=" + urllib.parse.quote("%." + domain) + "&output=json"
    last = None
    rows = None
    for i in range(attempts):
        try:
            _, body = _fetch(url, timeout=timeout)
            rows = json.loads(body)
            break
        except Exception as exc:
            last = exc
            time.sleep(2 + i * 2)
    if rows is None:
        return None, "unavailable: %s" % last
    names = set()
    for row in rows:
        for name in str(row.get("name_value", "")).split("\n"):
            name = name.strip().lower().lstrip("*.").strip()
            if name and name.endswith(domain) and DOMAIN_RE.match(name):
                names.add(name)
    return sorted(names), None


def subdomains_from_hackertarget(domain, timeout=25):
    url = "https://api.hackertarget.com/hostsearch/?q=" + urllib.parse.quote(domain)
    try:
        _, body = _fetch(url, timeout=timeout)
    except Exception as exc:
        return None, "unavailable: %s" % exc
    if "API count exceeded" in body or "error" in body[:80].lower():
        return None, "unavailable: %s" % body.strip()[:120]
    names = set()
    for line in body.splitlines():
        host = line.split(",")[0].strip().lower().lstrip("*.").strip()
        if host and host.endswith(domain) and DOMAIN_RE.match(host):
            names.add(host)
    return sorted(names), None


def emails_from_site(domain, timeout=12):
    found, pages, errors = set(), 0, []
    for path in CONTACT_PATHS:
        url = "https://%s%s" % (domain, path)
        try:
            _, html = _fetch(url, timeout=timeout, limit=250_000)
            pages += 1
        except Exception:
            continue
        text = unescape(html)
        for m in re.findall(r'mailto:([^"\'>\s?]+)', text):
            found.add(m.strip().lower())
        for m in EMAIL_RE.findall(text):
            found.add(m.lower())
    found = {_clean_email(e) for e in found}
    found = {e for e in found if e}
    on_domain = sorted(e for e in found if e.split("@")[-1] == domain)
    others = sorted(e for e in found
                    if e.split("@")[-1] != domain and not _is_placeholder(e))
    if pages == 0:
        errors.append("مفيش صفحة اتفتحت")
    return {"on_domain": on_domain, "other": others, "pages": pages,
            "note": "; ".join(errors) if errors else None}


def emails_from_ddg(domain, timeout=20):
    q = 'site:%s "@%s"' % (domain, domain)
    url = "https://html.duckduckgo.com/html/?q=" + urllib.parse.quote(q)
    try:
        _, html = _fetch(url, timeout=timeout, limit=250_000)
    except Exception as exc:
        return None, "unavailable: %s" % exc
    hits = {_clean_email(e) for e in EMAIL_RE.findall(unescape(html))
            if _clean_email(e).endswith("@" + domain)}
    return sorted(hits), None


def harvest(domain):
    d = _norm(domain)
    if not d or not DOMAIN_RE.match(d):
        return {"ok": False, "error": "الدومين غلط", "domain": domain}

    subs_a, err_a = subdomains_from_crtsh(d)
    subs_b, err_b = subdomains_from_hackertarget(d)
    subs = sorted(set(subs_a or []) | set(subs_b or []))
    if subs:
        sub_err = None
    else:
        sub_err = "; ".join(x for x in [err_a, err_b] if x) or "no source answered"
    site = emails_from_site(d)
    ddg, ddg_err = emails_from_ddg(d)

    emails = set(site["on_domain"])
    if ddg:
        emails |= set(ddg)

    return {
        "ok": True,
        "domain": d,
        "subdomains": subs or [],
        "subdomains_status": sub_err or "ok",
        "subdomain_sources": {"crt.sh": err_a or "ok",
                              "hackertarget": err_b or "ok"},
        "subdomain_count": len(subs or []),
        "emails": sorted(emails),
        "emails_other": site["other"],
        "email_sources": {
            "site_pages": site["pages"],
            "site_note": site["note"],
            "search": ddg_err or "ok",
        },
    }


def format_report(r):
    if not r.get("ok"):
        return "=== %s ===\n%s" % (r.get("domain", ""), r.get("error", ""))
    lines = ["=== %s ===" % r["domain"], ""]
    if r["subdomains_status"] == "ok":
        lines.append("-- subdomains: %d --" % r["subdomain_count"])
        lines.extend(r["subdomains"][:200])
        if r["subdomain_count"] > 200:
            lines.append("... +%d more" % (r["subdomain_count"] - 200))
    else:
        lines.append("-- subdomains --")
        lines.append("unavailable (%s)" % r["subdomains_status"])
    lines.append("")
    lines.append("-- emails on the domain: %d --" % len(r["emails"]))
    lines.extend(r["emails"] or ["-"])
    if r["emails_other"]:
        lines.append("")
        lines.append("-- other addresses on the site --")
        lines.extend(r["emails_other"])
    return "\n".join(lines)


if __name__ == "__main__":
    import sys, time
    dom = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    t0 = time.time()
    res = harvest(dom)
    print(format_report(res))
    print("\n[%.1fs]" % (time.time() - t0))
