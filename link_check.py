"""
link_check.py - open every URL the tool produced and record what really came back.

A link is only "works" when the site answers it with a real page. A 404, a
login wall, a captcha or a 403 is not a working link, and a site that refuses
the check is counted as blocked, never as fine.

Public API:
    check_links(urls, timeout=12, threads=8) -> dict
    format_report(dict) -> str
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

import requests

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/122.0 Safari/537.36")
WALL = ("log in to continue", "sign in to continue", "captcha", "are you a robot",
        "access denied", "just a moment", "checking your browser",
        "verify you are human", "enable javascript and cookies")


def check_one(url, timeout=12):
    """Fetch one URL and say what happened, in the tool's own words."""
    try:
        r = requests.get(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"},
                         timeout=timeout, allow_redirects=True)
    except requests.exceptions.SSLError:
        return {"url": url, "state": "blocked", "http": 0, "note": "TLS refused"}
    except requests.exceptions.Timeout:
        return {"url": url, "state": "blocked", "http": 0, "note": "timed out"}
    except Exception as exc:
        return {"url": url, "state": "blocked", "http": 0,
                "note": "%s" % type(exc).__name__}
    code = r.status_code
    low = (r.text or "")[:20000].lower()
    if code == 200:
        for mark in WALL:
            if mark in low:
                return {"url": url, "state": "blocked", "http": code,
                        "note": "login wall or captcha: %s" % mark}
        return {"url": url, "state": "works", "http": code, "note": "200 with a page"}
    if code in (404, 410):
        return {"url": url, "state": "gone", "http": code, "note": "no such page"}
    if code in (401, 403, 429, 503, 999):
        return {"url": url, "state": "blocked", "http": code, "note": "refused: %d" % code}
    if 300 <= code < 400:
        return {"url": url, "state": "blocked", "http": code, "note": "redirect loop"}
    return {"url": url, "state": "other", "http": code, "note": "http %d" % code}


def check_links(urls, timeout=12, threads=8):
    urls = [u for u in dict.fromkeys(urls) if u]
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        rows = list(pool.map(lambda u: check_one(u, timeout), urls))
    counts = {"works": 0, "gone": 0, "blocked": 0, "other": 0}
    for row in rows:
        counts[row["state"]] = counts.get(row["state"], 0) + 1
    return {"checked": len(rows), "counts": counts, "rows": rows}


def format_report(res):
    c = res["counts"]
    lines = ["=== link check: %d link(s) ===" % res["checked"],
             "works: %d | gone (404): %d | blocked: %d | other: %d"
             % (c.get("works", 0), c.get("gone", 0), c.get("blocked", 0), c.get("other", 0)),
             ""]
    for row in res["rows"]:
        lines.append("%-8s %-4s %s  (%s)" % (row["state"], row["http"], row["url"], row["note"]))
    return "\n".join(lines)


if __name__ == "__main__":
    import sys, time
    urls = [a for a in sys.argv[1:] if a.startswith("http")]
    if not urls:
        print("give it urls")
        raise SystemExit(1)
    t0 = time.time()
    print(format_report(check_links(urls)))
    print("\n[%.1fs]" % (time.time() - t0))
