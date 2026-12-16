"""
username_check.py - check one username across every site in data.json.

Uses engine.check_site, the same checker the desktop app uses, so the results
match what the app already shows. Runs in parallel and never raises: a site
that cannot answer is counted as "error", not as "not found".

    python3 username_check.py blue
"""

import json
import os
import threading

from engine import check_site

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(HERE, "data.json")
DEFAULT_THREADS = 40

_sites = None


def load_sites(path=None):
    """Read data.json once and keep it."""
    global _sites
    if path is None and _sites is not None:
        return _sites
    target = path or DATA_FILE
    with open(target, encoding="utf-8") as f:
        data = json.load(f)
    data.pop("$schema", None)
    if path is None:
        _sites = data
    return data


def check_username(username, sites=None, threads=DEFAULT_THREADS, proxy=None,
                   on_result=None, stop_event=None):
    """Check one username everywhere.

    Returns a dict:
        username, total, checked, found[], errors[], not_found (count), invalid (count)

    found[] entries are {"site": name, "url": url}.
    on_result(site, status, url) is called as each site answers, if given.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    name = (username or "").strip().lstrip("@")
    out = {"username": name, "total": 0, "checked": 0, "found": [],
           "errors": [], "not_found": 0, "invalid": 0}
    if not name:
        return out

    table = sites if sites is not None else load_sites()
    out["total"] = len(table)
    stop_event = stop_event or threading.Event()

    def one(item):
        site, info = item
        try:
            return check_site(site, info, name, proxy=proxy)
        except Exception:
            return site, "", "error"

    with ThreadPoolExecutor(max_workers=max(1, int(threads))) as pool:
        futures = [pool.submit(one, item) for item in table.items()]
        for fut in as_completed(futures):
            if stop_event.is_set():
                break
            site, url, status = fut.result()
            out["checked"] += 1
            if status == "found":
                out["found"].append({"site": site, "url": url})
            elif status == "error":
                out["errors"].append({"site": site, "url": url})
            elif status == "invalid":
                out["invalid"] += 1
            else:
                out["not_found"] += 1
            if on_result:
                try:
                    on_result(site, status, url)
                except Exception:
                    pass

    out["found"].sort(key=lambda r: r["site"].lower())
    out["errors"].sort(key=lambda r: r["site"].lower())
    return out


def as_text(result):
    if not result["username"]:
        return "no username given"
    lines = ["=== @%s ===" % result["username"], ""]
    lines.append("checked  : %d of %d sites" % (result["checked"], result["total"]))
    lines.append("found    : %d" % len(result["found"]))
    lines.append("not found: %d" % result["not_found"])
    lines.append("no answer: %d" % len(result["errors"]))
    if result["invalid"]:
        lines.append("invalid  : %d (username does not fit the site's rules)"
                     % result["invalid"])
    if result["found"]:
        lines.append("")
        for row in result["found"]:
            lines.append("  %-24s %s" % (row["site"][:24], row["url"]))
    return "\n".join(lines)


if __name__ == "__main__":
    import sys

    who = sys.argv[1] if len(sys.argv) > 1 else ""
    if not who:
        print("usage: python3 username_check.py <username>")
    else:
        print(as_text(check_username(who)))
