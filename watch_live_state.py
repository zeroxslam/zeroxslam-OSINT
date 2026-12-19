#!/usr/bin/env python3
"""watch_live_state.py - what each row's domain answers today.

Adds one field to every entry in the dataset the scan wrote:

    "live_state": {"state": "down" | "for_sale" | "live" | "unknown",
                   "http": 200, "checked_at": "2026-12-19T05:30:00+00:00"}

One request per row, capped and timed out. Anything that fails, times out or
cannot be read with confidence becomes "unknown", which the page shows as
«مش معروف». Nothing here guesses: a domain is "live" only when its server
answered with a real page, and "for_sale" only when the page says so.
"""
import argparse
import datetime
import json
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

# wording that parking and resale pages use, in English and Arabic
PARKED_MARKERS = (
    "domain is for sale", "this domain is for sale", "buy this domain",
    "domain for sale", "make an offer", "inquire about this domain",
    "parked domain", "domain parking", "sedoparking", "afternic",
    "hugedomains", "parkingcrew", "bodis.com", "above.com",
    "domain has expired", "this domain has expired", "renew this domain",
    "الدامين للبيع", "الدومين للبيع", "النطاق للبيع", "هذا النطاق للبيع",
)


def fetch(domain, timeout):
    """(status, body). status 0 means no answer at all."""
    req = urllib.request.Request("https://" + domain + "/",
                                 headers={"User-Agent": UA, "Accept": "text/html,*/*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(60000).decode("utf-8", "replace").lower()
    except urllib.error.HTTPError as e:
        try:
            body = e.read(60000).decode("utf-8", "replace").lower()
        except Exception:
            body = ""
        return e.code, body
    except Exception:
        return 0, ""


def classify(domain, timeout=8):
    checked = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()
    status, body = fetch(domain, timeout)
    if status == 0:
        state = "down"                      # nothing answered on 443
    elif status in (404, 410):
        state = "down"                      # answers, but the site is not there
    elif 200 <= status < 400:
        if any(marker in body for marker in PARKED_MARKERS):
            state = "for_sale"
        elif len(body.strip()) < 120:
            state = "unknown"               # an empty shell tells us nothing
        else:
            state = "live"
    else:
        state = "unknown"                   # 5xx, 403 and the rest
    return {"state": state, "http": status, "checked_at": checked}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", default="watchlist.json")
    ap.add_argument("--limit", type=int, default=60, help="at most this many rows are checked")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--timeout", type=float, default=8)
    args = ap.parse_args()

    data = json.load(open(args.file, encoding="utf-8"))
    entries = data.get("entries") or []
    targets = entries[:args.limit]
    domains = [e["domain"] for e in targets if isinstance(e, dict) and e.get("domain")]

    states = {}
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for domain, state in zip(domains, pool.map(lambda d: classify(d, args.timeout), domains)):
            states[domain] = state

    counts = {"live": 0, "down": 0, "for_sale": 0, "unknown": 0}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        state = states.get(entry.get("domain"))
        if state is None:
            state = {"state": "unknown", "http": 0,
                     "checked_at": datetime.datetime.now(datetime.timezone.utc)
                     .replace(microsecond=0).isoformat()}
        entry["live_state"] = state
        counts[state["state"]] += 1

    with open(args.file, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, separators=(",", ":"))
    print("live state for %d rows: %s" % (len(entries), json.dumps(counts)), file=sys.stderr)


if __name__ == "__main__":
    main()
