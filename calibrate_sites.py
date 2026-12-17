"""
calibrate_sites.py - give every unverified site in data.json a real signature.

For each site it asks the site about usernames that cannot exist. What comes
back decides how a real lookup may read that site later:

  answers_not_found  the site says "no such user" for nonsense, so a real
                     "not found" from it can be trusted
  answers_found      the site says "found" for nonsense: broken, never trusted
  blocked            refused us, timed out, or a login wall: never trusted
  needs_js           a 200 that is only a script shell: never trusted

Saves into data.json as "calibration": "<signature>", so it runs once.
Re-running skips sites that already have one; --redo forces them.

    python calibrate_sites.py [--limit N] [--threads N] [--redo]
"""
from __future__ import annotations

import json
import random
import re
import string
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/122.0 Safari/537.36")
NOT_FOUND_MARKS = ("page not found", "404 not found", "user not found",
                   "couldn't find", "could not find", "doesn't exist",
                   "does not exist", "no longer available", "not found",
                   "profile not found", "no such user")
JS_SHELL_MARKS = ("enable javascript", "javascript is required",
                  "please enable js", "noscript")


def nonsense():
    return "zq" + "".join(random.choice(string.ascii_lowercase) for _ in range(10))


def signature_for(site, info, timeout=10):
    """Ask one site about one username that cannot exist."""
    url = str(info.get("url") or "").replace("{}", nonsense())
    try:
        r = requests.get(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"},
                         timeout=timeout, allow_redirects=True)
    except Exception as exc:
        return "blocked", "%s" % type(exc).__name__
    code = r.status_code
    body = (r.text or "")[:60000]
    low = body.lower()
    if code in (401, 403, 429, 503, 999):
        return "blocked", "http %d" % code
    if code in (404, 410):
        return "answers_not_found", "http %d" % code
    if code != 200:
        return "blocked", "http %d" % code
    if "captcha" in low or "are you a robot" in low or "just a moment" in low:
        return "blocked", "captcha"
    if len(body) < 2000 and any(m in low for m in JS_SHELL_MARKS):
        return "needs_js", "script shell"
    for mark in NOT_FOUND_MARKS:
        if mark in low:
            return "answers_not_found", mark
    # a 200 with a real page for a name nobody has: the site answers "found"
    # to everything, so its answers say nothing about a real username
    return "answers_found", "page for a name that cannot exist"


def main():
    args = sys.argv[1:]
    limit = int(args[args.index("--limit") + 1]) if "--limit" in args else 0
    threads = int(args[args.index("--threads") + 1]) if "--threads" in args else 40
    redo = "--redo" in args
    path = "data.json"
    data = json.load(open(path, encoding="utf-8"))
    todo = [(n, i) for n, i in data.items()
            if isinstance(i, dict) and i.get("unverified")
            and (redo or not i.get("calibration"))]
    if limit:
        todo = todo[:limit]
    print("to calibrate: %d (threads %d)" % (len(todo), threads), flush=True)
    t0 = time.time()
    counts = {}
    done = 0

    def work(pair):
        name, info = pair
        sig, why = signature_for(name, info)
        return name, sig, why

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        futures = [pool.submit(work, p) for p in todo]
        for fut in as_completed(futures):
            try:
                name, sig, why = fut.result()
            except Exception:
                continue
            data[name]["calibration"] = sig
            data[name]["calibration_note"] = why
            counts[sig] = counts.get(sig, 0) + 1
            done += 1
            if done % 100 == 0:
                print("%d/%d  %s  [%.0fs]" % (done, len(todo), counts, time.time() - t0), flush=True)
                json.dump(data, open(path, "w", encoding="utf-8"),
                          ensure_ascii=False, indent=1)
    json.dump(data, open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("done %d in %.0fs: %s" % (done, time.time() - t0, counts))


if __name__ == "__main__":
    main()
