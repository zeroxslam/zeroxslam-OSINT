"""
calibrate_sites.py - the site list's own verification pass.

Every site marked "unverified" is asked about a username that cannot exist.
What comes back decides whether the site stays in the list at all:

  answers_not_found  the site says "no such user" for nonsense, so a real
                     "not found" from it means something: it stays, and the
                     unverified mark comes off
  answers_found      the site says "found" for nonsense: it lies, so it goes
  blocked            refused us, timed out, or a login wall: it cannot answer
                     from this network, so it goes
  needs_js           a 200 that is only a script shell: it cannot answer, so
                     it goes

Run it once on the network the tool will be used from. It edits data.json in
place and prints what it removed and why. Re-running only touches sites that
are still marked unverified.

    python calibrate_sites.py [--threads N] [--dry-run]
"""
from __future__ import annotations

import json
import random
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


def signature_for(info, timeout=10):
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
    return "answers_found", "page for a name that cannot exist"


def main():
    args = sys.argv[1:]
    threads = int(args[args.index("--threads") + 1]) if "--threads" in args else 40
    dry = "--dry-run" in args
    data = json.load(open("data.json", encoding="utf-8"))
    todo = [(n, i) for n, i in data.items()
            if isinstance(i, dict) and i.get("unverified")]
    print("unverified sites: %d (threads %d)" % (len(todo), threads), flush=True)
    t0 = time.time()
    results = {}

    def work(pair):
        name, info = pair
        sig, why = signature_for(info)
        return name, sig, why

    # hand the jobs over in batches: a few hundred futures at once starves the
    # submitting thread and the run sits at 0 while nothing has been asked yet
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        futures = []
        for i in range(0, len(todo), max(len(todo) // 8, 50)):
            futures += [pool.submit(work, p) for p in todo[i:i + max(len(todo) // 8, 50)]]
            if len(futures) % 200 < max(len(todo) // 8, 50):
                print("  submitted %d/%d" % (min(len(futures), len(todo)), len(todo)), flush=True)
        for fut in as_completed(futures):
            try:
                name, sig, why = fut.result()
            except Exception:
                continue
            results[name] = (sig, why)
            if len(results) % 200 == 0:
                print("  %d/%d  [%.0fs]" % (len(results), len(todo), time.time() - t0),
                      flush=True)

    kept = [n for n, (sig, _) in results.items() if sig == "answers_not_found"]
    gone = {n: sig for n, (sig, _) in results.items() if sig != "answers_not_found"}
    print("kept %d | removed %d %s | %.0fs"
          % (len(kept), len(gone),
             {k: list(gone.values()).count(k) for k in set(gone.values())},
             time.time() - t0), flush=True)
    if dry:
        print("dry run: data.json not changed")
        return
    for name in kept:
        data[name].pop("unverified", None)
        data[name]["calibration"] = "answers_not_found"
    for name in gone:
        del data[name]                       # a site that cannot answer is not a site
    json.dump(data, open("data.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("data.json now holds %d sites" % (len(data) - 1))


if __name__ == "__main__":
    main()
