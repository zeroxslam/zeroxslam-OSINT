#!/usr/bin/env python3
"""Run one platform of the name search headlessly, with the app's own code.

This is not a second implementation. It calls name_stable_platform in app.py,
which is what the app's name tab calls too, so a headless run and the number on
the card come from one path: every source in the same order, every query shape,
every page, and a retry budget before a source is written off. A source that
still refuses is reported in "missing", never hidden.

On top of that it keeps one small JSON file: every account the tool has ever
confirmed for a name on a platform. A run merges into it and reports the union,
so a source that answers less later cannot make the count shrink.

usage: name_run.py "Sadie Sink" facebook [--limit 50]
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import app as A

# One small file, no browser, no heavy data.
CACHE_PATH = os.path.join(HERE, "name_cache.json")

CHECK_RANK = {"OK": 3, "reachable": 2}

NAME_JUNK_NAMES = {"login", "log in", "sign up", "signup", "sign in", "instagram",
                   "facebook", "profile", "home", "-", ""}


def check_rank(value):
    value = value or ""
    for head, rank in CHECK_RANK.items():
        if value.startswith(head):
            return rank
    return 1 if value else 0


def strongest(old, new):
    """A page that was read once stays read: a later login wall is not a downgrade."""
    return old if check_rank(old) >= check_rank(new) else new


def carries_name(searched, row):
    """Only a row whose own name or listing carries the searched name counts."""
    shown = str(row.get("name") or "")
    handle = str(row.get("handle") or "")
    if shown.strip().lower() in NAME_JUNK_NAMES:
        try:
            words = [w for w in A.name_fold(searched).split() if len(w) > 2]
            flat = A.name_fold(handle.replace(".", " ").replace("_", " "))
            return bool(words) and all(w in flat for w in words)
        except Exception:
            return False
    try:
        if A.name_carries_query(searched, shown, handle):
            return True
    except Exception:
        pass
    try:
        if A.name_display_matches(searched, shown, handle) is not False and shown.strip():
            return True
    except Exception:
        pass
    # a styled name ("𝙎𝙖𝙙𝙞𝙚 𝙎𝙞𝙣𝙠") is the same name: compare the folded forms
    try:
        want = A.name_fold(searched)
        got = A.name_fold(shown + " " + handle.replace(".", " ").replace("_", " "))
        if want and want in got:
            return True
        # the same name in the other order ("Sink Sadie") is still the name
        words = [w for w in want.split() if len(w) > 2]
        return bool(words) and all(w in got for w in words)
    except Exception:
        return False


def load_cache():
    try:
        with open(CACHE_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_cache(data):
    tmp = CACHE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=0, sort_keys=True)
    os.replace(tmp, CACHE_PATH)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("name")
    ap.add_argument("platform")
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--no-verify", action="store_true")
    ap.add_argument("--max-age", type=int, default=180,
                    help="minutes a stored result set is reused as-is; 0 always re-queries")
    args = ap.parse_args()

    started = time.time()
    platform, name = args.platform, args.name
    cache = load_cache()
    cache_key = "%s|%s" % (platform, A.name_fold(name))
    bucket = cache.get(cache_key) or {}

    # ---- a stored result set younger than --max-age is the answer
    # Same sources, same pages, merged and de-duplicated: once a name has been
    # read, a second search inside the window reports exactly the stored set.
    if args.max_age > 0 and bucket.get("handles"):
        try:
            stamp = time.mktime(time.strptime(bucket.get("updated", ""), "%Y-%m-%dT%H:%M:%S"))
        except Exception:
            stamp = 0
        age_min = (time.time() - stamp) / 60.0
        if stamp and age_min <= args.max_age:
            rows = []
            for key, entry in (bucket.get("handles") or {}).items():
                rows.append({"platform": platform,
                             "name": entry.get("name") or key,
                             "handle": key, "url": entry.get("url") or "",
                             "check": entry.get("check") or "",
                             "sources": entry.get("sources") or [],
                             "from_cache": True})
            rows.sort(key=lambda r: r["handle"].lower())
            named = [r for r in rows if carries_name(name, r)]
            found = [r for r in named
                     if (r.get("check") or "").startswith(("OK", "reachable"))]
            print(json.dumps({"platform": platform, "name": name,
                              "cached": True, "cache_age_minutes": round(age_min, 1),
                              "queries": 0, "refusals": [], "rows": len(rows),
                              "named": len(named), "found": len(found),
                              "incomplete": bool(bucket.get("missing")),
                              "missing": bucket.get("missing") or [],
                              "seconds": round(time.time() - started, 1),
                              "detail": rows}, ensure_ascii=False, indent=1))
            return

    # ---- the app's own search path, headless
    refusals = []
    rows, label, state, detail, stats = A.name_stable_platform(
        platform, name, args.limit, not args.no_verify, refusals=refusals)

    # ---- merge with what earlier runs already confirmed for this name
    known = bucket.get("handles") or {}
    live = set()
    added = 0
    for row in rows:
        key = row["handle"].lower()
        live.add(key)
        entry = known.get(key) or {}
        sources = list(row.get("sources") or [])
        if entry:
            row["from_cache"] = True
            for src in entry.get("sources") or []:
                if src not in sources:
                    sources.append(src)
            row["check"] = strongest(entry.get("check"), row.get("check"))
        else:
            added += 1
        row["sources"] = sources
        known[key] = {"name": row.get("name") or "", "url": row.get("url") or "",
                      "check": row.get("check") or "", "sources": sources}
    carried = 0
    for key, entry in known.items():
        if key in live:
            continue
        # a row from an earlier search still has to carry the searched name:
        # a page read once does not make a stranger's account this name
        if not carries_name(name, entry):
            continue
        carried += 1
        rows.append({"platform": platform, "name": entry.get("name") or key,
                     "handle": key, "url": entry.get("url") or "",
                     "check": entry.get("check") or "",
                     "sources": entry.get("sources") or [],
                     "from_cache": True})
    bucket["handles"] = known
    bucket["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    bucket["missing"] = stats.get("missing") or []
    cache[cache_key] = bucket
    try:
        save_cache(cache)
    except Exception as exc:
        print("# cache write failed: %s" % type(exc).__name__, flush=True)

    rows.sort(key=lambda r: r["handle"].lower())
    named = [r for r in rows if carries_name(name, r)]
    found = [r for r in named
             if (r.get("check") or "").startswith(("OK", "reachable"))]
    print(json.dumps({
        "platform": platform, "name": name,
        "state": state, "label": label, "note": detail,
        "queries": stats.get("queries", 0),
        "refusals": refusals,
        "incomplete": bool(stats.get("missing")),
        "missing": stats.get("missing") or [],
        "rows": len(rows),
        "named": len(named),
        "found": len(found),
        "new_this_run": added,
        "carried_from_cache": carried,
        "seconds": round(time.time() - started, 1),
        "detail": rows,
    }, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
