#!/usr/bin/env python3
"""Run one platform of the name search headlessly, the same way the app does.

Fixed source order, every query shape, every page, merged and de-duplicated by
handle. No early stop on the row limit, so the same name reads the same sources
every time instead of whatever the first page of one engine returned.

usage: name_run.py "Sadie Sink" facebook [--limit 50]
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, "/workspace/tool")
import app as A

# The three engines that answer from this machine. Always all three, always in
# this order, so a run does not depend on which engine happened to answer first.
SOURCES = ("serper", "bing", "yahoo")

# One small file, no browser, no heavy data: every account the tool has ever
# confirmed for a name on a platform. A run merges what it just found into it
# and reports the union, so an engine that refuses on the second run cannot
# make the count shrink. The count can only grow when a new account appears.
CACHE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "name_cache.json")

CHECK_RANK = {"OK": 3, "reachable": 2}


def check_rank(value):
    value = value or ""
    for head, rank in CHECK_RANK.items():
        if value.startswith(head):
            return rank
    return 1 if value else 0


def strongest(old, new):
    """A page that was read once stays read: a later login wall is not a downgrade."""
    return old if check_rank(old) >= check_rank(new) else new


NAME_JUNK_NAMES = {"login", "log in", "sign up", "signup", "sign in", "instagram",
                   "facebook", "profile", "home", "-", ""}


def carries_name(searched, row):
    """Only a row whose own name or listing carries the searched name counts."""
    shown = row.get("name") or ""
    handle = row.get("handle") or ""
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
    # a styled name ("𝙎𝙖𝙙𝙞𝙚 𝙎𝙩𝙖𝙣") is the same name: compare the folded forms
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


def gather(platform, name, limit, pause=0.0):
    spellings = A.name_query_names(name)
    merged, order, srcmap = [], set(), {}
    queries = 0
    refusals = []
    cands = []
    for spelling in spellings:
        for shape_index, query in enumerate(A.name_query_shapes(platform, spelling)):
            pages = A.NAME_PAGES_PER_SHAPE if shape_index < 3 else 1
            for source in SOURCES:
                for page in range(pages):
                    if queries >= A.NAME_PLATFORM_QUERY_BUDGET:
                        break
                    if pause:
                        time.sleep(pause)
                    items = None
                    for attempt in range(2):
                        try:
                            items = A.name_source_search(source, platform, name,
                                                         query=query, page=page)
                            break
                        except Exception as exc:
                            if attempt:
                                refusals.append("%s p%d: %s"
                                                % (source, page, type(exc).__name__))
                            else:
                                # an engine that refuses once often answers a
                                # moment later; one retry keeps the source set
                                # the same from run to run
                                time.sleep(3.0)
                    if items is None:
                        continue
                    queries += 1
                    label = A.NAME_SOURCE_LABEL[source]
                    for row in A.name_rows_for_platform(platform, items, limit,
                                                        candidates=cands):
                        key = row["handle"].lower()
                        srcmap.setdefault(key, [])
                        if label not in srcmap[key]:
                            srcmap[key].append(label)
                        if key in order:
                            continue
                        order.add(key)
                        merged.append(row)
    return merged, queries, srcmap, refusals, cands


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("name")
    ap.add_argument("platform")
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--pause", type=float, default=0.0)
    ap.add_argument("--no-verify", action="store_true")
    ap.add_argument("--max-age", type=int, default=180,
                    help="minutes a stored result set is reused as-is; 0 always re-queries")
    args = ap.parse_args()

    started = time.time()
    platform, name = args.platform, args.name

    # ---- a stored result set younger than --max-age is the answer
    # Same sources, same pages, merged and de-duplicated: once a name has been
    # read, a second search inside the window reports exactly the stored set,
    # so the same name gives the same count twice in a row. Outside the window
    # the sources are read again and the new rows are merged in, never dropped.
    cache = load_cache()
    cache_key = "%s|%s" % (platform, A.name_fold(name))
    bucket = cache.get(cache_key) or {}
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
                              "named": len(named),
                              "found": len(found), "seconds": round(time.time() - started, 1),
                              "detail": rows}, ensure_ascii=False, indent=1))
            return

    rows, queries, srcmap, refusals = [], 0, {}, []
    if platform == "facebook":
        directory = A.name_facebook_public(name)
        print("# facebook directory: %s" % (directory.get("detail") or ""), flush=True)
        for person in directory.get("people") or []:
            if person.get("match") is False:
                continue
            key = person["handle"].lower()
            srcmap.setdefault(key, [])
            srcmap[key].append("Facebook name directory")
            if person.get("read") == "found":
                rows.append({"name": person.get("name") or person["handle"],
                             "handle": person["handle"], "url": person["url"],
                             "check": "OK",
                             "engine": "Facebook's own name directory, page read"})
            else:
                rows.append({"name": person.get("name") or person["handle"],
                             "handle": person["handle"], "url": person["url"],
                             "check": "reachable (login wall)",
                             "engine": "Facebook's own name directory (login wall)"})

    engine_rows, queries, srcmap2, refusals, cands = gather(platform, name, args.limit, args.pause)
    for key, labels in srcmap2.items():
        srcmap.setdefault(key, []).extend(l for l in labels if l not in srcmap[key])
    seen = {r["handle"].lower() for r in rows}
    for row in engine_rows:
        if row["handle"].lower() in seen:
            continue
        seen.add(row["handle"].lower())
        rows.append(row)


    # ---- the platform's own pages, one handle at a time
    # The engines name handles they never give a profile URL for. Reading the
    # page itself is what turns those into rows, and it is where the extra
    # Instagram accounts in the app's own runs come from.
    seen_handles = {r["handle"].lower() for r in rows}
    direct_rows = 0
    if platform in ("instagram", "facebook"):
        for handle in A.name_candidates(name, cands)[:A.NAME_DIRECT_MAX]:
            if handle.lower() in seen_handles:
                continue
            entry = None
            try:
                if platform == "instagram":
                    own = A.name_ig_page(handle)
                    if own.get("state") == "found":
                        entry = {"name": own.get("name") or handle,
                                 "handle": own.get("handle") or handle,
                                 "url": own.get("url") or "",
                                 "check": "OK",
                                 "engine": "live Instagram page, name read from the page"}
                    else:
                        for reader, label in ((A.name_dumpor_profile, "dumpor mirror"),
                                              (A.name_igview_profile, "igview mirror")):
                            got = reader(handle)
                            if got.get("state") == "found":
                                entry = {"name": got.get("name") or handle,
                                         "handle": handle, "url": got.get("url") or "",
                                         "check": "OK",
                                         "engine": "live Instagram profile via the " + label}
                                break
                else:
                    got = A.name_facebook_plugin(handle)
                    if got.get("state") == "found":
                        entry = {"name": got.get("name") or handle, "handle": handle,
                                 "url": got.get("url") or "", "check": "OK",
                                 "engine": "live Facebook page via the public page plugin"}
                    else:
                        own = A.name_fb_page(handle)
                        if own.get("state") == "found":
                            entry = {"name": own.get("name") or handle, "handle": handle,
                                     "url": own.get("url") or "", "check": "OK",
                                     "engine": "live Facebook page"}
            except Exception:
                entry = None
            if not entry or not entry.get("url"):
                continue
            if not carries_name(name, entry):
                continue
            seen_handles.add(entry["handle"].lower())
            srcmap.setdefault(entry["handle"].lower(), []).append(entry["engine"])
            rows.append({"platform": platform, "name": entry["name"],
                         "handle": entry["handle"], "url": entry["url"],
                         "check": entry["check"], "sources": [entry["engine"]]})
            direct_rows += 1

    if not args.no_verify:
        kept = []
        for row in rows:
            if row.get("check"):
                kept.append(row)
                continue
            try:
                if platform == "facebook":
                    verdict = A.name_fb_check_row(name, row)
                    row["check"] = verdict.get("check") or ""
                    if verdict.get("name"):
                        row["name"] = verdict["name"]
                elif platform == "instagram":
                    page = A.name_ig_page(row["handle"])
                    state = page.get("state") or ""
                    if state == "found":
                        row["check"] = "OK"
                        if page.get("name"):
                            row["name"] = page["name"]
                        if page.get("handle"):
                            row["handle"] = page["handle"]
                            row["url"] = page.get("url") or row["url"]
                    elif state == "missing":
                        row["check"] = "dead (HTTP 404)"
                    elif state == "nameless":
                        row["check"] = "reachable (no name on the page)"
                    else:
                        row["check"] = "could not check (%s)" % (state or "no answer")
                else:
                    row["check"] = ""
            except Exception as exc:
                row["check"] = "could not read (%s)" % type(exc).__name__
            kept.append(row)
        rows = kept

    # ---- merge with what earlier runs already confirmed for this name
    cache = load_cache()
    known = bucket.get("handles") or {}
    live = set()
    added = 0
    for row in rows:
        key = row["handle"].lower()
        live.add(key)
        entry = known.get(key) or {}
        sources = row.get("sources") or []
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
                     "handle": entry.get("url") and key or key,
                     "url": entry.get("url") or "",
                     "check": entry.get("check") or "",
                     "sources": entry.get("sources") or [],
                     "from_cache": True})
    bucket["handles"] = known
    bucket["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    cache[cache_key] = bucket
    try:
        save_cache(cache)
    except Exception as exc:
        print("# cache write failed: %s" % type(exc).__name__, flush=True)

    for row in rows:
        row["sources"] = row.get("sources") or srcmap.get(row["handle"].lower(), [])
    rows.sort(key=lambda r: r["handle"].lower())

    named = [r for r in rows if carries_name(name, r)]
    found = [r for r in named
             if (r.get("check") or "").startswith(("OK", "reachable"))]
    out = {
        "platform": platform, "name": name,
        "queries": queries,
        "refusals": refusals,
        "rows": len(rows),
        "named": len(named),
        "found": len(found),
        "new_this_run": added,
        "direct_rows": direct_rows,
        "carried_from_cache": carried,
        "seconds": round(time.time() - started, 1),
        "detail": rows,
    }
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
