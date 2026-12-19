#!/usr/bin/env python3
"""watch_push.py - merge the scan into the store, then push it to the Worker.

The transport (token, POST, the guard) stays in watch_upload.py. This file owns
two things the page's card depends on:

  * the merge, so the dataset only ever grows: every certificate name the scan
    sees is kept in the Worker's name store with the day we first saw it and the
    day we last saw it, and ct_names_seen is the size of that store, never below
    the 15,288 the site showed before the store existed;
  * the eight fields every entry carries, filled with an explicit empty value
    when we do not know it. cert_date is the certificate's own date and never
    the domain's registration date: a registration date shown as a certificate
    date would be a false statement on the card.

Run it exactly like the uploader:

    python watch_push.py --file watchlist.json --names-file names.json
"""

import json
import os
import sys

import watch_upload as U

# everything this file needs, defined here: the uploader module changes less
# often than the merge does, and a missing name there must not break the push
HISTORICAL_NAMES = 15288
MAX_ENTRIES = 5000
MAX_OWNERSHIP_CHECKS = 60
AGE_LIMIT_DAYS = 730
UploadError = U.UploadError
BRANDS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "watch_brands.json")

CARD_FIELDS = ("domain", "brand", "brand_domain", "cert_date", "issuer",
               "source_url", "lures", "live_state")

def brand_domains() -> dict:
    """brand_id -> the brand's own official domain, from the scanner's brand list."""
    try:
        cfg = json.load(open(BRANDS_FILE, encoding="utf-8"))
    except Exception:
        return {}
    out = {}
    for brand in cfg.get("brands") or []:
        official = [d for d in (brand.get("official") or []) if isinstance(d, str) and d]
        out[brand.get("token") or brand.get("brand_id") or ""] = official[0] if official else ""
    return out
MAX_BYTES = 8 * 1024 * 1024


class UploadError(Exception):
    """Raised when the Worker refuses the dataset; the message is the Worker's own reason."""


class SourceMissing(UploadError):
    """The scan ran without one of its sources, so its numbers are incomplete."""


def merge_names(store: dict, seen: dict, today: str) -> tuple[dict, int, int]:
    """Add what this run saw to the store. Returns (store, new, seen_again)."""
    new = seen_again = 0
    for name, first in seen.items():
        if name in store:
            entry = store[name]
            if not isinstance(entry, list) or len(entry) != 2:
                entry = [today, today]
            entry[1] = today
            store[name] = entry
            seen_again += 1
        else:
            start = first if isinstance(first, str) and first else today
            if start > today:
                start = today
            store[name] = [start, today]
            new += 1
    return store, new, seen_again


def merge_dataset(dataset: dict, stored: dict | None, store: dict, new_entries: int,
                  new_names: int, seen_again: int, today: str) -> dict:
    """Rebuild the dataset the site reads from the merged store."""
    out = dict(dataset)
    old = (stored or {}).get("funnel") or {}
    funnel = dict(old)
    funnel["ct_names_seen"] = max(HISTORICAL_NAMES, len(store))
    if isinstance(old.get("registrable_domains"), int):
        funnel["registrable_domains"] = old["registrable_domains"] + new_entries
    run_funnel = dataset.get("funnel") or {}
    if isinstance(run_funnel.get("brand_plus_lure"), int):
        funnel["brand_plus_lure"] = run_funnel["brand_plus_lure"]
    if isinstance(old.get("enriched"), int):
        funnel["enriched"] = old["enriched"] + new_entries

    entries = []
    by_domain = {}
    for row in (stored or {}).get("entries") or []:
        if isinstance(row, dict) and row.get("domain"):
            by_domain[row["domain"]] = row
    added = 0
    for row in dataset.get("entries") or []:
        if not isinstance(row, dict) or not row.get("domain"):
            continue
        if row["domain"] in by_domain:
            merged = dict(by_domain[row["domain"]])
            merged.update({k: v for k, v in row.items() if v not in (None, "", [])})
            by_domain[row["domain"]] = merged
        else:
            by_domain[row["domain"]] = row
            added += 1
    # a row survives only if the brand word sits at a label boundary in the name
    # that actually matched, so KV holds the same rows the page's rule would keep
    from watch_scan import brand_in_name
    kept = {}
    for domain, row in by_domain.items():
        token = row.get("brand_token") or row.get("brand_id") or ""
        if token and brand_in_name(token, domain):
            kept[domain] = row
    dropped = len(by_domain) - len(kept)
    by_domain = kept

    # a brand name inside a domain is not proof the domain is not the brand's:
    # the brand's own PKI domain, its foreign subsidiaries and its other TLDs all
    # carry the name. Only a row whose ownership came back "not theirs" is shown.
    from watch_acronym_rule import would_drop as age_rule
    from watch_ownership import check as ownership_check
    dropped_ownership = 0
    checked = 0
    for domain, row in list(by_domain.items()):
        verdict = row.get("ownership")
        if verdict not in ("theirs", "not_theirs", "unknown", "public_institution") and checked < MAX_OWNERSHIP_CHECKS:
            hint = (row.get("panel") or {}).get("ssl_issuer") if isinstance(row.get("panel"), dict) else None
            res = ownership_check(domain, row.get("brand_token") or row.get("brand_id"),
                                  row.get("brand_domain"), hint)
            verdict = res["ownership"]
            row["ownership"] = verdict
            row["ownership_why"] = res["why"]
            checked += 1
        if verdict != "not_theirs":
            by_domain.pop(domain)
            dropped_ownership += 1

    # every row carries the eight fields the card reads, with an explicit empty
    # value where we do not know it. cert_date is the certificate's own date and
    # never the domain's registration date: a certificate date that is really a
    # registration date would be a false statement on the card.
    # the age branch: a domain registered longer ago than the limit is not a fresh
    # impersonation, so it comes off the list (decided 2026-12-19, 730 days)
    dropped_age = 0
    for domain, row in list(by_domain.items()):
        hit, why = age_rule(row, AGE_LIMIT_DAYS)
        if hit:
            by_domain.pop(domain)
            dropped_age += 1

    stamp = today + "T00:00:00+00:00"
    official = brand_domains()
    for row in by_domain.values():
        token = row.get("brand_token") or row.get("brand_id") or ""
        row["brand"] = row.get("brand") or ""
        row["brand_domain"] = row.get("brand_domain") or official.get(token, "") or ""
        row["cert_date"] = row.get("first_seen_ct") or ""
        issuer = (row.get("panel") or {}).get("ssl_issuer") if isinstance(row.get("panel"), dict) else None
        row["issuer"] = issuer if isinstance(issuer, str) else ""
        row["source_url"] = row.get("source_url") or (
            "https://crtlog.com/api/v1/query?q=%s&limit=1000&offset=0" % token if token else "")
        lures = row.get("lures")
        row["lures"] = lures if isinstance(lures, list) else []
        if not isinstance(row.get("live_state"), dict):
            row["live_state"] = {"state": "unknown", "http": 0, "checked_at": stamp}
        missing = [k for k in CARD_FIELDS if k not in row]
        if missing:
            raise UploadError("entry %s is missing %s" % (row.get("domain"), ", ".join(missing)))
    entries = sorted(by_domain.values(),
                     key=lambda e: (e.get("state") != "listed", e.get("registered") or "", e.get("domain") or ""))
    entries = entries[:MAX_ENTRIES]
    funnel["listed"] = sum(1 for e in entries if e.get("state") == "listed")
    funnel["review"] = sum(1 for e in entries if e.get("state") == "review")

    out["generated_at"] = today + "T" + __import__("datetime").datetime.now(
        __import__("datetime").timezone.utc).strftime("%H:%M:%S+00:00")
    out["funnel"] = funnel
    out["entries"] = entries
    out["counts"] = {"listed": funnel["listed"], "review": funnel["review"]}
    out["watch"] = {
        "additive": True,
        "cursor": dataset.get("cursor_next") or 0,
        "brands_this_run": dataset.get("brands_this_run") or [],
        "historical_names": HISTORICAL_NAMES,
        "stored_names": len(store),
        "new_names_this_run": new_names,
        "seen_again_this_run": seen_again,
        "new_entries_this_run": added,
        "rows_dropped_by_brand_rule": dropped,
        "rows_dropped_by_ownership": dropped_ownership,
        "rows_dropped_by_age": dropped_age,
        "note": ("Names are kept once and never removed. ct_names_seen is the number of "
                 "names in the store, never less than the 15,288 the site showed before "
                 "the store existed."),
    }
    return out


# the uploader looks merge_dataset up in its own module, so replacing it here is
# what makes the push use the merge above
U.merge_dataset = merge_dataset

if __name__ == "__main__":
    raise SystemExit(U.main(sys.argv[1:]))
