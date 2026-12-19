"""watch_upload.py — push the certificate-watch dataset to the CheckLink site.

The site keeps a frozen copy of this dataset inside index.html. This module hands the
same JSON to the small Cloudflare Worker the site reads on load, so the numbers on the
page move when the tool runs again, without a redeploy.

The token is never in this file: it comes from the environment.

    Windows (cmd):   set CHECKLINK_WATCH_TOKEN=...
    Kali / Linux:    export CHECKLINK_WATCH_TOKEN=...

    python watch_upload.py --file watch_dataset.json
    python watch_upload.py --file watch_dataset.json --dry-run

The run is additive. Every certificate name the scan sees is merged into a name
store the Worker keeps, with the date we first saw it and the date we last saw
it. The dataset the site reads is rebuilt from that store, so a quiet day adds
nothing and a good day only ever moves the number up.

Exit codes: 0 pushed (or dry-run OK), 1 refused, 2 could not reach the Worker,
3 no source answered so nothing was sent (the site keeps what it shows).
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
from typing import Any

import requests

WATCH_URL = os.environ.get(
    "CHECKLINK_WATCH_URL",
    "https://checklink-watch.elmarakbyeyad.workers.dev",
)
TOKEN_ENV = "CHECKLINK_WATCH_TOKEN"
TIMEOUT = 30
MAX_ENTRIES = 5000
# Names counted before the name store existed. The page's 15,288 came from three
# sources whose individual names were never kept, so they cannot be re-listed.
# The number shown is the floor OR the store, whichever is larger: the store is
# the truth once it holds more than the old count, and the old count keeps the
# number from ever dropping below what the site already showed.
HISTORICAL_NAMES = 15288
MAX_BYTES = 8 * 1024 * 1024


class UploadError(Exception):
    """Raised when the Worker refuses the dataset; the message is the Worker's own reason."""


class SourceMissing(UploadError):
    """The scan ran without one of its sources, so its numbers are incomplete."""


def _check_shape(data: Any) -> str:
    """The same shape the Worker checks. Empty string means it looks right."""
    if not isinstance(data, dict):
        return "the dataset must be a JSON object"
    if data.get("version") != 1:
        return "version must be 1"
    if not isinstance(data.get("generated_at"), str) or not data["generated_at"].strip():
        return "generated_at must be an ISO date string"
    entries = data.get("entries")
    if not isinstance(entries, list):
        return "entries must be a list"
    if len(entries) > MAX_ENTRIES:
        return f"too many entries ({len(entries)}), the Worker takes at most {MAX_ENTRIES}"
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            return f"entries[{i}] must be an object"
        if not isinstance(e.get("domain"), str) or not e["domain"].strip():
            return f"entries[{i}].domain must be a non-empty string"
        if e.get("state") not in (None, "listed", "review"):
            return f"entries[{i}].state must be listed or review"
    return ""


def load_dataset(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    problem = _check_shape(data)
    if problem:
        raise UploadError(f"{path}: {problem}")
    return data


def upload(dataset: dict, token: str | None = None, url: str | None = None) -> dict:
    """POST the dataset to the Worker and return its answer."""
    token = token or os.environ.get(TOKEN_ENV, "")
    if not token:
        raise UploadError(
            f"{TOKEN_ENV} is not set. Set it in the environment; never put it in the repo."
        )
    body = json.dumps(dataset, ensure_ascii=False).encode("utf-8")
    if len(body) > MAX_BYTES:
        raise UploadError(f"the dataset is {len(body)} bytes, the Worker takes at most {MAX_BYTES}")

    target = (url or WATCH_URL).rstrip("/")
    try:
        resp = requests.post(
            target,
            data=body,
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "X-Watch-Token": token,
            },
            timeout=TIMEOUT,
        )
    except requests.RequestException as exc:
        raise ConnectionError(f"could not reach {target}: {exc}") from exc

    try:
        answer = resp.json()
    except ValueError:
        raise UploadError(f"the Worker answered {resp.status_code} with something that is not JSON")

    if resp.status_code != 200 or not answer.get("ok"):
        raise UploadError(answer.get("error") or f"the Worker answered {resp.status_code}")
    return answer


def fetch_meta(url: str | None = None) -> dict:
    """What the Worker currently holds, without downloading the whole dataset."""
    target = (url or WATCH_URL).rstrip("/") + "/?meta=1"
    try:
        resp = requests.get(target, timeout=TIMEOUT)
    except requests.RequestException as exc:
        raise ConnectionError(f"could not reach {target}: {exc}") from exc
    try:
        return resp.json()
    except ValueError:
        raise UploadError(f"the Worker answered {resp.status_code} with something that is not JSON")


def fetch_full(url: str | None = None) -> dict:
    """The dataset the Worker holds right now, so a bad run can be compared against it."""
    target = (url or WATCH_URL).rstrip("/") + "/"
    resp = requests.get(target, timeout=TIMEOUT)
    return resp.json()


def fetch_names(url: str | None = None, token: str | None = None) -> dict:
    """The name store the Worker holds: {name: [first_seen, last_seen]}."""
    token = token or os.environ.get(TOKEN_ENV, "")
    target = (url or WATCH_URL).rstrip("/") + "/?names=1"
    try:
        resp = requests.get(target, headers={"X-Watch-Token": token}, timeout=TIMEOUT)
    except requests.RequestException as exc:
        raise ConnectionError(f"could not reach {target}: {exc}") from exc
    if resp.status_code != 200:
        try:
            why = resp.json().get("error") or resp.status_code
        except ValueError:
            why = resp.status_code
        raise UploadError(f"could not read the name store: {why}")
    store = resp.json().get("names")
    return store if isinstance(store, dict) else {}


def push_names(store: dict, url: str | None = None, token: str | None = None) -> dict:
    token = token or os.environ.get(TOKEN_ENV, "")
    target = (url or WATCH_URL).rstrip("/") + "/?names=1"
    body = json.dumps({"names": store}, ensure_ascii=False).encode("utf-8")
    if len(body) > MAX_BYTES:
        raise UploadError(f"the name store is {len(body)} bytes, the Worker takes at most {MAX_BYTES}")
    try:
        resp = requests.post(target, data=body,
                             headers={"Content-Type": "application/json; charset=utf-8",
                                      "X-Watch-Token": token},
                             timeout=TIMEOUT)
    except requests.RequestException as exc:
        raise ConnectionError(f"could not reach {target}: {exc}") from exc
    try:
        answer = resp.json()
    except ValueError:
        raise UploadError(f"the Worker answered {resp.status_code} with something that is not JSON")
    if resp.status_code != 200 or not answer.get("ok"):
        raise UploadError(answer.get("error") or f"the Worker answered {resp.status_code}")
    return answer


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
    if isinstance(old.get("brand_plus_lure"), int):
        funnel["brand_plus_lure"] = old["brand_plus_lure"] + new_entries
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
        "note": ("Names are kept once and never removed. ct_names_seen is the number of "
                 "names in the store, never less than the 15,288 the site showed before "
                 "the store existed."),
    }
    return out


def guard(dataset: dict, url: str | None = None, min_ratio: float = 0.5, force: bool = False) -> None:
    """Refuse to overwrite good numbers with an empty, shrunken or one-legged run."""
    if dataset.get("publish_ok") is False:
        missing = ", ".join(dataset.get("legs_missing") or []) or "a source"
        raise SourceMissing(
            "this scan is missing a source (%s), so its numbers are incomplete; "
            "keeping the data the Worker already holds" % missing)
    if not dataset.get("entries"):
        raise UploadError("the new dataset has no entries; refusing to overwrite what the Worker holds")
    new_names = (dataset.get("funnel") or {}).get("ct_names_seen")
    if force:
        return
    try:
        stored = fetch_full(url)
    except Exception:
        return  # nothing to compare against; the POST itself will fail loudly if the Worker is down
    old_names = (stored.get("funnel") or {}).get("ct_names_seen")
    if not isinstance(new_names, int) or not isinstance(old_names, int) or old_names <= 0:
        return
    if new_names < old_names * min_ratio:
        raise UploadError(
            "the new scan saw %d certificate names, %.0f%% of the %d the Worker holds now; "
            "refusing to replace good numbers with a shrunken run (use --force to override)"
            % (new_names, 100.0 * new_names / old_names, old_names))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Push the certificate-watch dataset to the CheckLink site.")
    ap.add_argument("--file", help="JSON file with the dataset (version 1)")
    ap.add_argument("--url", default=None, help="Worker URL (default: built in, or CHECKLINK_WATCH_URL)")
    ap.add_argument("--dry-run", action="store_true", help="check the file and print what would be sent")
    ap.add_argument("--meta", action="store_true", help="only show what the Worker holds now")
    ap.add_argument("--min-ratio", type=float, default=0.5,
                    help="refuse if the new run sees less than this share of the stored names (default 0.5)")
    ap.add_argument("--force", action="store_true", help="push even if the guard would refuse")
    ap.add_argument("--names-file", default=None,
                    help="the names this scan saw (watch_scan.py --names-out); merged into the store")
    ap.add_argument("--no-merge", action="store_true",
                    help="push the scan as it is, without merging (for a first baseline or a test)")
    args = ap.parse_args(argv)

    try:
        if args.meta:
            info = fetch_meta(args.url)
            print(json.dumps(info, ensure_ascii=False, indent=2))
            return 0 if info.get("ok") else 1

        if not args.file:
            ap.error("--file is required unless you pass --meta")

        dataset = load_dataset(args.file)
        summary = {
            "file": args.file,
            "generated_at": dataset.get("generated_at"),
            "entries": len(dataset["entries"]),
            "counts": dataset.get("counts"),
        }
        if args.dry_run:
            print("dry run, nothing sent:")
            print(json.dumps(summary, ensure_ascii=False, indent=2))
            return 0

        if args.names_file and not args.no_merge:
            seen_doc = json.load(open(args.names_file, "r", encoding="utf-8"))
            seen = seen_doc.get("names") or {}
            if not isinstance(seen, dict):
                raise UploadError(f"{args.names_file}: names must be an object")
            today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
            store = fetch_names(args.url)
            before = len(store)
            store, new_names, seen_again = merge_names(store, seen, today)
            try:
                stored = fetch_full(args.url)
            except Exception:
                stored = None
            merged = merge_dataset(dataset, stored, store, len(dataset.get("entries") or []),
                                   new_names, seen_again, today)
            guard(merged, args.url, min_ratio=args.min_ratio, force=args.force)
            push_names(store, args.url)
            answer = upload(merged, url=args.url)
            print("names: %d stored before, %d now (+%d new, %d seen again)"
                  % (before, len(store), new_names, seen_again), file=sys.stderr)
            print("pushed:")
            print(json.dumps(answer, ensure_ascii=False, indent=2))
            return 0

        guard(dataset, args.url, min_ratio=args.min_ratio, force=args.force)
        answer = upload(dataset, url=args.url)
        print("pushed:")
        print(json.dumps(answer, ensure_ascii=False, indent=2))
        return 0
    except SourceMissing as exc:
        print(f"source down, kept previous data: {exc}", file=sys.stderr)
        return 3
    except UploadError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    except ConnectionError as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
