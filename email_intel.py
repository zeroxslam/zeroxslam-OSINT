"""
email_intel.py — Email -> registered accounts.

Uses the same technique as Holehe: for each site, submit the address to its
"forgot password" flow and read the answer. Nothing is guessed: a site is
"found" only when the site itself says the account exists, and "unknown" when
the site blocks us or answers something we cannot read.

Requires:  pip install holehe
Optional:  nothing else.

Public API:
    check_email(email, timeout=15, concurrency=25) -> dict
"""

from __future__ import annotations

import json
import os
import re

import httpx
import trio

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")

_TRIED = None
_CALIBRATED = None


def _calibrated_names():
    """The sites that answered a nonsense address with "not found" (calibrate_email.py).

    When the file is there, only those sites are asked, and the canary pass is
    skipped: a site that cannot answer was already dropped, so one pass is
    enough and the check takes half the time.
    """
    global _CALIBRATED
    if _CALIBRATED is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "email_sites.json")
        try:
            with open(path, encoding="utf-8") as f:
                _CALIBRATED = set(json.load(f).get("sites") or [])
        except Exception:
            _CALIBRATED = set()
    return _CALIBRATED


def is_email(value: str) -> bool:
    return bool(EMAIL_RE.match((value or "").strip()))


def _load_functions():
    """Import every holehe site module once and return the callables."""
    global _TRIED
    if _TRIED is None:
        try:
            from holehe.core import import_submodules, get_functions
        except Exception as exc:  # holehe not installed
            raise RuntimeError(
                "holehe is not installed. Run: pip install holehe"
            ) from exc
        modules = import_submodules("holehe.modules")
        _TRIED = get_functions(modules)
    return _TRIED


async def _run_one(func, email, client, timeout, attempts=2):
    """One site, one email. A timeout or a transport error is tried once more
    before the site is written off; the pressure stays low (see concurrency),
    and nothing here turns a retry into an answer."""
    out = []
    for attempt in range(attempts):
        out = []
        try:
            with trio.move_on_after(timeout):
                await func(email, client, out)
        except (httpx.TimeoutException, httpx.TransportError):
            out = []
        except Exception:
            out = []
            break
        if out:
            break
    if not out:
        return {"site": getattr(func, "__name__", "unknown"),
                "status": "unknown", "note": "no answer"}
    item = out[0]
    site = item.get("name") or getattr(func, "__name__", "unknown")
    exists = item.get("exists")
    if exists is True:
        status, note = "found", "account exists"
    elif exists is False:
        status, note = "not_found", "no account"
    else:
        status, note = "unknown", "site blocked or unclear answer"
    if item.get("rateLimit"):
        status, note = "unknown", "rate limited"
    extra = []
    if item.get("emailrecovery"):
        extra.append("recovery email: %s" % item["emailrecovery"])
    if item.get("phoneNumber"):
        extra.append("recovery phone: %s" % item["phoneNumber"])
    if item.get("others"):
        extra.append(str(item["others"]))
    return {"site": site, "status": status, "note": "; ".join(extra) or note}


async def _run_all(emails, timeout, concurrency):
    """Run every site module against each email in `emails`.

    Returns {email: [result, ...]}. Running a canary address (one that cannot
    have accounts anywhere) alongside the real one lets us drop any site whose
    module answers "exists" for the canary: that site is broken or has changed
    its page, and its answer cannot be trusted for the real address either.
    """
    funcs = _load_functions()
    keep = _calibrated_names()
    if keep:
        funcs = [f for f in funcs if getattr(f, "__name__", "") in keep]
    buckets = {e: [] for e in emails}
    limit = trio.Semaphore(concurrency)

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=True,
        headers={"User-Agent": "Mozilla/5.0"},
    ) as client:

        async def worker(func, email):
            async with limit:
                r = await _run_one(func, email, client, timeout)
                buckets[email].append(r)

        async with trio.open_nursery() as nursery:
            for func in funcs:
                for email in emails:
                    nursery.start_soon(worker, func, email)

    return buckets


def check_email(email: str, timeout: int = 15, concurrency: int = 12) -> dict:
    """Check one email address. Blocking; call it from a worker thread."""
    email = (email or "").strip()
    if not is_email(email):
        return {"ok": False, "error": "صيغة الإيميل غلط", "email": email}

    # fail here, with the one line that fixes it, rather than inside the run
    try:
        _load_functions()
    except Exception as exc:
        return {"ok": False, "error": str(exc), "email": email}

    canary = "zq%s@example.com" % "".join(
        __import__("random").choice("abcdefghijklmnopqrstuvwxyz0123456789")
        for _ in range(12))

    try:
        # The canary always runs beside the real address, in the same pass:
        # a site that says "exists" for an address nobody could have
        # registered is broken, and its answer for the real one is worthless.
        both = trio.run(_run_all, [canary, email], timeout, concurrency)
        broken = {r["site"] for r in both[canary] if r["status"] == "found"}
        tb = both
    except Exception as exc:
        return {"ok": False, "error": "فشل التشغيل: %s" % exc, "email": email}

    raw = tb[email]
    for r in raw:
        if r["site"] in broken:
            r["status"] = "unknown"
            r["note"] = "الموقع بيرد غلط (اتأكدنا بإيميل وهمي)"

    raw.sort(key=lambda r: (r["status"] != "found", r["site"].lower()))
    found = [r for r in raw if r["status"] == "found"]
    not_found = [r for r in raw if r["status"] == "not_found"]
    unknown = [r for r in raw if r["status"] == "unknown"]

    return {
        "ok": True,
        "email": email,
        "checked": len(raw),
        "found": found,
        "not_found": not_found,
        "unknown": unknown,
        "unreliable": sorted(broken),
        "summary": {
            "found": len(found),
            "not_found": len(not_found),
            "unknown": len(unknown),
        },
    }


def format_report(result: dict) -> str:
    """Plain text report, Arabic labels, for the result box."""
    if not result.get("ok"):
        return "=== %s ===\n%s" % (result.get("email", ""), result.get("error", ""))
    lines = ["=== %s ===" % result["email"],
             "checked: %d sites" % result["checked"],
             "found: %d | not found: %d | unknown: %d" % (
                 result["summary"]["found"],
                 result["summary"]["not_found"],
                 result["summary"]["unknown"]),
             ""]
    if result["found"]:
        lines.append("-- accounts found --")
        for r in result["found"]:
            lines.append("+ %s%s" % (r["site"], ("  (%s)" % r["note"]) if r["note"] != "account exists" else ""))
        lines.append("")
    lines.append("-- not found --")
    lines.append(", ".join(r["site"] for r in result["not_found"]) or "-")
    lines.append("")
    lines.append("-- unknown (blocked or unclear) --")
    lines.append(", ".join(r["site"] for r in result["unknown"]) or "-")
    return "\n".join(lines)


if __name__ == "__main__":
    import sys, time
    addr = sys.argv[1] if len(sys.argv) > 1 else "test@example.com"
    t0 = time.time()
    res = check_email(addr)
    print(format_report(res))
    print("\n[%.1fs]" % (time.time() - t0))
