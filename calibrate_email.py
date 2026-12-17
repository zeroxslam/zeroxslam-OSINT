"""
calibrate_email.py - keep only the holehe sites that answer, honestly.

Two passes:
  1. every module is asked about two addresses that cannot exist, in one pass.
     A module that says "not found" to both is answering, so it is kept.
     A module that says "found" to a nonsense address is broken and is out.
  2. the ones that gave no answer at all are asked once more, because a
     blocked request is not the same as a dead module.

A short blocklist of platforms that are adult, piracy, black-hat, cheat tools,
vaping/steroids, firearms or that could not be identified is applied first.

Writes email_sites.json in the format email_intel.py reads.
    python calibrate_email.py
"""
import json
import random
import string
import time

import httpx
import trio

from email_intel import _load_functions, _run_one

NOT_RESPECTABLE = {
    # adult
    "pornhub", "redtube", "xnxx", "xvideos", "babeshows",
    # piracy / warez
    "cracked_to", "demonforums",
    # black-hat marketing
    "cpaelites", "cpahero", "seoclerks",
    # game cheating tools
    "clashfarmer",
    # vaping / steroids
    "thevapingforum", "nattyornot", "biosmods",
    # firearms
    "armurerieauxerre",
    # could not be identified at all
    "blackworldforum", "thecardboard", "therianguide", "freiberg", "koditv",
    "bluegrassrivals",
}


def canary():
    return "zq%s@example.com" % "".join(random.choice(string.ascii_lowercase)
                                        for _ in range(12))


async def ask(funcs, emails, concurrency=20):
    out = {e: {} for e in emails}
    async with httpx.AsyncClient(timeout=15, follow_redirects=True,
                                 headers={"User-Agent": "Mozilla/5.0"}) as client:
        limit = trio.Semaphore(concurrency)

        async def one(func):
            name = getattr(func, "__name__", "?")
            for email in emails:
                async with limit:
                    out[email][name] = await _run_one(func, email, client, 15)

        async with trio.open_nursery() as nursery:
            for f in funcs:
                nursery.start_soon(one, f)
    return out


def answers_both(funcs, first, second, concurrency=20):
    """Modules that said not_found to both nonsense addresses."""
    c1, c2 = canary(), canary()
    out = trio.run(ask, funcs, [c1, c2], concurrency)
    keep, broken, silent = [], [], []
    for f in funcs:
        name = getattr(f, "__name__", "?")
        s1, s2 = out[c1][name]["status"], out[c2][name]["status"]
        if s1 == "not_found" and s2 == "not_found":
            keep.append(name)
        elif "found" in (s1, s2):
            broken.append(name)
        else:
            silent.append(name)
    return keep, broken, silent


if __name__ == "__main__":
    t0 = time.time()
    every = _load_functions()
    pool = [f for f in every if getattr(f, "__name__", "") not in NOT_RESPECTABLE]
    print("modules %d | not respectable %d | to calibrate %d"
          % (len(every), len(NOT_RESPECTABLE), len(pool)), flush=True)

    keep, broken, silent = answers_both(pool)
    print("first pass: kept %d, broken %d, no answer %d" % (len(keep), len(broken), len(silent)),
          flush=True)

    retry = [f for f in pool if getattr(f, "__name__", "") in silent]
    again, broken2, still = answers_both(retry) if retry else ([], [], [])
    # a module that answered "found" for a nonsense address is never brought back
    keep = sorted(set(keep) | (set(again) - set(broken) - set(broken2)))

    json.dump({"sites": keep,
               "canary_dropped": {"found": len(set(broken) | set(broken2)),
                                  "unknown": len(still)}},
              open("email_sites.json", "w", encoding="utf-8"), indent=1)
    print("kept %d | broken %s | no answer %d | %.0fs"
          % (len(keep), sorted(set(broken) | set(broken2)), len(still), time.time() - t0))
