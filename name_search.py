"""
name_search.py - turn a display name into handle guesses, then look for them.

This is the bridge between the two halves of the tool: the name side and the
username side. Give it "Eyad Hassan" and it builds the handles a person
actually uses (eyadhassan, eyad.hassan, eyadh, ...), then checks each one
against the major sites in data.json.

Every hit is a real HTTP answer from the site. A site that cannot answer is
counted as "no answer", never as "not found".

    python3 name_search.py "Eyad Hassan"
"""

import re
import unicodedata

import username_check

# The sites worth checking for every variant. Checking all 481 for each of
# ten variants would be thousands of requests; these are the ones a person
# almost always has, and the rest stay available through username_check.
MAJOR = [
    "GitHub", "Instagram", "Twitter", "Reddit", "TikTok", "YouTube",
    "Pinterest", "Twitch", "Spotify", "Telegram", "Medium", "tumblr",
    "SoundCloud", "DeviantArt", "Behance", "Dribbble", "Flickr", "Vimeo",
    "GitLab", "Patreon", "Keybase", "About.me", "Linktree", "threads",
    "Bluesky", "HackerNews", "Kaggle", "Codepen", "npm", "PyPi",
    "BitBucket", "Gravatar", "ProductHunt", "VK", "Snapchat", "Discord",
    "Roblox", "Duolingo", "Chess", "Strava", "GoodReads", "Letterboxd",
    "last.fm", "Bandcamp",
]

DEFAULT_VARIANTS = 8
DEFAULT_THREADS = 24


def _clean(text):
    """Lowercase, strip accents, keep latin letters and digits only."""
    text = unicodedata.normalize("NFKD", text or "")
    text = "".join(c for c in text if not unicodedata.combining(c))
    text = text.lower()
    text = re.sub(r"[^a-z0-9 ]+", " ", text)
    return " ".join(text.split())


def variants(display_name, limit=DEFAULT_VARIANTS):
    """Handle guesses for a display name, most likely first."""
    parts = _clean(display_name).split()
    if not parts:
        return []
    first, last = parts[0], parts[-1]
    middle = parts[1] if len(parts) > 2 else ""

    guesses = []
    if len(parts) == 1:
        guesses = [first, first + "1", first + "_"]
    else:
        guesses = [
            first + last,
            first + "." + last,
            first + "_" + last,
            first + "-" + last,
            first,
            last + first,
            first + last[0],
            first[0] + last,
            last,
        ]
        if middle:
            guesses.insert(4, first + middle + last)

    out, seen = [], set()
    for g in guesses:
        if 3 <= len(g) <= 24 and g not in seen:
            seen.add(g)
            out.append(g)
        if len(out) >= limit:
            break
    return out


def search_name(display_name, site_names=None, variant_limit=DEFAULT_VARIANTS,
                threads=DEFAULT_THREADS, proxy=None):
    """Check every variant against the major sites.

    Returns:
        name, variants[], results[{variant, found[], checked, no_answer}],
        best (the variant with the most hits, or None)
    """
    table = username_check.load_sites()
    wanted = site_names or MAJOR
    subset = {n: table[n] for n in wanted if n in table}

    out = {"name": (display_name or "").strip(), "variants": [], "results": [],
           "best": None}
    if not subset:
        return out

    for variant in variants(display_name, variant_limit):
        res = username_check.check_username(variant, sites=subset,
                                            threads=threads, proxy=proxy)
        out["variants"].append(variant)
        out["results"].append({
            "variant": variant,
            "found": res["found"],
            "checked": res["checked"],
            "no_answer": len(res["errors"]),
        })

    scored = [r for r in out["results"] if r["found"]]
    if scored:
        out["best"] = max(scored, key=lambda r: len(r["found"]))["variant"]
    return out


def as_text(result):
    if not result["variants"]:
        return "no usable name given (latin letters only)"
    lines = ["=== %s ===" % result["name"], ""]
    lines.append("variants checked: %d  on %d sites each"
                 % (len(result["variants"]), len(result["results"][0]["found"])
                    and len(result["results"][0]["found"]) or 0))
    total = sum(len(r["found"]) for r in result["results"])
    lines.append("total hits      : %d" % total)
    if result["best"]:
        lines.append("most likely     : %s" % result["best"])
    for row in result["results"]:
        lines.append("")
        lines.append("  %-22s %d found%s" % (
            row["variant"], len(row["found"]),
            "" if not row["no_answer"] else "  (%d no answer)" % row["no_answer"]))
        for hit in row["found"][:12]:
            lines.append("      %-20s %s" % (hit["site"][:20], hit["url"]))
        if len(row["found"]) > 12:
            lines.append("      ... %d more" % (len(row["found"]) - 12))
    return "\n".join(lines)


if __name__ == "__main__":
    import sys

    who = " ".join(sys.argv[1:]).strip()
    if not who:
        print('usage: python3 name_search.py "First Last"')
    else:
        print(as_text(search_name(who)))
