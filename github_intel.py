"""
github_intel.py — GitHub lookup for the OSINT tool.

Two jobs:
  1. lookup_user(username)  -> the real account behind an exact username.
  2. search_users(name)     -> GitHub users whose full name matches a name.

Uses GitHub's public REST API, no key needed. Without a token the limit is
60 requests an hour per IP, and 10 searches a minute. Set GITHUB_TOKEN in the
environment to raise that to 5,000 an hour.

Public API:
    lookup_user(username) -> dict
    search_users(name, limit=10) -> dict
    format_user(dict) -> str
"""

from __future__ import annotations

import os
import json
import urllib.request
import urllib.parse
import urllib.error

API = "https://api.github.com"


def _headers():
    h = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "zeroxslam-osint",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        h["Authorization"] = "Bearer " + token
    return h


def _get(path, params=None):
    url = API + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers=_headers())
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read().decode("utf-8")), None
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None, "not_found"
        if e.code in (403, 429):
            return None, "rate_limited"
        return None, "http_%d" % e.code
    except Exception as exc:
        return None, "unavailable: %s" % exc


def _clean_user(u):
    return {
        "login": u.get("login"),
        "name": u.get("name"),
        "company": u.get("company"),
        "location": u.get("location"),
        "bio": u.get("bio"),
        "blog": u.get("blog"),
        "twitter": u.get("twitter_username"),
        "public_repos": u.get("public_repos"),
        "public_gists": u.get("public_gists"),
        "followers": u.get("followers"),
        "following": u.get("following"),
        "created_at": (u.get("created_at") or "")[:10],
        "updated_at": (u.get("updated_at") or "")[:10],
        "type": u.get("type"),
        "site_admin": u.get("site_admin"),
        "html_url": u.get("html_url"),
    }


def lookup_user(username):
    """Exact username -> account details, or a clear reason there is none."""
    username = (username or "").strip().lstrip("@")
    if not username:
        return {"ok": False, "error": "اكتب يوزر الأول"}
    data, err = _get("/users/" + urllib.parse.quote(username))
    if err == "not_found":
        return {"ok": True, "username": username, "exists": False,
                "note": "مفيش حساب باليوزر ده على جيت هاب"}
    if err:
        return {"ok": False, "username": username, "error": err}
    return {"ok": True, "username": username, "exists": True,
            "user": _clean_user(data)}


def search_users(name, limit=10):
    """Full name -> GitHub users whose profile name matches."""
    name = (name or "").strip()
    if not name:
        return {"ok": False, "error": "اكتب اسم الأول"}
    data, err = _get("/search/users",
                     {"q": name + " in:fullname", "per_page": max(1, min(limit, 30))})
    if err:
        return {"ok": False, "name": name, "error": err}
    items = [{"login": i.get("login"), "html_url": i.get("html_url"),
              "type": i.get("type")} for i in data.get("items", [])]
    return {"ok": True, "name": name, "total": data.get("total_count", 0),
            "items": items}


def format_user(res):
    if not res.get("ok"):
        return "=== github ===\n%s" % res.get("error", "")
    if not res.get("exists"):
        return "=== github: %s ===\n%s" % (res["username"], res["note"])
    u = res["user"]
    lines = ["=== github: %s ===" % u["login"],
             "name: %s" % (u["name"] or "-"),
             "company: %s" % (u["company"] or "-"),
             "location: %s" % (u["location"] or "-"),
             "bio: %s" % (u["bio"] or "-"),
             "blog: %s" % (u["blog"] or "-"),
             "twitter: %s" % (u["twitter"] or "-"),
             "repos: %s | followers: %s | following: %s" % (
                 u["public_repos"], u["followers"], u["following"]),
             "created: %s | updated: %s" % (u["created_at"], u["updated_at"]),
             "url: %s" % u["html_url"]]
    return "\n".join(lines)


def format_search(res):
    if not res.get("ok"):
        return "=== github search ===\n%s" % res.get("error", "")
    lines = ["=== github search: %s ===" % res["name"],
             "total: %s" % res["total"]]
    for i in res["items"]:
        lines.append("%s  %s" % (i["login"], i["html_url"]))
    if not res["items"]:
        lines.append("-")
    return "\n".join(lines)


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "search":
        print(format_search(search_users(sys.argv[2])))
    else:
        who = sys.argv[1] if len(sys.argv) > 1 else "torvalds"
        print(format_user(lookup_user(who)))
