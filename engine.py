import re
import requests

BLOCK_MARKERS = (
    "just a moment",
    "checking your browser",
    "cf-browser-verification",
    "attention required",
    "enable javascript and cookies to continue",
    "are you a robot",
    "access denied",
    "unusual traffic",
)


def looks_blocked(text):
    """True when the body is an anti-bot challenge, not a profile page."""
    low = (text or "")[:200000].lower()
    return any(marker in low for marker in BLOCK_MARKERS)


HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120 Safari/537.36"
}


IG_CRAWLER_HEADERS = {
    "User-Agent": "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
    "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}
IG_OG_TITLE = re.compile(r'property="og:title"\s+content="([^"]*)"')


def check_instagram(username, proxy=None):
    """Instagram decided by its own profile page, not by a mirror.

    The data file used to probe imginn.com, which now answers 403 to everything,
    so Instagram came back "error" for every username and a real account was
    never reported. Instagram itself answers a real handle with the account's
    name in og:title when the request looks like a link preview, and a handle
    that does not exist with an empty shell.
    """
    url = "https://instagram.com/%s" % username
    try:
        r = requests.get("https://www.instagram.com/%s/" % username,
                         headers=IG_CRAWLER_HEADERS, timeout=10,
                         proxies={"http": proxy, "https": proxy} if proxy else None)
    except requests.RequestException:
        return "error"
    if r.status_code in (403, 429) or r.status_code >= 500:
        return "error"
    body = r.text or ""
    if looks_blocked(body):
        return "error"
    shown = IG_OG_TITLE.search(body)
    name = (shown.group(1) if shown else "").strip().lower()
    if name and "log in" not in name:
        return "found"
    if r.status_code == 200:
        return "not found"
    return "error"


def check_site(name, info, username, proxy=None):
    """Returns (name, url, status). status: found / not found / error / invalid.

    proxy: optional, e.g. "http://127.0.0.1:8080" or "socks5://127.0.0.1:9050"
           (SOCKS needs:  pip install requests[socks])
    """
    url = info["url"].format(username)

    # Instagram answers its own page; the mirror in the data file is dead
    if name.lower() == "instagram":
        return name, url, check_instagram(username, proxy=proxy)

    # 1) is the username valid for this site?
    regex = info.get("regexCheck")
    if regex and not re.search(regex, username):
        return name, url, "invalid"

    # 2) build the request
    types = info["errorType"]
    if isinstance(types, str):
        types = [types]
    probe = info.get("urlProbe", info["url"]).format(username)
    headers = {**HEADERS, **info.get("headers", {})}
    follow = "response_url" not in types          # response_url needs redirects off
    proxies = {"http": proxy, "https": proxy} if proxy else None

    try:
        r = requests.get(probe, headers=headers, timeout=10,
                         allow_redirects=follow, proxies=proxies)
    except requests.RequestException:
        return name, url, "error"

    # blocked / rate-limited / server trouble -> we cannot know
    if r.status_code in (403, 429) or r.status_code >= 500:
        return name, url, "error"

    # a 200 that is really a challenge page says nothing about the username
    if looks_blocked(r.text):
        return name, url, "error"

    # 3) check by error type
    for t in types:
        if t == "status_code":
            if not (200 <= r.status_code < 300):
                return name, url, "not found"
        elif t == "message":
            msgs = info.get("errorMsg", [])
            if isinstance(msgs, str):
                msgs = [msgs]
            if any(m in r.text for m in msgs):
                return name, url, "not found"
        elif t == "response_url":
            if not (200 <= r.status_code < 300):
                return name, url, "not found"

    # 4) several sites answer 200 with the very same page for every username,
    # real or not. Ask such a site about a name nobody can have: if the answer
    # is byte-for-byte the same page, the site cannot tell us anything and
    # "found" would be a lie, so it is reported as unknown instead.
    if _same_page_for_any_name(name, info, username, r.text, proxy):
        return name, url, "error"

    return name, url, "found"


SOFT404_NAME = "zzq9x8v7n0suchuser"
_SOFT404_CACHE = {}


def _page_title(text):
    found = re.search(r"<title[^>]*>(.*?)</title>", text or "", re.S | re.I)
    return re.sub(r"\s+", " ", found.group(1)).strip().lower() if found else ""


def _same_page(body_a, name_a, body_b, name_b):
    """True when two responses are the same page apart from per-request noise.

    An exact hash does not work: these pages carry a token or a timestamp that
    changes on every request, and the requested name itself appears in the
    markup. Taking the names out and comparing what is left, plus the title,
    does work - a real profile and a "no such user" page never agree on both.
    """
    if not body_a or not body_b:
        return False
    a = body_a.replace(name_a, "") if name_a else body_a
    b = body_b.replace(name_b, "") if name_b else body_b
    return len(a) == len(b) and _page_title(body_a) == _page_title(body_b)


def _same_page_for_any_name(name, info, username, body, proxy=None):
    """True when this site serves the identical page for a name nobody can have."""
    cached = _SOFT404_CACHE.get(name)
    if cached is not None:
        return cached
    verdict = False
    # Only small answers are worth judging this way. A big page is rendered
    # per request with tokens and scripts, so two of them rarely match even
    # when they say the same thing, and a false "unknown" is its own harm.
    if SOFT404_NAME != username and len(body or "") <= 20000:
        regex = info.get("regexCheck")
        if not regex or re.search(regex, SOFT404_NAME):
            probe = info.get("urlProbe", info["url"]).format(SOFT404_NAME)
            types = info.get("errorType") or []
            if isinstance(types, str):
                types = [types]
            try:
                r = requests.get(probe, headers={**HEADERS, **info.get("headers", {})},
                                 timeout=10, allow_redirects="response_url" not in types,
                                 proxies={"http": proxy, "https": proxy} if proxy else None)
                verdict = _same_page(r.text, SOFT404_NAME, body, username)
            except requests.RequestException:
                verdict = False
    _SOFT404_CACHE[name] = verdict
    return verdict
