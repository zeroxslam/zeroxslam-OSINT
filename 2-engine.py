import re
import requests

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120 Safari/537.36"
}


def check_site(name, info, username, proxy=None):
    """Returns (name, url, status). status: found / not found / error / invalid.

    proxy: optional, e.g. "http://127.0.0.1:8080" or "socks5://127.0.0.1:9050"
           (SOCKS needs:  pip install requests[socks])
    """
    url = info["url"].format(username)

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

    return name, url, "found"
