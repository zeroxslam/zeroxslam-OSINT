"""
ip_lookup.py - IP and domain lookup for the zeroxslam OSINT tool.

Looks up one address (or several, separated by spaces or commas) and returns
real data only. If the source cannot answer, the status is "unavailable" -
never a made-up or empty "clean" result.

Data source: a small Cloudflare Worker (PROXY_DEFAULT below) that answers with
real city-level data. Its address is set here so the tool works with no setup;
the IPINFO_PROXY and IPINFO_PROXY_KEY environment variables still override it.
There is no key to hide: the Worker limits how many requests one address can
make instead. Without the proxy it falls back to ipinfo.io directly, and
IPINFO_TOKEN is sent there as a Bearer token.

On top of that the tool runs four extra checks against free sources that need
no key, and each one stands on its own:

  reverse DNS  - the PTR name published for the address
  network      - the network's own name, its range and the abuse contact (RDAP)
  usage        - whether the address is hosting, VPN, mobile, proxy or Tor,
                 from ipquery.io, which reports those flags itself
  blocklist    - DNSBL lookups over DNS, each list checked against its own
                 published test entry first so a list that refuses this
                 resolver is reported as unavailable instead of clean

A source that cannot answer prints "unavailable" with the reason. The blocklist
lookups use the DNS code in domain_intel.py, which must sit in the same folder;
without it that one line says so and the rest still works.

Run it alone:
    python3 ip_lookup.py 8.8.8.8
    python3 ip_lookup.py google.com 1.1.1.1
    python3 ip_lookup.py --gui
"""

import concurrent.futures
import ipaddress
import json
import os
import socket
import urllib.error
import urllib.parse
import urllib.request

API_FREE = "https://ipinfo.io/{q}/json"
API_ME = "https://ipinfo.io/json"
TOKEN_ENV = "IPINFO_TOKEN"
PROXY_ENV = "IPINFO_PROXY"
PROXY_KEY_ENV = "IPINFO_PROXY_KEY"
PROXY_DEFAULT = "https://ipinfo-proxy.elmarakbyeyad.workers.dev"
RDAP_IP = "https://rdap.org/ip/{ip}"
IPQUERY = "https://api.ipquery.io/{ip}"
TIMEOUT = 12
USER_AGENT = "zeroxslam-osint/1.0"

_cache = {}

try:                    # the DNSBL lookups live in domain_intel.py, same folder
    import domain_intel
except ImportError:
    domain_intel = None


class LookupError(Exception):
    pass


# --------------------------------------------------------------- small helpers
def flag_for(code):
    """'US' -> the flag emoji, '' when the code is not two letters."""
    code = (code or "").strip().upper()
    if len(code) != 2 or not code.isalpha():
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in code)


def _token():
    return (os.environ.get(TOKEN_ENV) or "").strip()


def _get_json(url, extra_headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "application/json"})
    token = _token()
    if token:
        req.add_header("Authorization", "Bearer " + token)
    for k, v in (extra_headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            body = r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise LookupError("rate limit reached, try again later")
        if e.code == 401:
            raise LookupError("token rejected")
        raise LookupError("source returned HTTP %s" % e.code)
    except urllib.error.URLError as e:
        raise LookupError("no connection (%s)" % (e.reason,))
    except socket.timeout:
        raise LookupError("timed out")
    try:
        return json.loads(body)
    except ValueError:
        raise LookupError("source did not return JSON")


# ------------------------------------------------------- extra checks (free)
def _ptr_name(ip):
    """(name, error) for the reverse DNS record of one address."""
    try:
        name, _aliases, _addrs = socket.gethostbyaddr(ip)
        return name.rstrip("."), ""
    except socket.herror:
        return "", "no reverse record published"
    except (socket.gaierror, OSError) as e:
        detail = getattr(e, "strerror", None) or str(e) or "lookup failed"
        return "", "could not ask (%s)" % detail


def _rdap_net(ip):
    """The network's own name, range and abuse contact, from RDAP."""
    out = {"ok": False, "error": "", "name": "", "handle": "", "range": "",
           "abuse_name": "", "abuse_email": ""}
    try:
        data = _get_json(RDAP_IP.format(ip=urllib.parse.quote(ip)))
    except LookupError as e:
        out["error"] = str(e)
        return out
    if not isinstance(data, dict):
        out["error"] = "unexpected reply"
        return out
    out["name"] = str(data.get("name", "") or "")
    out["handle"] = str(data.get("handle", "") or "")
    start, end = str(data.get("startAddress", "") or ""), str(data.get("endAddress", "") or "")
    if start and end:
        out["range"] = "%s - %s" % (start, end)

    def walk(entities):
        for ent in entities or []:
            roles = [str(r).lower() for r in (ent.get("roles") or [])]
            name = email = ""
            card = ent.get("vcardArray")
            if isinstance(card, list) and len(card) > 1:
                for item in card[1]:
                    if isinstance(item, list) and len(item) > 3:
                        if item[0] == "fn":
                            name = str(item[3])
                        elif item[0] == "email":
                            email = str(item[3])
            if "abuse" in roles and (email or name):
                yield name, email
            for got in walk(ent.get("entities")):
                yield got

    for name, email in walk(data.get("entities")):
        out["abuse_name"], out["abuse_email"] = name, email
        break
    out["ok"] = True
    return out


USAGE_FLAGS = (
    ("is_datacenter", "hosting / datacenter"),
    ("is_vpn", "VPN"),
    ("is_mobile", "mobile"),
    ("is_proxy", "proxy"),
    ("is_tor", "Tor exit"),
)


def _usage(ip):
    """Hosting, VPN, mobile, proxy or Tor, from the source that reports it."""
    out = {"ok": False, "error": "", "flags": [], "risk": None,
           "source": "ipquery.io"}
    try:
        data = _get_json(IPQUERY.format(ip=urllib.parse.quote(ip)))
    except LookupError as e:
        out["error"] = str(e)
        return out
    risk = data.get("risk") if isinstance(data, dict) else None
    if not isinstance(risk, dict) or not risk:
        out["error"] = "the source sent no flags for this address"
        return out
    out["flags"] = [label for key, label in USAGE_FLAGS if risk.get(key) is True]
    if isinstance(risk.get("risk_score"), (int, float)):
        out["risk"] = risk["risk_score"]
    out["ok"] = True
    return out


def _dnsbl(ip):
    """Blocklist status, through domain_intel.py."""
    if domain_intel is None:
        return {"status": "unavailable", "ok": False, "data": {},
                "error": "domain_intel.py not found next to this file"}
    try:
        return domain_intel.dnsbl_ip(ip)
    except Exception as e:
        return {"status": "unavailable", "ok": False, "data": {},
                "error": "the blocklist check failed (%s)" % e}


def _ipapi(ip):
    """ip-api.com: ISP, organisation, AS number and its own proxy/hosting flags."""
    data = _get_json("http://ip-api.com/json/%s?fields=status,message,country,regionName,"
                     "city,zip,lat,lon,timezone,isp,org,as,mobile,proxy,hosting,query"
                     % urllib.parse.quote(ip))
    if not isinstance(data, dict) or data.get("status") != "success":
        return {"ok": False, "error": (data or {}).get("message") or "no answer"}
    return {"ok": True, "isp": data.get("isp", ""), "org": data.get("org", ""),
            "as": data.get("as", ""), "country": data.get("country", ""),
            "region": data.get("regionName", ""), "city": data.get("city", ""),
            "timezone": data.get("timezone", ""),
            "lat": data.get("lat"), "lon": data.get("lon"),
            "mobile": bool(data.get("mobile")), "proxy": bool(data.get("proxy")),
            "hosting": bool(data.get("hosting"))}


def _ipwho(ip):
    """ipwho.is: a second opinion on country, city and the connection type."""
    data = _get_json("https://ipwho.is/%s" % urllib.parse.quote(ip))
    if not isinstance(data, dict) or not data.get("success", False):
        return {"ok": False, "error": (data or {}).get("message") or "no answer"}
    conn = data.get("connection") or {}
    return {"ok": True, "country": data.get("country", ""),
            "region": data.get("region", ""), "city": data.get("city", ""),
            "isp": conn.get("isp", ""), "org": conn.get("org", ""),
            "asn": conn.get("asn"), "type": conn.get("type", ""),
            "timezone": (data.get("timezone") or {}).get("id", "")}


def _enrich(ip):
    """Every extra check for one address. Each piece fails on its own."""
    out = {"enriched": False, "ptr": "", "ptr_error": "", "netname": "",
           "net_handle": "", "net_range": "", "net_error": "", "abuse_name": "",
           "abuse_email": "", "usage": [], "usage_error": "",
           "usage_source": "ipquery.io", "dnsbl": None,
           "ipapi": None, "ipapi_error": "", "ipwho": None, "ipwho_error": ""}
    if not ip:
        return out
    out["enriched"] = True

    def safe(job):
        try:
            return job(ip)
        except Exception as e:
            return None, "check failed (%s)" % e

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        f_ptr = pool.submit(safe, _ptr_name)
        f_rdap = pool.submit(safe, _rdap_net)
        f_use = pool.submit(safe, _usage)
        f_bl = pool.submit(safe, _dnsbl)
        f_api = pool.submit(safe, _ipapi)
        f_who = pool.submit(safe, _ipwho)

        name, err = f_ptr.result()
        out["ptr"], out["ptr_error"] = name or "", err or ""

        rdap = f_rdap.result()
        if isinstance(rdap, dict):
            out["netname"] = rdap.get("name") or rdap.get("handle") or ""
            out["net_handle"] = rdap.get("handle", "")
            out["net_range"] = rdap.get("range", "")
            out["abuse_name"] = rdap.get("abuse_name", "")
            out["abuse_email"] = rdap.get("abuse_email", "")
            if not rdap.get("ok"):
                out["net_error"] = rdap.get("error") or "no answer"
            elif not out["abuse_email"] and not out["abuse_name"]:
                out["abuse_name"] = ""
        else:
            out["net_error"] = "check failed"

        usage = f_use.result()
        if isinstance(usage, dict):
            if usage.get("ok"):
                out["usage"] = usage.get("flags") or []
            else:
                out["usage_error"] = usage.get("error") or "no answer"
        else:
            out["usage_error"] = "check failed"

        bl = f_bl.result()
        out["dnsbl"] = bl if isinstance(bl, dict) else {
            "status": "unavailable", "error": "check failed", "data": {}}

        api = f_api.result()
        if isinstance(api, dict):
            out["ipapi"] = api if api.get("ok") else None
            out["ipapi_error"] = "" if api.get("ok") else (api.get("error") or "no answer")
        else:
            out["ipapi_error"] = (api[1] if isinstance(api, tuple) and len(api) > 1 else "check failed")

        who = f_who.result()
        if isinstance(who, dict):
            out["ipwho"] = who if who.get("ok") else None
            out["ipwho_error"] = "" if who.get("ok") else (who.get("error") or "no answer")
        else:
            out["ipwho_error"] = (who[1] if isinstance(who, tuple) and len(who) > 1 else "check failed")
    return out


def _enrich_lines(r):
    """The extra lines, each one straight from a real answer."""
    lines = []
    if not r.get("enriched"):
        return lines
    api = r.get("ipapi")
    if api:
        lines.append("  isp      : %s  [ip-api.com]" % (api.get("isp") or "not published"))
        if api.get("org") and api.get("org") != api.get("isp"):
            lines.append("  org      : %s  [ip-api.com]" % api["org"])
        if api.get("as"):
            lines.append("  as       : %s  [ip-api.com]" % api["as"])
        flags = []
        if api.get("mobile"):
            flags.append("mobile")
        if api.get("proxy"):
            flags.append("proxy / VPN")
        if api.get("hosting"):
            flags.append("hosting / datacenter")
        lines.append("  type     : %s  [ip-api.com]" % (", ".join(flags) or "no flag set"))
    elif r.get("ipapi_error"):
        lines.append("  isp      : unavailable (%s)  [ip-api.com]" % r["ipapi_error"])
    who = r.get("ipwho")
    if who:
        place = " ".join(x for x in (who.get("city"), who.get("region"), who.get("country")) if x)
        if place:
            lines.append("  agrees   : %s  [ipwho.is, second opinion]" % place)
        if who.get("type"):
            lines.append("  connection: %s  [ipwho.is]" % who["type"])
    elif r.get("ipwho_error"):
        lines.append("  agrees   : unavailable (%s)  [ipwho.is]" % r["ipwho_error"])
    if r.get("ptr"):
        lines.append("  rdns     : %s" % r["ptr"])
    elif r.get("ptr_error"):
        lines.append("  rdns     : unavailable (%s)" % r["ptr_error"])

    if r.get("netname") or r.get("net_handle"):
        name = r.get("netname") or r.get("net_handle")
        span = r.get("net_range") or ""
        if name == span:
            lines.append("  netname  : no name published for this range  (%s)" % span)
        else:
            lines.append("  netname  : %s%s" % (name, "  (%s)" % span if span else ""))
    elif r.get("net_error"):
        lines.append("  netname  : unavailable (%s)" % r["net_error"])

    if r.get("usage"):
        lines.append("  usage    : %s  [%s]" % (", ".join(r["usage"]),
                                               r.get("usage_source") or "source"))
    elif r.get("usage_error"):
        lines.append("  usage    : unavailable (%s)" % r["usage_error"])
    else:
        lines.append("  usage    : no hosting, VPN, mobile, proxy or Tor flag is set  [%s]"
                     % (r.get("usage_source") or "source"))

    if r.get("abuse_email"):
        who = r.get("abuse_name") or ""
        if who.strip().lower() in ("abuse", "abuse contact", "abuse-c", ""):
            who = ""
        lines.append("  abuse    : %s%s" % (r["abuse_email"],
                                            " (%s)" % who if who else ""))
    elif r.get("netname"):
        lines.append("  abuse    : not published in the registry record")

    bl = r.get("dnsbl") or {}
    data = bl.get("data") or {}
    if bl.get("status") != "ok":
        lines.append("  dnsbl    : unavailable (%s)" % (bl.get("error") or "no answer"))
        return lines
    listed = data.get("listed") or []
    skipped = data.get("unavailable") or []
    answered = data.get("answered", 0)
    if listed:
        lines.append("  dnsbl    : LISTED on %d of the %d lists that answered"
                     % (len(listed), answered))
        for item in listed[:6]:
            lines.append("             %s: %s" % (item["zone"], item["detail"]))
    elif answered == 1:
        lines.append("  dnsbl    : not listed on the only list that answered")
    elif answered:
        lines.append("  dnsbl    : not listed on the %d lists that answered" % answered)
    else:
        lines.append("  dnsbl    : unavailable (no list answered from this machine)")
    for item in skipped[:6]:
        lines.append("             %s: unavailable (%s)"
                     % (item["zone"], (item["detail"] or "no answer").split("; ")[0]))
    return lines


def _empty(status, query, error="", kind="ip"):
    return {"ok": status == "ok", "status": status, "query": query,
            "kind": kind, "error": error, "ip": "", "hostname": "",
            "city": "", "region": "", "country": "", "country_flag": "",
            "postal": "", "timezone": "", "lat": None, "lon": None,
            "loc": "", "org": "", "asn": "", "maps_url": "", "source": "",
            "cached": False, "enriched": False, "ptr": "", "ptr_error": "",
            "netname": "",
            "net_handle": "", "net_range": "", "net_error": "",
            "abuse_name": "", "abuse_email": "", "usage": [],
            "usage_error": "", "usage_source": "ipquery.io", "dnsbl": None}


LOCAL_RANGES = (
    (ipaddress.ip_network("10.0.0.0/8"), "private network", "a local network address (10/8)"),
    (ipaddress.ip_network("172.16.0.0/12"), "private network", "a local network address (172.16/12)"),
    (ipaddress.ip_network("192.168.0.0/16"), "private network", "a local network address (192.168/16)"),
    (ipaddress.ip_network("127.0.0.0/8"), "loopback", "this machine itself (127/8 loopback)"),
    (ipaddress.ip_network("169.254.0.0/16"), "link-local", "a link-local address (169.254/16)"),
    (ipaddress.ip_network("100.64.0.0/10"), "carrier NAT",
     "a carrier-grade NAT address (100.64/10) - shared by the provider, not a home network"),
    (ipaddress.ip_network("192.0.2.0/24"), "documentation", "a documentation address (TEST-NET-1)"),
    (ipaddress.ip_network("198.51.100.0/24"), "documentation", "a documentation address (TEST-NET-2)"),
    (ipaddress.ip_network("203.0.113.0/24"), "documentation", "a documentation address (TEST-NET-3)"),
    (ipaddress.ip_network("0.0.0.0/8"), "unspecified", "an unspecified address (0/8)"),
    (ipaddress.ip_network("224.0.0.0/4"), "multicast", "a multicast address, not one machine"),
    (ipaddress.ip_network("240.0.0.0/4"), "reserved", "a reserved address, not one machine"),
    (ipaddress.ip_network("fc00::/7"), "private network", "a local IPv6 address (fc00::/7)"),
    (ipaddress.ip_network("fe80::/10"), "link-local", "an IPv6 link-local address (fe80::/10)"),
    (ipaddress.ip_network("::1/128"), "loopback", "this machine itself (::1 loopback)"),
    (ipaddress.ip_network("::/128"), "unspecified", "an unspecified IPv6 address"),
)


def describe_local(addr):
    """('private network', 'a local network address (192.168/16)') for a non-public address.

    Returns ("public", "") for an address that can be looked up.
    """
    for network, kind, text in LOCAL_RANGES:
        try:
            if addr in network:
                return kind, text
        except TypeError:
            continue
    if getattr(addr, "is_private", False):
        return "private network", "a private address, not reachable from the internet"
    if getattr(addr, "is_reserved", False):
        return "reserved", "a reserved address, not one machine"
    return "public", ""


def local_addresses():
    """This machine's own addresses, for information only."""
    out = []
    try:
        host = socket.gethostname()
        for info in socket.getaddrinfo(host, None):
            ip = info[4][0]
            if ip not in out:
                out.append(ip)
    except Exception:
        pass
    return out


def resolve(query):
    """Return (ip, error). Accepts an IP, a domain, or '' for this machine."""
    q = (query or "").strip()
    if not q:
        return "", ""
    try:
        return str(ipaddress.ip_address(q)), ""
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(q, None)
    except socket.gaierror as e:
        return "", "could not resolve %s (%s)" % (q, e.strerror or "no answer")
    v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
    v6 = [i[4][0] for i in infos if i[0] == socket.AF_INET6]
    if v4:
        return v4[0], ""
    if v6:
        return v6[0], ""
    return "", "could not resolve %s" % q


def lookup(query):
    """Look up one IP or domain. Never raises; read the status field."""
    q = (query or "").strip()
    kind = "ip"
    if not q:
        key = "__me__"
    else:
        try:
            ipaddress.ip_address(q)
        except ValueError:
            kind = "domain"
        key = q.lower()

    if key in _cache:
        hit = dict(_cache[key])
        hit["cached"] = True
        return hit

    if not q:
        ip = ""
    else:
        ip, err = resolve(q)
        if err:
            return _empty("unavailable", q, err, kind)

    if ip:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return _empty("unavailable", q, "bad address", kind)
        local_kind, local_text = describe_local(addr)
        if local_kind != "public":
            # a local address is not a failed lookup: there is simply nothing
            # public to ask about, and the row says what the address is
            out = _empty("local", q, "", kind)
            out["ip"] = str(addr)
            out["local_kind"] = local_kind
            out["local_text"] = local_text
            out["source"] = "no lookup: not a public address"
            return out

    proxy = (os.environ.get("IPINFO_PROXY") or "").strip() or PROXY_DEFAULT
    headers = {}
    if proxy:
        url = "%s?q=%s" % (proxy.rstrip("/"), urllib.parse.quote(ip))
        app_key = (os.environ.get("IPINFO_PROXY_KEY") or "").strip()
        if app_key:
            headers["x-app-key"] = app_key
    else:
        url = API_ME if not ip else API_FREE.format(q=urllib.parse.quote(ip))
    enriched = _enrich(ip)
    try:
        data = _get_json(url, headers)
    except LookupError as e:
        out = _empty("unavailable", q, str(e), kind)
        out.update(enriched)
        return out

    if not isinstance(data, dict) or not data.get("ip"):
        out = _empty("unavailable", q, "source returned no data", kind)
        out.update(enriched)
        return out

    out = _empty("ok", q, "", kind)
    out["ip"] = str(data.get("ip", ""))
    out["hostname"] = str(data.get("hostname", "") or "")
    out["city"] = str(data.get("city", "") or "")
    out["region"] = str(data.get("region", "") or "")
    out["country"] = str(data.get("country", "") or "")
    out["country_flag"] = flag_for(out["country"])
    out["postal"] = str(data.get("postal", "") or "")
    out["timezone"] = str(data.get("timezone", "") or "")
    out["loc"] = str(data.get("loc", "") or "")
    if out["loc"]:
        try:
            lat, lon = out["loc"].split(",")
            out["lat"], out["lon"] = float(lat), float(lon)
            out["maps_url"] = "https://www.google.com/maps?q=%s,%s" % (out["lat"], out["lon"])
        except (ValueError, IndexError):
            pass
    org = str(data.get("org", "") or "")
    out["org"] = org
    if org.upper().startswith("AS") and " " in org:
        out["asn"], out["org"] = org.split(" ", 1)
    if proxy:
        out["source"] = str(data.get("source", "") or "Worker") + " via Worker"
    else:
        out["source"] = "ipinfo.io" + (" (token)" if _token() else " (free, no token)")
    if not ip and out["ip"]:                    # "this machine": the address came back just now
        enriched = _enrich(out["ip"])
    out.update(enriched)
    _cache[key] = dict(out)
    return out


def as_text(r):
    """Readable block for the terminal or a text box."""
    if r["status"] == "local":
        lines = ["%s  ->  %s" % (r["query"] or "this machine", r["ip"])]
        lines.append("  address  : %s" % (r.get("local_text") or "not a public address"))
        lines.append("  lookup   : none - there is no public record for this address")
        lines.append("  location : none. A local address has no public location, and no")
        lines.append("             service can place it - Google included. Anything that")
        lines.append("             claims to is inventing a place.")
        lines.append("  reachable: no - only from inside its own network")
        return "\n".join(lines)
    if r["status"] == "invalid":
        return "%s -> not a public address (%s)" % (r["query"] or "this machine", r["error"])
    if not r["ok"]:
        lines = ["%s -> unavailable (%s)" % (r["query"] or "this machine", r["error"])]
        lines.extend(_enrich_lines(r))
        return "\n".join(lines)
    lines = []
    head = r["query"] or "this machine"
    lines.append("%s  ->  %s" % (head, r["ip"]))
    if r["kind"] == "domain":
        lines.append("  resolved from domain")
    if r["hostname"]:
        lines.append("  hostname : %s" % r["hostname"])
    # no flag emoji here: the panel's font has no glyph for it and it came out
    # as two empty boxes, which reads as a bug. The country name is printed.
    place = " ".join(x for x in (r["city"], r["region"], r["country"]) if x)
    lines.append("  location : %s" % (place or "unknown"))
    if r["postal"]:
        lines.append("  postal   : %s" % r["postal"])
    if r["timezone"]:
        lines.append("  timezone : %s" % r["timezone"])
    if r["org"]:
        lines.append("  network  : %s%s" % (r["asn"] + " " if r["asn"] else "", r["org"]))
    if r["loc"]:
        lines.append("  coords   : %s" % r["loc"])
    if r.get("maps_url"):
        # the link is printed in full on its own line so it can be read and
        # clicked on screen; the Open button in the panel opens this first link
        lines.append("  map      : approximate, city level - not the exact position")
        lines.append("  %s" % r["maps_url"])
    lines.append("  source   : %s" % r["source"])
    lines.extend(_enrich_lines(r))
    return "\n".join(lines)


# ------------------------------------------------------------------------ GUI
def run_gui():
    try:
        import customtkinter as ctk
    except ImportError:
        ctk = None
    try:
        import tkinter  # noqa: F401
    except ImportError:
        print("The window needs tkinter. On Kali/Debian:  sudo apt install -y python3-tk")
        return
    import queue
    import threading

    BG, CARD, BORDER = "#0f1320", "#171c2b", "#2a3147"
    TEXT, MUTED, ACCENT = "#e6e9f2", "#8b93a7", "#4f8cff"

    if ctk is not None:
        ctk.set_appearance_mode("dark")
        root = ctk.CTk()
        root.configure(fg_color=BG)
        font = ("Segoe UI", 14)
        mono = ("Consolas", 13)
        entry = ctk.CTkEntry(root, width=460, height=38, font=font, fg_color=CARD,
                             border_color=BORDER, text_color=TEXT,
                             placeholder_text="IP address or domain, e.g. 8.8.8.8 or google.com")
        btn = ctk.CTkButton(root, text="Look up", width=120, height=38, font=font,
                            fg_color=ACCENT, hover_color="#3f76db", text_color="#ffffff")
        out = ctk.CTkTextbox(root, width=660, height=380, font=mono, fg_color=CARD,
                             border_color=BORDER, border_width=1, text_color=TEXT)
        status = ctk.CTkLabel(root, text="", font=font, text_color=MUTED, fg_color=BG)
    else:
        import tkinter as tk
        root = tk.Tk()
        root.configure(bg=BG)
        entry = tk.Entry(root, width=52, font=("Segoe UI", 12), bg=CARD, fg=TEXT,
                         insertbackground=TEXT)
        btn = tk.Button(root, text="Look up", font=("Segoe UI", 11), bg=ACCENT, fg="#ffffff")
        out = tk.Text(root, width=88, height=22, font=("Consolas", 11), bg=CARD, fg=TEXT,
                      insertbackground=TEXT)
        status = tk.Label(root, text="", font=("Segoe UI", 11), bg=BG, fg=MUTED)

    root.title("IP / Domain lookup - zeroxslam OSINT")
    root.geometry("720x560")
    root.minsize(620, 460)

    q = queue.Queue()

    def worker(text):
        for part in [p for p in text.replace(",", " ").split() if p][:10]:
            q.put(as_text(lookup(part)) + "\n")

    def go(_=None):
        text = entry.get().strip()
        btn.configure(state="disabled")
        status.configure(text="looking up...")
        out.delete("1.0", "end")
        threading.Thread(target=worker, args=(text,), daemon=True).start()

    def poll():
        try:
            while True:
                out.insert("end", q.get_nowait())
        except queue.Empty:
            pass
        if str(btn.cget("state")) == "disabled":
            if q.empty():
                btn.configure(state="normal")
                status.configure(text="")
        root.after(120, poll)

    entry.pack(pady=(18, 8), padx=18, fill="x")
    btn.pack(pady=(0, 10))
    out.pack(pady=(0, 8), padx=18, fill="both", expand=True)
    status.pack(pady=(0, 12))
    btn.configure(command=go)
    entry.bind("<Return>", go)
    root.after(120, poll)
    root.mainloop()


if __name__ == "__main__":
    import sys
    args = [a for a in sys.argv[1:] if a != "--gui"]
    if "--gui" in sys.argv:
        run_gui()
    elif not args:
        print(as_text(lookup("")))
    else:
        for a in args:
            print(as_text(lookup(a)))
            print()
