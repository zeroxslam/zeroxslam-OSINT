"""
domain_owner.py - "مين ورا الدومين": who is behind a domain.

Every fact this module prints carries the source that answered it. A source
that has nothing prints غير معروف with the reason, and nothing is ever filled
in from a guess: a redacted registrant is reported as not published, not as a
name that "probably" owns the domain.

No key is needed by any source used here:

  RDAP          https://rdap.org/domain/<domain>        the registry record
  DoH           https://cloudflare-dns.com/dns-query    A / AAAA / NS / MX / TXT
  RIPEstat      https://stat.ripe.net/...               the ASN that carries an IP
  ip-api.com    http://ip-api.com/json/<ip>             country and network name
  ipquery.io    https://api.ipquery.io/<ip>             fallback ASN
  crt.sh        https://crt.sh/?q=<domain>&output=json  certificate history
  Mnemonic      https://api.mnemonic.no/pdns/v3/<q>     passive DNS, the neighbours
  HackerTarget  https://api.hackertarget.com/...        fallback reverse IP

What no free source can answer, and is therefore said out loud instead of
invented: which other domains a registrar holds (commercial data), and the
registrant of a domain whose registry redacts it.
"""

import hashlib
import ipaddress
import json
import re
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import requests

TIMEOUT = 15
UA = {"User-Agent": "zeroxslam-OSINT/1.0 (domain owner tab)"}

RDAP_DOMAIN = "https://rdap.org/domain/{domain}"
RDAP_IP = "https://rdap.org/ip/{ip}"
DOH = "https://cloudflare-dns.com/dns-query?name={name}&type={type}"
DOH_BACKUP = "https://dns.google/resolve?name={name}&type={type}"
RIPESTAT = "https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}"
IPAPI = ("http://ip-api.com/json/{ip}"
         "?fields=status,country,countryCode,isp,org,as")
IPQUERY = "https://api.ipquery.io/{ip}"
CRT = "https://crt.sh/?q={domain}&output=json"
CERTSPOTTER = ("https://api.certspotter.com/v1/issuances?domain={domain}"
               "&include_subdomains=true&expand=dns_names&expand=issuer")
MNEMONIC = "https://api.mnemonic.no/pdns/v3/{q}"
HACKERTARGET_IP = "https://api.hackertarget.com/reverseiplookup/?q={ip}"

UNKNOWN = "غير معروف"

# TLDs whose registry publishes neither RDAP nor a port-43 whois. Saying so is
# the answer for them; a lookup that silently showed nothing would read as
# "this domain has no owner".
NO_REGISTRY_DATA = {
    "eg": "the Egyptian registry (.eg) publishes no RDAP and no WHOIS service",
}

_TLD_RE = re.compile(r"\.([a-z]{2,})$")


# ------------------------------------------------------------------ helpers
def _now():
    return datetime.now(timezone.utc)


def _get_json(url, timeout=TIMEOUT, allow_redirects=True):
    """(data, error). error is a short reason, never an exception string."""
    try:
        r = requests.get(url, headers=UA, timeout=timeout,
                         allow_redirects=allow_redirects)
    except requests.Timeout:
        return None, "no answer in %ds" % timeout
    except requests.RequestException as e:
        return None, "%s" % (e.__class__.__name__,)
    if r.status_code == 404:
        return None, "not found (404)"
    if r.status_code == 429:
        return None, "rate limited (429)"
    if r.status_code >= 400:
        return None, "answered %d" % r.status_code
    try:
        return r.json(), ""
    except ValueError:
        return None, "answer was not JSON"


def _get_text(url, timeout=TIMEOUT):
    try:
        r = requests.get(url, headers=UA, timeout=timeout)
    except requests.Timeout:
        return None, "no answer in %ds" % timeout
    except requests.RequestException as e:
        return None, "%s" % (e.__class__.__name__,)
    if r.status_code >= 400:
        return None, "answered %d" % r.status_code
    return r.text, ""


def clean_domain(text):
    """'https://www.x.com/a?b' -> 'x.com'. Returns '' when there is no host."""
    t = str(text or "").strip().lower()
    if not t:
        return ""
    if "://" not in t and "/" in t:
        t = "http://" + t
    if "://" in t:
        try:
            t = urllib.parse.urlsplit(t).hostname or ""
        except ValueError:
            return ""
    t = t.strip().strip(".").lower()
    if t.startswith("www."):
        t = t[4:]
    if not t or "." not in t:
        return ""
    if not re.match(r"^[a-z0-9.\-]+$", t):
        return ""
    return t


def tld(domain):
    m = _TLD_RE.search(domain or "")
    return m.group(1) if m else ""


def _age_words(days):
    if days is None:
        return ""
    if days < 0:
        return "in the future"
    if days < 60:
        return "%d days" % days
    if days < 730:
        return "%d months" % int(round(days / 30.44))
    return "%d years" % int(round(days / 365.25))


def _vcard(entity, field):
    """One vCard field out of an RDAP entity, or ''."""
    for item in (entity.get("vcardArray") or [None, []])[1] or []:
        if isinstance(item, list) and item and item[0] == field and len(item) > 3:
            value = item[3]
            if isinstance(value, list):
                value = " ".join(str(v) for v in value if v)
            return str(value)
    return ""


def _entities(rows, depth=0):
    """Every entity in an RDAP object, including nested ones (abuse, tech)."""
    for ent in rows or []:
        if not isinstance(ent, dict):
            continue
        yield ent
        if depth < 3:
            for sub in _entities(ent.get("entities"), depth + 1):
                yield sub


def _roles(ent):
    return [str(r).lower() for r in (ent.get("roles") or [])]


# --------------------------------------------------------------- registration
def registration(domain):
    """Who the registry says registered it, when, and through which registrar."""
    if not domain:
        return {"ok": False, "error": "no domain"}
    data, err = _get_json(RDAP_DOMAIN.format(domain=domain), timeout=20)
    if data is None:
        code = tld(domain)
        reason = NO_REGISTRY_DATA.get(code)
        if reason:
            return {"ok": False, "error": reason, "no_registry": True}
        if code and code not in ("com", "net", "org", "info", "biz"):
            return {"ok": False,
                    "error": "RDAP said: %s (a TLD with no public RDAP has to be "
                             "read from its own registry)" % err,
                    "no_registry": True}
        return {"ok": False, "error": "RDAP said: %s" % err}

    events = {}
    for row in data.get("events") or []:
        action = str(row.get("eventAction", "")).lower()
        when = str(row.get("eventDate", ""))[:19]
        if action and when and action not in events:
            events[action] = when

    registrar, registrar_id, abuse = "", "", ""
    registrant, registrant_kind = "", ""
    for ent in _entities(data.get("entities")):
        roles = _roles(ent)
        if "registrar" in roles and not registrar:
            registrar = _vcard(ent, "fn") or _vcard(ent, "org")
            for pub in ent.get("publicIds") or []:
                if str(pub.get("type", "")).lower() in ("iana registrar id", "iana"):
                    registrar_id = str(pub.get("identifier", ""))
        if "abuse" in roles and not abuse:
            abuse = _vcard(ent, "email")
        if "registrant" in roles and not registrant:
            registrant = _vcard(ent, "fn") or _vcard(ent, "org") or _vcard(ent, "email")
            for item in (ent.get("vcardArray") or [None, []])[1] or []:
                if isinstance(item, list) and item and item[0] == "adr" and len(item) > 3:
                    if isinstance(item[3], list):
                        flat = [str(v) for v in item[3] if v]
                        if flat:
                            registrant_kind = "address on record: " + ", ".join(flat)
                    break

    age = None
    born = events.get("registration", "")
    if born:
        try:
            age = (_now() - datetime.fromisoformat(born).replace(
                tzinfo=timezone.utc)).days
        except ValueError:
            age = None

    return {"ok": True, "error": "", "data": {
        "domain": str(data.get("ldhName", domain)).lower(),
        "registrar": registrar,
        "registrar_id": registrar_id,
        "abuse_email": abuse,
        "registrant": registrant,
        "registrant_note": registrant_kind,
        "registered": born,
        "expires": events.get("expiration", ""),
        "changed": events.get("last changed", ""),
        "status": [str(s) for s in (data.get("status") or [])],
        "nameservers": [str(n.get("ldhName", "")).lower()
                        for n in (data.get("nameservers") or []) if n.get("ldhName")],
        "age_days": age,
        "source": "RDAP via rdap.org",
        "source_url": RDAP_DOMAIN.format(domain=domain),
    }}


# ------------------------------------------------------------------------ dns
def _doh(name, rtype):
    """Answers from Cloudflare DoH, then Google's, both keyless."""
    for url in (DOH.format(name=urllib.parse.quote(name), type=rtype),
                DOH_BACKUP.format(name=urllib.parse.quote(name), type=rtype)):
        headers = dict(UA)
        if "cloudflare" in url:
            headers["accept"] = "application/dns-json"
        data, err = _get_json(url, timeout=12)
        if data is None:
            continue
        status = data.get("Status")
        if status == 3:                       # NXDOMAIN is an answer
            return [], ""
        if status not in (0, None):
            continue
        answers = []
        for row in data.get("Answer") or []:
            value = str(row.get("data", "")).strip()
            if value:
                answers.append(value)
        return answers, ""
    return [], "no DNS answer"


def dns_records(domain):
    out, errors = {}, []
    for rtype in ("A", "AAAA", "NS", "MX", "TXT"):
        values, err = _doh(domain, rtype)
        out[rtype] = sorted(set(values))
        if err:
            errors.append("%s: %s" % (rtype, err))
    ptrs = []
    for ip in out["A"][:3]:
        names, _ = _doh(_arpa(ip), "PTR")
        if names:
            ptrs.append((ip, names[0].rstrip(".")))
    out["PTR"] = ptrs
    out["source"] = "Cloudflare DoH (Google DNS as fallback)"
    out["error"] = "; ".join(errors[:2])
    return out


def _arpa(ip):
    try:
        return ipaddress.ip_address(ip).reverse_pointer
    except ValueError:
        return ip


# -------------------------------------------------------------------- hosting
def ip_intel(ip):
    """ASN, network name, country for one address, each with its source."""
    out = {"ip": ip, "asn": "", "holder": "", "prefix": "", "country": "",
           "country_code": "", "isp": "", "sources": []}

    data, err = _get_json(RIPESTAT.format(ip=urllib.parse.quote(ip)), timeout=15)
    if data:
        block = (data.get("data") or {})
        asns = block.get("asns") or []
        if asns:
            out["asn"] = "AS%s" % asns[0].get("asn", "")
            out["holder"] = str(asns[0].get("holder", "") or "")
            out["prefix"] = str(block.get("prefix", "") or "")
            out["sources"].append("RIPEstat")

    data, err2 = _get_json(IPAPI.format(ip=urllib.parse.quote(ip)), timeout=12)
    if data and data.get("status") == "success":
        out["country"] = str(data.get("country", "") or "")
        out["country_code"] = str(data.get("countryCode", "") or "")
        out["isp"] = str(data.get("isp", "") or data.get("org", "") or "")
        as_field = str(data.get("as", "") or "")
        if not out["asn"] and as_field.upper().startswith("AS"):
            out["asn"] = as_field.split()[0]
            out["holder"] = " ".join(as_field.split()[1:])
        out["sources"].append("ip-api.com")

    if not out["asn"]:
        data, err3 = _get_json(IPQUERY.format(ip=urllib.parse.quote(ip)), timeout=12)
        if data:
            isp = data.get("isp") or {}
            out["asn"] = str(isp.get("asn", "") or "")
            out["holder"] = str(isp.get("org", "") or isp.get("isp", "") or "")
            loc = data.get("location") or {}
            out["country"] = out["country"] or str(loc.get("country", "") or "")
            out["sources"].append("ipquery.io")

    if not out["asn"]:
        data, err4 = _get_json(RDAP_IP.format(ip=urllib.parse.quote(ip)), timeout=15)
        if data:
            name = str(data.get("name", "") or "")
            if name:
                out["holder"] = name
                out["asn"] = "not published"
                out["prefix"] = "%s - %s" % (data.get("startAddress", ""),
                                             data.get("endAddress", ""))
                out["sources"].append("RDAP (network record only, no ASN)")
    return out


def hosting(domain, dns=None):
    dns = dns or dns_records(domain)
    ips = dns.get("A") or []
    if not ips:
        return {"ok": False, "error": "the domain has no A record, so there is no "
                                      "address to attribute"}
    first = ip_intel(ips[0])
    ptr = dict(dns.get("PTR") or [])
    first["ptr"] = ptr.get(ips[0], "")
    first["all_ips"] = ips
    first["ok"] = True
    first["error"] = ""
    return first


# --------------------------------------------------------------- certificates
def cert_history(domain, cap=400):
    """Every certificate the public logs hold for the domain, oldest to newest."""
    data, err = _get_json(CRT.format(domain=urllib.parse.quote(domain)), timeout=35)
    if data is None:
        # crt.sh answers 502 under load: one retry, then certspotter, which is
        # the same certificate-transparency data behind a steadier API.
        time.sleep(2)
        data, err = _get_json(CRT.format(domain=urllib.parse.quote(domain)),
                              timeout=35)
    if data is None:
        rows, cerr = _certspotter_rows(domain)
        if rows is None:
            return {"ok": False,
                    "error": "crt.sh said: %s; certspotter said: %s" % (err, cerr)}
        return _cert_data(rows, domain, "certspotter (certificate transparency)")
    if not isinstance(data, list):
        return {"ok": False, "error": "crt.sh answered in an unexpected shape"}
    if not data:
        return {"ok": True, "error": "", "data": {
            "count": 0, "first": "", "last": "", "issuers": [], "recent": [],
            "same_cert": [], "source": "crt.sh"}}

    return _cert_data([r for r in data if isinstance(r, dict)], domain,
                      "crt.sh (certificate transparency)", cap,
                      capped=len(data) > cap)


def _certspotter_rows(domain):
    """certspotter issuances, reshaped to the fields crt.sh gives us."""
    data, err = _get_json(CERTSPOTTER.format(domain=urllib.parse.quote(domain)),
                          timeout=30)
    if data is None:
        return None, err
    if not isinstance(data, list):
        return None, "unexpected answer"
    rows = []
    for row in data:
        if not isinstance(row, dict):
            continue
        issuer = row.get("issuer") or {}
        rows.append({
            "id": row.get("id"),
            "not_before": str(row.get("not_before", ""))[:19],
            "issuer_name": str(issuer.get("name", "") or issuer.get("friendly_name", "")),
            "common_name": "",
            "name_value": "\n".join(str(n) for n in row.get("dns_names") or []),
        })
    return rows, ""


def _cert_data(rows, domain, source, cap=400, capped=False):
    rows = rows[:cap]
    dates = sorted(str(r.get("not_before", ""))[:19] for r in rows
                   if r.get("not_before"))
    issuers, seen = [], set()
    for row in rows:
        cn = _issuer_cn(str(row.get("issuer_name", "")))
        if cn and cn not in seen:
            seen.add(cn)
            issuers.append(cn)
    newest = max(rows, key=lambda r: str(r.get("not_before", "")))
    names = [n.strip().lower().lstrip("*.") for n in
             str(newest.get("name_value", "")).split("\n") if n.strip()]
    same = sorted({n for n in names if n and n != domain})
    recent = []
    for row in sorted(rows, key=lambda r: str(r.get("not_before", "")),
                      reverse=True)[:5]:
        recent.append({
            "not_before": str(row.get("not_before", ""))[:19],
            "issuer": _issuer_cn(str(row.get("issuer_name", ""))),
            "common_name": str(row.get("common_name", "")),
        })
    return {"ok": True, "error": "", "data": {
        "count": len({r.get("id") for r in rows if r.get("id")}) or len(rows),
        "first": dates[0] if dates else "",
        "last": dates[-1] if dates else "",
        "issuers": issuers,
        "recent": recent,
        "same_cert": same[:40],
        "newest_cn": str(newest.get("common_name", "")),
        "capped": capped,
        "source": source,
    }}


def _issuer_cn(issuer):
    for part in (issuer or "").split(","):
        if part.strip().upper().startswith("CN="):
            return part.strip()[3:].strip('"')
    return (issuer or "").split(",")[0].strip()


# ---------------------------------------------------------------- neighbours
def _mnemonic(query, rrtype="", limit=100):
    url = MNEMONIC.format(q=urllib.parse.quote(query))
    params = ["limit=%d" % limit]
    if rrtype:
        params.append("rrtype=%s" % rrtype)
    data, err = _get_json(url + "?" + "&".join(params), timeout=12)
    if data is None:
        return [], "Mnemonic said: %s" % err
    rows = data.get("data") or []
    return rows, ""


def names_on_ip(ip, cap=40):
    """Hostnames passive DNS saw on this address - the neighbours it hosts."""
    rows, err = _mnemonic(ip, "a", limit=cap * 3)
    names = []
    for row in rows:
        if str(row.get("rrtype", "")).lower() != "a":
            continue
        if str(row.get("answer", "")).strip() != ip:
            continue
        name = str(row.get("query", "")).strip().lower().rstrip(".")
        if name and name not in names:
            names.append(name)
    if names:
        return {"ok": True, "names": names[:cap], "source": "Mnemonic passive DNS",
                "note": ""}
    text, err2 = _get_text(HACKERTARGET_IP.format(ip=urllib.parse.quote(ip)),
                           timeout=20)
    if text and "error" not in text.lower()[:40] and "API count exceeded" not in text:
        found = [line.strip().lower() for line in text.splitlines()
                 if line.strip() and " " not in line.strip()]
        if found:
            return {"ok": True, "names": found[:cap],
                    "source": "HackerTarget reverse IP", "note": ""}
    return {"ok": False, "names": [], "source": "",
            "error": err or (err2 if text is None else "") or "no answer"}


def domains_on_nameserver(nameservers, cap=40):
    """Domains whose NS record is one of these nameservers.

    Passive DNS only: it holds the NS lookups it happened to observe, so a big
    hosting nameserver usually has records and a small private one usually has
    none. The first nameserver that answers is the one reported.
    """
    if isinstance(nameservers, str):
        nameservers = [nameservers]
    tried = list(nameservers)[:4]
    errors = []
    with ThreadPoolExecutor(max_workers=len(tried) or 1) as pool:
        futures = [(ns, pool.submit(_mnemonic, ns, "ns", cap * 3)) for ns in tried]
        for ns, fut in futures:
            rows, err = fut.result()
            names = []
            for row in rows:
                if str(row.get("rrtype", "")).lower() != "ns":
                    continue
                answer = str(row.get("answer", "")).strip().lower().rstrip(".")
                if answer != ns.lower().rstrip("."):
                    continue
                name = str(row.get("query", "")).strip().lower().rstrip(".")
                if name and name not in names:
                    names.append(name)
            if names:
                return {"ok": True, "names": names[:cap], "ns": ns,
                        "source": "Mnemonic passive DNS"}
            errors.append("%s: %s" % (ns, err or "no NS records seen"))
    return {"ok": False, "names": [], "source": "", "ns": "",
            "error": "; ".join(errors[:2]) or "no records for these nameservers"}


# -------------------------------------------------------------------- report
def _unknown(label, reason=""):
    """One fact with nothing behind it: the Arabic word, then the reason.

    The Arabic token sits at the end of its own line and the reason on the next
    one, because Tk draws a mixed line in one direction: an Arabic word in the
    middle of an English sentence comes out in the wrong place.
    """
    lines = ["  %s: %s" % (label, UNKNOWN)]
    if reason:
        lines.append("    why: %s" % reason)
    return lines


def _section_registration(res, domain):
    out = ["REGISTRATION  |  the registry record  |  RDAP via rdap.org", ""]
    if not res.get("ok"):
        out += _unknown("registration record", res.get("error", "no answer"))
        out.append("")
        return "\n".join(out)
    d = res["data"]
    out.append("  registrar: %s" % (d["registrar"] or UNKNOWN))
    if d["registrar_id"]:
        out.append("  IANA registrar ID: %s" % d["registrar_id"])
    if d["abuse_email"]:
        out.append("  registrar abuse contact: %s" % d["abuse_email"])
    if d["registrant"]:
        out.append("  registrant (who registered it): %s" % d["registrant"])
        if d["registrant_note"]:
            out.append("  %s" % d["registrant_note"])
    else:
        out += _unknown("registrant (who registered it)",
                        "the registry redacts it for this domain, so the public "
                        "record does not name the owner")
    if d["registered"]:
        out.append("  registered: %s UTC  (%s old)" % (
            d["registered"], _age_words(d["age_days"])))
    else:
        out += _unknown("registered", "the record carries no creation date")
    out.append("  expires: %s" % (d["expires"] or UNKNOWN))
    out.append("  last changed: %s" % (d["changed"] or UNKNOWN))
    if d["status"]:
        out.append("  status: %s" % ", ".join(d["status"]))
    if d["nameservers"]:
        out.append("  nameservers: %s" % ", ".join(d["nameservers"]))
    out.append("  source: %s" % d["source_url"])
    out.append("")
    return "\n".join(out)


def _section_dns(dns):
    out = ["DNS  |  what the name answers  |  %s" % dns.get("source", ""), ""]
    labels = (("A", "addresses"), ("AAAA", "IPv6"), ("NS", "nameservers"),
              ("MX", "mail"), ("TXT", "TXT"))
    empty = True
    for key, label in labels:
        values = dns.get(key) or []
        if values:
            empty = False
            shown = values[:4]
            more = "" if len(values) <= 4 else "  (+%d more)" % (len(values) - 4)
            out.append("  %s: %s%s" % (label, "  ".join(shown)[:300], more))
    for ip, name in dns.get("PTR") or []:
        empty = False
        out.append("  reverse of %s: %s" % (ip, name))
    if empty:
        out += _unknown("dns", dns.get("error") or "the name does not resolve")
    out.append("")
    return "\n".join(out)


def _section_hosting(host):
    out = ["HOSTING  |  who carries the address", ""]
    if not host.get("ok"):
        out += _unknown("hosting", host.get("error", "no answer"))
        out.append("")
        return "\n".join(out)
    out.append("  address: %s%s" % (
        host["ip"], "  (%d addresses in total)" % len(host["all_ips"])
        if len(host["all_ips"]) > 1 else ""))
    if host.get("ptr"):
        out.append("  reverse name: %s" % host["ptr"])
    if host["asn"] and host["asn"] != "not published":
        out.append("  ASN: %s%s" % (host["asn"],
                                    "  %s" % host["holder"] if host["holder"] else ""))
    else:
        out += _unknown("ASN", "no free source answered with an AS number")
        if host["holder"]:
            out.append("  network record name: %s" % host["holder"])
    if host["prefix"]:
        out.append("  announced range: %s" % host["prefix"])
    if host["country"]:
        out.append("  country of the address: %s%s" % (
            host["country"], " (%s)" % host["country_code"] if host["country_code"] else ""))
    if host["isp"]:
        out.append("  network name: %s" % host["isp"])
    out.append("  sources: %s" % (", ".join(host["sources"]) or UNKNOWN))
    out.append("")
    return "\n".join(out)


def _section_certs(cert):
    out = ["CERTIFICATES  |  the history of what was issued for the name", ""]
    if not cert.get("ok"):
        out += _unknown("certificates", cert.get("error", "no answer"))
        out.append("")
        return "\n".join(out)
    d = cert["data"]
    if not d["count"]:
        out += _unknown("certificates", "the public logs hold no certificate for "
                                        "this exact name")
        out.append("")
        return "\n".join(out)
    out.append("  certificates found for this exact name: %s" % (
        "%d+" % d["count"] if d.get("capped") else "%d" % d["count"]))
    out.append("  first issued: %s" % (d["first"] or UNKNOWN))
    out.append("  most recent: %s" % (d["last"] or UNKNOWN))
    if d["issuers"]:
        out.append("  issuers seen: %s" % ", ".join(d["issuers"][:6]))
    if d["recent"]:
        out.append("  newest certificates:")
        for row in d["recent"][:3]:
            out.append("    %s  %s  %s" % (row["not_before"], row["issuer"] or "?",
                                           row["common_name"] or ""))
    if d["same_cert"]:
        out.append("  other names on the newest certificate (same operator):")
        for name in d["same_cert"][:12]:
            out.append("    - %s" % name)
    out.append("  source: %s" % d.get("source", "crt.sh"))
    out.append("")
    return "\n".join(out)


def _plural(count, word):
    return "%d %s" % (count, word if count == 1 else word + "s")


def _section_neighbours(host, reg, by_ip, by_ns):
    out = ["NEIGHBOURS  |  what else sits with it", ""]
    # same hosting address
    if host.get("ok"):
        if by_ip.get("ok"):
            out.append("  same hosting address (%s): %s  |  %s" % (
                host["ip"], _plural(len(by_ip["names"]), "hostname"),
                by_ip["source"]))
            for name in by_ip["names"][:15]:
                out.append("    - %s" % name)
        else:
            out += _unknown("same hosting address (%s)" % host["ip"],
                            by_ip.get("error") or "no answer")
    else:
        out += _unknown("same hosting address", "no address to look up")

    # same nameserver
    nameservers = reg["data"]["nameservers"] if reg.get("ok") else []
    if nameservers:
        if by_ns.get("ok"):
            out.append("  same nameserver (%s): %s  |  %s" % (
                by_ns["ns"], _plural(len(by_ns["names"]), "domain"),
                by_ns["source"]))
            for name in by_ns["names"][:15]:
                out.append("    - %s" % name)
        else:
            out += _unknown("same nameserver (%s)" % nameservers[0],
                            by_ns.get("error") or "no answer")
    else:
        out += _unknown("same nameserver", "the registry record names no nameserver")

    # same registrar
    if reg.get("ok") and reg["data"]["registrar"]:
        out += _unknown("same registrar (%s)" % reg["data"]["registrar"],
                        "no free source lists every domain a registrar holds; that "
                        "data is sold, not published")
    else:
        out += _unknown("same registrar", "the registrar is not published")
    out.append("")
    return "\n".join(out)


# ------------------------------------------------------- people behind it
# Three questions the registry cannot answer, from sources that publish the
# answer themselves: the domain's own TXT records, the pages the site puts up,
# and whether the same address shows up on other domains.

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")

# Addresses that are not a person or a mailbox: they are placeholders in a
# template, or noise from a widget.
NOT_A_MAILBOX = {"you", "your", "yourname", "name", "email", "user", "username",
                 "example", "test", "someone", "someoneelse", "domain", "site",
                 "noreply", "no-reply"}

# Pages a company actually puts its contact details on.
CONTACT_PATHS = ("", "/contact", "/contact-us", "/contactus", "/about",
                 "/about-us", "/privacy", "/privacy-policy", "/impressum",
                 "/support", "/help")

TEL_RE = re.compile(r'href="tel:([+0-9()\-\s]{6,25})"', re.I)
PHONE_RE = re.compile(r"(?<![\d/])(\+\d{1,3}[\s\-]?\(?\d{1,4}\)?[\s\-]?\d{3,4}"
                      r"[\s\-]?\d{3,4})(?![\d/])")

# Search pages. Each one is a public page anyone can open; none needs a key.
SEARCHERS = (
    ("DuckDuckGo", "https://html.duckduckgo.com/html/?q={q}"),
    ("Bing", "https://www.bing.com/search?q={q}&count=30"),
    ("Mojeek", "https://www.mojeek.com/search?q={q}"),
)

# Hosts that are the search engine itself, never an answer.
NOT_AN_ANSWER = {
    "bing.com", "duckduckgo.com", "mojeek.com", "google.com", "yandex.com",
    "yandex.ru", "search.brave.com", "startpage.com", "searx.be", "microsoft.com",
    "msn.com", "w3.org", "schema.org", "gstatic.com", "bing.net", "duck.com",
}


def _mailbox_ok(email):
    email = (email or "").strip().strip(".,;:<>\"'()[]").lower()
    if "@" not in email or " " in email:
        return ""
    local, _, host = email.partition("@")
    if not local or "." not in host:
        return ""
    if local in NOT_A_MAILBOX:
        return ""
    if host.endswith(".png") or host.endswith(".jpg") or host.endswith(".gif"):
        return ""
    if host in ("example.com", "example.org", "domain.com", "email.com",
                "sentry.io", "wixpress.com", "sentry-next.wixpress.com"):
        return ""
    return email


def _emails_in(text):
    found = set()
    for match in EMAIL_RE.findall(text or ""):
        clean = _mailbox_ok(match)
        if clean:
            found.add(clean)
    return found


def txt_emails(domain):
    """Addresses the domain itself publishes in its DNS TXT records.

    A DMARC record says where reports go (rua=mailto:...), and some setups put
    a mailbox in a verification or SPF record too. Only what the record says is
    reported, and each address is shown with the record it came from.
    """
    if not domain:
        return {"ok": False, "error": "no domain", "rows": []}
    rows, errors, checked = [], [], 0
    for name in (domain, "_dmarc." + domain):
        values, err = _doh(name, "TXT")
        checked += 1
        if err:
            errors.append("%s: %s" % (name, err))
            continue
        for value in values:
            for email in sorted(_emails_in(value)):
                rows.append({"email": email, "record": name,
                             "kind": _txt_kind(value)})
    # the same address can appear in two records; keep the first, note both
    seen, unique = {}, []
    for row in rows:
        if row["email"] in seen:
            if row["record"] not in seen[row["email"]]["records"]:
                seen[row["email"]]["records"].append(row["record"])
            continue
        row["records"] = [row["record"]]
        seen[row["email"]] = row
        unique.append(row)
    return {"ok": bool(unique) or not errors, "rows": unique,
            "error": "; ".join(errors[:2]) if not unique else "",
            "checked": checked}


def _txt_kind(value):
    low = (value or "").lower()
    if low.startswith("v=dmarc"):
        return "DMARC record"
    if low.startswith("v=spf"):
        return "SPF record"
    if "verification" in low or low.startswith("ms=") or "site-verify" in low:
        return "verification record"
    return "TXT record"


def _page_text(url, timeout=10, limit=300_000):
    """The page's HTML, or an error. Only what the site serves publicly."""
    try:
        r = requests.get(url, headers=UA, timeout=timeout, stream=True,
                         allow_redirects=True)
    except requests.Timeout:
        return None, "no answer in %ds" % timeout
    except requests.RequestException as e:
        return None, e.__class__.__name__
    if r.status_code >= 400:
        return None, "answered %d" % r.status_code
    ctype = (r.headers.get("content-type") or "").lower()
    if "html" not in ctype and "text" not in ctype:
        return None, "not a web page (%s)" % (ctype.split(";")[0] or "unknown type")
    try:
        body = r.content[:limit].decode(r.encoding or "utf-8", "replace")
    except Exception:
        return None, "could not decode the page"
    return body, ""


def site_contacts(domain, max_pages=5):
    """Contact details the site itself publishes: mailboxes, phone numbers.

    Only pages on this domain, only what is served without logging in, and the
    page each detail came from is kept so it can be checked.
    """
    if not domain:
        return {"ok": False, "error": "no domain", "pages": [], "emails": [],
                "phones": []}
    pages, emails, phones, errors = [], {}, {}, []
    for path in CONTACT_PATHS:
        if len(pages) >= max_pages:
            break
        url = "https://%s%s" % (domain, path)
        html, err = _page_text(url)
        if html is None:
            if path == "":
                errors.append("%s: %s" % (url, err))
            continue
        pages.append(url)
        text = html.replace("&#64;", "@").replace("&#046;", ".")
        for email in _emails_in(text):
            emails.setdefault(email, url)
        for number in TEL_RE.findall(text):
            cleaned = re.sub(r"\s+", " ", number).strip()
            if len(re.sub(r"\D", "", cleaned)) >= 7:
                phones.setdefault(cleaned, url)
        if path == "":
            continue
    for number in list(phones):
        if len(re.sub(r"\D", "", number)) < 7:
            phones.pop(number)
    return {"ok": bool(pages), "pages": pages,
            "emails": [{"email": e, "page": p} for e, p in sorted(emails.items())],
            "phones": [{"number": n, "page": p} for n, p in sorted(phones.items())],
            "error": "; ".join(errors[:2]) if not pages else ""}


def _result_hosts(html, pattern):
    hosts = []
    for match in re.finditer(pattern, html or "", re.I):
        url = match.group(1)
        url = url.replace("&amp;", "&")
        if url.startswith("//"):
            url = "https:" + url
        if not url.startswith("http"):
            continue
        try:
            host = urllib.parse.urlsplit(url).hostname or ""
        except ValueError:
            continue
        host = host.lower().strip(".")
        if host.startswith("www."):
            host = host[4:]
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def _bing_real(href):
    """Bing wraps results in /ck/a?...&u=a1<base64>. Unwrap it."""
    if "bing.com/ck/a" not in href:
        return href
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(href).query)
    raw = (query.get("u") or [""])[0]
    if raw.startswith("a1"):
        raw = raw[2:]
        padded = raw + "=" * (-len(raw) % 4)
        try:
            import base64
            return base64.urlsafe_b64decode(padded).decode("utf-8", "replace")
        except Exception:
            return ""
    return ""


def _hosts_mentioning(html, pattern, needle, window=3000):
    """Hosts whose own result block actually contains the exact phrase.

    An engine that quietly drops the quotes returns pages about the words in
    the address, not pages that mention it. So a result only counts when the
    phrase appears in its block on the page: the check is on what the engine
    returned, not on what we hoped it searched for.
    """
    needle = (needle or "").lower()
    hosts = []
    for match in re.finditer(pattern, html or "", re.I):
        block = html[match.start():match.start() + window]
        if needle and needle not in block.lower():
            continue
        url = match.group(1).replace("&amp;", "&")
        url = urllib.parse.unquote(url)
        if url.startswith("//"):
            url = "https:" + url
        if not url.startswith("http"):
            continue
        try:
            host = urllib.parse.urlsplit(url).hostname or ""
        except ValueError:
            continue
        host = host.lower().strip(".")
        if host.startswith("www."):
            host = host[4:]
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def _search_hosts(query, timeout=15):
    """Ask each engine for the exact phrase; return the hosts it lists.

    The engines are public pages, not APIs. One refusing is reported as a
    refusal, not as "no other domain", because those are different answers.
    """
    errors = []
    for name, template in SEARCHERS:
        url = template.format(q=urllib.parse.quote('"%s"' % query))
        try:
            r = requests.get(url, headers=dict(UA, Accept="text/html"),
                             timeout=timeout)
        except requests.Timeout:
            errors.append("%s: no answer in %ds" % (name, timeout))
            continue
        except requests.RequestException as e:
            errors.append("%s: %s" % (name, e.__class__.__name__))
            continue
        body = r.text or ""
        low = body.lower()
        if r.status_code in (202, 403, 429) or "captcha" in low[:6000] \
                or "unusual traffic" in low[:6000]:
            errors.append("%s: refused this network (HTTP %d)" % (name, r.status_code))
            continue
        if r.status_code >= 400:
            errors.append("%s: answered %d" % (name, r.status_code))
            continue
        if name == "Bing":
            hosts = []
            for href in re.findall(r'<h2><a[^>]+href="([^"]+)"', body):
                real = _bing_real(href.replace("&amp;", "&"))
                if not real:
                    continue
                start = body.find(href)
                block = body[start:start + 3000] if start >= 0 else ""
                if query.lower() not in block.lower():
                    continue
                host = (urllib.parse.urlsplit(real).hostname or "").lower()
                host = host[4:] if host.startswith("www.") else host
                if host and host not in hosts:
                    hosts.append(host)
        elif name == "DuckDuckGo":
            hosts = [urllib.parse.unquote(h) for h in
                     _hosts_mentioning(body, r'uddg=([^"&]+)', query)]
            hosts = [h for h in hosts if "." in h and " " not in h]
        else:
            hosts = _hosts_mentioning(body, r'<a[^>]+href="(https?://[^"]+)"', query)
        hosts = [h for h in hosts if h not in NOT_AN_ANSWER]
        if hosts:
            return {"ok": True, "hosts": hosts, "source": name, "error": ""}
        errors.append("%s: answered, no page listed the exact address" % name)
    return {"ok": False, "hosts": [], "source": "",
            "error": "; ".join(errors[:3]) or "no search source answered"}


def gravatar_domains(email, timeout=12):
    """The accounts a Gravatar profile lists for this address, by domain."""
    digest = hashlib.md5((email or "").strip().lower().encode()).hexdigest()
    data, err = _get_json("https://gravatar.com/%s.json" % digest, timeout=timeout)
    if data is None:
        return {"ok": False, "hosts": [], "error": err}
    entries = data.get("entry") if isinstance(data, dict) else None
    if not entries:
        return {"ok": False, "hosts": [], "error": "no Gravatar profile for this address"}
    hosts = []
    for entry in entries:
        for account in entry.get("accounts") or []:
            host = str(account.get("domain", "") or "").lower()
            if host and host not in hosts:
                hosts.append(host)
    if not hosts:
        return {"ok": False, "hosts": [],
                "error": "the Gravatar profile lists no accounts"}
    return {"ok": True, "hosts": hosts, "error": ""}


def email_elsewhere(email, own_domain=""):
    """Does this address appear on other domains? Public pages only.

    Two independent answers: the profile the address itself publishes
    (Gravatar), and what the public web lists for the exact address. Neither
    one is a registry lookup: no free source says which domains an address was
    used to register.
    """
    own = (own_domain or "").split("@")[-1].lower()
    result = {"email": email, "own": own, "gravatar": [], "web": [],
              "errors": []}
    profile = gravatar_domains(email)
    if profile.get("ok"):
        result["gravatar"] = [h for h in profile["hosts"]
                              if h != own and h not in NOT_AN_ANSWER]
    else:
        result["errors"].append("Gravatar: %s" % profile.get("error", "no answer"))
    web = _search_hosts(email)
    if web.get("ok"):
        result["web"] = [h for h in web["hosts"] if h != own][:15]
        result["web_source"] = web["source"]
    else:
        result["errors"].append(web.get("error", "no search source answered"))
    result["ok"] = bool(result["gravatar"] or result["web"])
    return result


def _section_txt_emails(res):
    out = ["EMAILS IN THE DOMAIN  |  the addresses its own DNS records publish", ""]
    if not res.get("rows"):
        out += _unknown("addresses in TXT records",
                        res.get("error") or "no mailbox appears in this domain's "
                                            "TXT or DMARC record")
        out.append("")
        return "\n".join(out)
    for row in res["rows"]:
        out.append("  %s" % row["email"])
        out.append("    from: %s  (%s)" % (" + ".join(row["records"]), row["kind"]))
    out.append("  source: the domain's own DNS, read over DoH")
    out.append("")
    return "\n".join(out)


def _section_site_contact(res):
    out = ["PUBLISHED CONTACT  |  what the site itself puts up", ""]
    if not res.get("pages"):
        out += _unknown("contact pages",
                        res.get("error") or "no page on this domain answered")
        out.append("")
        return "\n".join(out)
    out.append("  pages read: %d  |  %s" % (len(res["pages"]), res["pages"][0]))
    if res["emails"]:
        out.append("  mailboxes:")
        for row in res["emails"][:10]:
            out.append("    %s" % row["email"])
            out.append("      on: %s" % row["page"])
    else:
        out += _unknown("mailboxes", "no address is printed on the pages read")
    if res["phones"]:
        out.append("  phone numbers:")
        for row in res["phones"][:8]:
            out.append("    %s" % row["number"])
            out.append("      on: %s" % row["page"])
    else:
        out += _unknown("phone numbers", "no phone link on the pages read")
    out.append("  source: the site's own pages, fetched without logging in")
    out.append("")
    return "\n".join(out)


def _section_elsewhere(results, own_domain):
    out = ["THE SAME EMAIL ELSEWHERE  |  other domains that mention it", ""]
    if not results:
        out += _unknown("addresses to check",
                        "no mailbox was found in the records or on the site")
        out.append("")
        return "\n".join(out)
    for item in results:
        out.append("  %s" % item["email"])
        own = item.get("own") or ""
        address_domain = item["email"].split("@")[-1].lower()
        if address_domain and address_domain != own:
            out.append("    this mailbox lives on %s, not on %s"
                       % (address_domain, own or "the site's own domain"))
        if item["gravatar"]:
            out.append("    its own Gravatar profile lists accounts on:")
            for host in item["gravatar"][:10]:
                out.append("      - %s" % host)
        else:
            out += ["    " + line for line in
                    _unknown("Gravatar", item["errors"][0] if item["errors"] else
                             "no profile")]
        if item["web"]:
            out.append("    listed by %s on:" % item.get("web_source", "search"))
            for host in item["web"][:12]:
                out.append("      - %s" % host)
        else:
            reason = "; ".join(e for e in item["errors"] if not e.startswith("Gravatar"))
            out += ["    " + line for line in
                    _unknown("public web", reason or "nothing listed it")]
        out.append("")
    out.append("  This is what public pages say, not a registry record: no free")
    out.append("  source lists the domains an address was used to register.")
    out.append("")
    return "\n".join(out)


def report_chunks(text):
    """Yield the report a section at a time, in a fixed reading order.

    The sections run in parallel, but they are printed in the order a person
    reads them, so a slow source (crt.sh) does not hold up the first lines.
    """
    domain = clean_domain(text)
    head = ["مين ورا الدومين  |  who is behind the domain"]
    if not domain:
        head.append("")
        head += _unknown("domain", "type one, for example example.com")
        yield "\n".join(head)
        return
    head.append("domain: %s" % domain)
    head.append("every line names the source that answered it; %s means that "
                "source had nothing." % UNKNOWN)
    head.append("=" * 66)
    head.append("")
    yield "\n".join(head)

    with ThreadPoolExecutor(max_workers=6) as pool:
        f_reg = pool.submit(registration, domain)
        f_dns = pool.submit(dns_records, domain)
        f_cert = pool.submit(cert_history, domain)
        f_txt = pool.submit(txt_emails, domain)
        f_contact = pool.submit(site_contacts, domain)

        reg = f_reg.result()
        yield _section_registration(reg, domain)

        dns = f_dns.result()
        yield _section_dns(dns)

        f_host = pool.submit(hosting, domain, dns)
        host = f_host.result()
        yield _section_hosting(host)

        yield _section_certs(f_cert.result())

        by_ip = by_ns = {"ok": False, "error": "nothing to look up", "names": []}
        f_ip = f_ns = None
        if host.get("ok"):
            f_ip = pool.submit(names_on_ip, host["ip"])
        if reg.get("ok") and reg["data"]["nameservers"]:
            f_ns = pool.submit(domains_on_nameserver, reg["data"]["nameservers"])
        if f_ip:
            by_ip = f_ip.result()
        if f_ns:
            by_ns = f_ns.result()
        yield _section_neighbours(host, reg, by_ip, by_ns)

        # the people part: the domain's own records, the site's own pages,
        # then whether those addresses show up anywhere else
        txt = f_txt.result()
        yield _section_txt_emails(txt)

        contact = f_contact.result()
        yield _section_site_contact(contact)

        addresses = []
        for row in txt.get("rows") or []:
            if row["email"] not in addresses:
                addresses.append(row["email"])
        for row in contact.get("emails") or []:
            if row["email"] not in addresses:
                addresses.append(row["email"])
        addresses = addresses[:2]          # two is enough; each one is a search
        if addresses:
            with ThreadPoolExecutor(max_workers=len(addresses)) as inner:
                futures = [inner.submit(email_elsewhere, address, domain)
                           for address in addresses]
                results = [f.result() for f in futures]
        else:
            results = []
        yield _section_elsewhere(results, domain)


def as_text(text):
    return "\n".join(report_chunks(text))


def run_gui():                                  # pragma: no cover - manual use
    import sys
    print(as_text(sys.argv[1] if len(sys.argv) > 1 else "example.com"))


if __name__ == "__main__":                      # pragma: no cover
    run_gui()
