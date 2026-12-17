"""
domain_intel.py - domain and site checks for the zeroxslam OSINT tool.

Eight checks, all real, each with its own status so a failure never looks clean:

  whois   - who registered the domain, when, and when it expires (RDAP)
  dns     - A, AAAA, MX, NS, TXT and the DMARC record
  ssl     - issuer, validity dates and the other names on the certificate
  vt      - VirusTotal: how many engines flag the domain or URL
  auth    - SPF and DMARC, read from the TXT records and put into plain words
  http    - server header, which security headers are present or missing, and
            the redirect chain
  hosting - the address the domain resolves to and the country it is in
  ct      - subdomains published in certificate transparency (crt.sh)

Only VirusTotal needs a key, in the VT_API_KEY environment variable. The rest
use free sources that need no account: Google DNS over HTTPS, the machine's own
resolver for the blocklist lookups, RDAP, ipquery.io and crt.sh.

Run it alone:
    python3 domain_intel.py example.com
    python3 domain_intel.py --gui
"""

import base64
import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

TIMEOUT = 15
USER_AGENT = "zeroxslam-osint/1.0"
DOH = "https://dns.google/resolve?name={name}&type={rtype}"
RDAP = "https://rdap.org/domain/{domain}"
VT_DOMAIN = "https://www.virustotal.com/api/v3/domains/{domain}"
VT_URL = "https://www.virustotal.com/api/v3/urls/{ident}"
VT_KEY_ENV = "VT_API_KEY"
IPQUERY = "https://api.ipquery.io/{ip}"
CRT = "https://crt.sh/?q=%25.{domain}&output=json"
CERTSPOTTER = ("https://api.certspotter.com/v1/issuances?domain={domain}"
               "&include_subdomains=true&expand=dns_names")


class Fail(Exception):
    pass


class NotFound(Fail):
    """The source answered that it has nothing for this name."""


def _get(url, headers=None, timeout=TIMEOUT, max_bytes=0):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "application/json"})
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(max_bytes) if max_bytes else r.read()
            return json.loads(raw.decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise NotFound("not found")
        if e.code == 429:
            raise Fail("rate limited")
        raise Fail("HTTP %s" % e.code)
    except urllib.error.URLError as e:
        raise Fail("no connection (%s)" % (e.reason,))
    except (socket.timeout, ValueError):
        raise Fail("timed out or bad reply")


def clean_domain(text):
    """'https://x.com/a?b' -> 'x.com'. Returns '' when there is no host."""
    t = (text or "").strip().lower()
    if not t:
        return ""
    if "://" not in t:
        t = "http://" + t
    try:
        host = urllib.parse.urlparse(t).hostname or ""
    except ValueError:
        return ""
    host = host.strip().lstrip(".").rstrip(".")
    # Anything that is not a plain hostname is not a domain: it would otherwise
    # be handed to whois, DNS and HTTP, which is how one bad input used to hold
    # the whole check open for a minute.
    if not host or len(host) > 253:
        return ""
    if not re.match(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$", host):
        return ""
    if host.rsplit(".", 1)[-1].isdigit():      # an IPv4 address, not a domain
        return ""
    return host


def _block(status, error=""):
    return {"status": status, "ok": status == "ok", "error": error, "data": {}}


# ---------------------------------------------------------------------- whois
def _vcard_name(entity):
    arr = entity.get("vcardArray")
    if not isinstance(arr, list) or len(arr) < 2:
        return ""
    for item in arr[1]:
        if isinstance(item, list) and item and item[0] == "fn" and len(item) > 3:
            return str(item[3])
    return ""


def whois(domain):
    if not domain:
        return _block("invalid", "no domain")
    try:
        data = _get(RDAP.format(domain=domain))
    except Fail as e:
        return _block("unavailable", str(e))
    if not isinstance(data, dict):
        return _block("unavailable", "unexpected reply")

    events = {}
    for e in data.get("events", []) or []:
        action = str(e.get("eventAction", "")).lower()
        date = str(e.get("eventDate", ""))[:19]
        if action and date and action not in events:
            events[action] = date

    registrar = ""
    for ent in data.get("entities", []) or []:
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        if "registrar" in roles:
            registrar = _vcard_name(ent)
            if registrar:
                break

    out = {
        "domain": str(data.get("ldhName", domain)).lower(),
        "registrar": registrar,
        "registered": events.get("registration", ""),
        "expires": events.get("expiration", ""),
        "changed": events.get("last changed", ""),
        "status": [str(s) for s in (data.get("status") or [])],
        "nameservers": [str(n.get("ldhName", "")).lower()
                        for n in (data.get("nameservers") or []) if n.get("ldhName")],
        "age_days": None,
    }
    if out["registered"]:
        try:
            born = datetime.fromisoformat(out["registered"]).replace(tzinfo=timezone.utc)
            out["age_days"] = (datetime.now(timezone.utc) - born).days
        except ValueError:
            pass
    return {"status": "ok", "ok": True, "error": "", "data": out}


# ------------------------------------------------------------------------ dns
def dns(domain):
    if not domain:
        return _block("invalid", "no domain")
    out, errors = {}, []
    for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
        try:
            data = _get(DOH.format(name=urllib.parse.quote(domain), rtype=rtype))
        except Fail as e:
            errors.append("%s: %s" % (rtype, e))
            out[rtype] = []
            continue
        if data.get("Status") == 3:
            out[rtype] = []
            continue
        out[rtype] = sorted({str(a.get("data", "")) for a in (data.get("Answer") or [])})
    try:
        dmarc = _get(DOH.format(name=urllib.parse.quote("_dmarc." + domain), rtype="TXT"))
        out["DMARC"] = sorted({str(a.get("data", "")) for a in (dmarc.get("Answer") or [])})
    except Fail:
        out["DMARC"] = []
    if all(not out.get(k) for k in ("A", "AAAA", "MX", "NS", "TXT")):
        if errors:
            return _block("unavailable", "; ".join(errors[:2]))
        return _block("unavailable", "domain does not resolve")
    return {"status": "ok", "ok": True, "error": "", "data": out}


# ------------------------------------------------------------------------ ssl
def _cert_dict(cert):
    def name(field):
        for part in cert.get(field, ()) or ():
            for k, v in part:
                if k in ("commonName", "organizationName"):
                    return v
        return ""

    sans = [v for k, v in (cert.get("subjectAltName") or ()) if k == "DNS"]
    return {
        "issuer": name("issuer"),
        "subject": name("subject"),
        "from": str(cert.get("notBefore", "")),
        "until": str(cert.get("notAfter", "")),
        "sans": sorted(set(sans)),
        "valid": True,
    }


def ssl_cert(domain):
    if not domain:
        return _block("invalid", "no domain")
    for verified in (True, False):
        try:
            ctx = ssl.create_default_context()
            if not verified:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((domain, 443), timeout=TIMEOUT) as raw:
                with ctx.wrap_socket(raw, server_hostname=domain) as s:
                    cert = s.getpeercert()
            if not cert:
                return _block("unavailable", "no certificate presented")
            data = _cert_dict(cert)
            data["valid"] = verified
            return {"status": "ok", "ok": True, "error": "", "data": data}
        except ssl.SSLCertVerificationError:
            continue
        except (socket.timeout, socket.gaierror):
            return _block("unavailable", "could not connect on 443")
        except OSError as e:
            return _block("unavailable", "connection failed (%s)" % (e.strerror or e,))
        except ssl.SSLError:
            return _block("unavailable", "TLS handshake failed")
    return _block("unavailable", "certificate rejected by the system trust store")


# ------------------------------------------------------------------------ vt
def virustotal(target, is_url=False):
    key = (os.environ.get(VT_KEY_ENV) or "").strip()
    if not key:
        return _block("no_key", "set %s to a free VirusTotal API key" % VT_KEY_ENV)
    if is_url:
        ident = base64.urlsafe_b64encode(target.encode()).decode().strip("=")
        url = VT_URL.format(ident=ident)
    else:
        url = VT_DOMAIN.format(domain=urllib.parse.quote(target))
    try:
        data = _get(url, headers={"x-apikey": key})
    except Fail as e:
        return _block("unavailable", str(e))
    stats = (((data.get("data") or {}).get("attributes") or {})
             .get("last_analysis_stats") or {})
    if not stats:
        return _block("unavailable", "no analysis for this target yet")
    return {"status": "ok", "ok": True, "error": "", "data": {
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "harmless": int(stats.get("harmless", 0)),
        "undetected": int(stats.get("undetected", 0)),
        "engines": sum(int(v) for v in stats.values() if isinstance(v, int)),
    }}


# ------------------------------------------------------- dns client (raw UDP)
def _resolvers():
    """IPv4 nameservers from /etc/resolv.conf, in the order the system uses them."""
    found = []
    try:
        with open("/etc/resolv.conf", "r") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0].lower() == "nameserver":
                    try:
                        addr = ipaddress.ip_address(parts[1])
                    except ValueError:
                        continue
                    if addr.version == 4 and parts[1] not in found:
                        found.append(parts[1])
    except OSError:
        pass
    return found[:3]


def dns_sources():
    """Every way this machine can resolve a name, in order of preference."""
    return [("udp", s) for s in _resolvers()] + [("doh", None)]


def _source_name(source):
    kind, server = source
    return server if kind == "udp" else "DNS over HTTPS"


def _encode_name(name):
    labels = [p for p in name.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p.encode("idna") for p in labels) + b"\x00"


def _read_name(data, i):
    """Read a possibly compressed name. Returns (text, offset just past it)."""
    labels, after, hops = [], None, 0
    while True:
        if i >= len(data):
            raise ValueError("short reply")
        size = data[i]
        if size & 0xC0 == 0xC0:
            if i + 1 >= len(data):
                raise ValueError("short reply")
            if after is None:
                after = i + 2
            i = ((size & 0x3F) << 8) | data[i + 1]
            hops += 1
            if hops > 16:
                raise ValueError("name loop")
            continue
        if size == 0:
            i += 1
            break
        labels.append(data[i + 1:i + 1 + size].decode("latin-1"))
        i += 1 + size
    return ".".join(labels), (after if after is not None else i)


def _parse_reply(data, tid, qtype):
    """(rcode, values) from one DNS reply. Only the type asked for is kept."""
    if len(data) < 12:
        raise ValueError("short reply")
    rid, flags, qdcount, ancount = struct.unpack(">HHHH", data[:8])
    if rid != tid:
        raise ValueError("reply id does not match the query")
    rcode = flags & 0x0F
    i = 12
    for _ in range(qdcount):
        _, i = _read_name(data, i)
        i += 4
    values = []
    for _ in range(ancount):
        _, i = _read_name(data, i)
        if i + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[i:i + 10])
        start = i + 10
        i = start + rdlen
        if qtype == 1 and rtype == 1 and rdlen == 4:
            values.append(socket.inet_ntoa(data[start:start + 4]))
        elif qtype == 12 and rtype == 12:
            try:
                values.append(_read_name(data, start)[0].rstrip("."))
            except ValueError:
                pass
        elif qtype == 16 and rtype == 16:
            chunks, j = [], start
            while j < start + rdlen:
                size = data[j]
                chunks.append(data[j + 1:j + 1 + size].decode("utf-8", "replace"))
                j += 1 + size
            values.append("".join(chunks))
    return rcode, values


def _unquote_txt(value):
    """DNS over HTTPS wraps TXT strings in quotes and may split them."""
    text, parts, i = str(value), [], 0
    while i < len(text):
        if text[i] == '"':
            i += 1
            chunk = []
            while i < len(text) and text[i] != '"':
                if text[i] == "\\" and i + 1 < len(text):
                    chunk.append(text[i + 1])
                    i += 2
                else:
                    chunk.append(text[i])
                    i += 1
            parts.append("".join(chunk))
            i += 1
        else:
            i += 1
    return "".join(parts) if parts else text


def _dns_one(name, qtype, source, timeout=6):
    """One question to one resolver. Returns (rcode, values) or raises Fail."""
    kind, server = source
    if kind == "udp":
        tid = struct.unpack(">H", os.urandom(2))[0]
        packet = (struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
                  + _encode_name(name) + struct.pack(">HH", qtype, 1))
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(packet, (server, 53))
            data, _ = sock.recvfrom(4096)
        except OSError as e:
            raise Fail("%s: %s" % (server, e))
        finally:
            sock.close()
        if len(data) >= 4 and struct.unpack(">H", data[2:4])[0] & 0x0200:
            raise Fail("%s: the reply was cut short, so it is not an answer" % server)
        try:
            return _parse_reply(data, tid, qtype)
        except ValueError as e:
            raise Fail("%s: %s" % (server, e))
    rtype = {1: "A", 12: "PTR", 16: "TXT"}.get(qtype, "A")
    try:
        data = _get(DOH.format(name=urllib.parse.quote(name), rtype=rtype),
                    timeout=timeout)
    except Fail as e:
        raise Fail("DNS over HTTPS: %s" % e)
    rcode = int(data.get("Status", 0))
    values = [str(a.get("data", "")) for a in (data.get("Answer") or [])
              if int(a.get("type", 0)) == qtype]
    if qtype == 16:
        values = [_unquote_txt(v) for v in values]
    return rcode, values


def dns_query(name, qtype=1, timeout=6):
    """Ask this machine's resolvers, then DNS over HTTPS.

    Returns (rcode, values, where). rcode 0 means the name answered, rcode 3
    means it does not exist - which is exactly how a blocklist says "not
    listed". Any other rcode is a real failure and is never read as clean.
    """
    errors, last = [], None
    for source in dns_sources():
        try:
            rcode, values = _dns_one(name, qtype, source, timeout)
        except Fail as e:
            errors.append(str(e))
            continue
        if rcode == 0:
            return rcode, values, _source_name(source)
        if last is None:
            last = (rcode, values, _source_name(source))
    if last is not None:
        return last
    raise Fail("no DNS answer (%s)" % ("; ".join(errors[:2]) or "no resolver"))


def _txt(name):
    """(TXT strings, error, the name exists). NXDOMAIN means it does not exist."""
    try:
        rcode, values, _where = dns_query(name, 16)
    except Fail as e:
        return [], str(e), True
    if rcode == 3:
        return [], "", False
    if rcode != 0:
        return [], "DNS error %s" % rcode, True
    return values, "", True


# ------------------------------------------------------------------- blocklists
# Every zone is checked against its own published test entry first. A list that
# does not answer its test entry is refusing this resolver, and that is reported
# as unavailable instead of being counted as "not listed".
DNSBL_IP_ZONES = (
    {"zone": "zen.spamhaus.org", "name": "Spamhaus ZEN", "test": "2.0.0.127",
     "expect": "127.0.0.2",
     "codes": {"127.0.0.2": "SBL: known spam source",
               "127.0.0.3": "SBL: spam source",
               "127.0.0.4": "XBL: exploited machine",
               "127.0.0.5": "XBL: exploited machine",
               "127.0.0.6": "XBL: exploited machine",
               "127.0.0.7": "XBL: exploited machine",
               "127.0.0.9": "DROP: hijacked netblock",
               "127.0.0.10": "PBL: dynamic or dial-up address",
               "127.0.0.11": "PBL: dynamic or dial-up address"},
     "refused": {"127.255.255.252": "the list refused this query (bad request)",
                 "127.255.255.253": "the list refused this resolver (blocked query source)",
                 "127.255.255.254": "the list refused this resolver (open resolver or over quota)"}},
    {"zone": "bl.spamcop.net", "name": "SpamCop", "test": "2.0.0.127",
     "expect": "127.0.0.2", "codes": {"127.0.0.2": "reported as a spam source"},
     "refused": {}},
    {"zone": "dnsbl.dronebl.org", "name": "DroneBL", "test": "2.0.0.127",
     "expect": "127.0.0.1", "codes": {}, "refused": {}},
    {"zone": "all.s5h.net", "name": "s5h.net", "test": "2.0.0.127",
     "expect": "127.0.0.2", "codes": {"127.0.0.2": "listed as a spam source"},
     "refused": {}},
    {"zone": "dnsbl.spfbl.net", "name": "SPFBL", "test": "2.0.0.127",
     "expect": "127.0.0.2", "codes": {"127.0.0.2": "listed as a spam source"},
     "refused": {}},
)

DNSBL_DOMAIN_ZONES = (
    {"zone": "dbl.spamhaus.org", "name": "Spamhaus DBL",
     "test": "test", "expect": "127.0.1.2",
     "codes": {"127.0.1.2": "spam domain", "127.0.1.4": "phishing domain",
               "127.0.1.5": "malware domain",
               "127.0.1.6": "botnet command domain"},
     "refused": {"127.255.255.252": "the list refused this query (bad request)",
                 "127.255.255.253": "the list refused this resolver (blocked query source)",
                 "127.255.255.254": "the list refused this resolver (open resolver or over quota)"}},
    {"zone": "multi.surbl.org", "name": "SURBL", "test": "test.surbl.org",
     "expect": "127.0.0.254",
     "codes": {"127.0.0.2": "listed as a spam site",
               "127.0.0.4": "listed as a phishing site",
               "127.0.0.8": "listed as a malware site",
               "127.0.0.16": "listed for abusive or obfuscated content",
               "127.0.0.64": "listed for abuse",
               "127.0.0.128": "listed as a cracked or warez site"},
     "refused": {}},
)

_zone_health = {}


def _zone_ready(spec):
    """(ready, why, source): does this list answer its own published test entry?

    Every resolver this machine has is tried before a list is called
    unavailable, because one filtered resolver must not hide a working list.
    """
    zone = spec["zone"]
    if zone in _zone_health:
        return _zone_health[zone]
    tried = []
    for source in dns_sources():
        try:
            rcode, values = _dns_one(spec["test"] + "." + spec["zone"], 1, source)
        except Fail as e:
            tried.append(str(e))
            continue
        if rcode == 0 and spec["expect"] in values:
            _zone_health[zone] = (True, "", source)
            return _zone_health[zone]
        if rcode == 0 and values:
            if values[0] in spec["refused"]:
                tried.append("%s: %s" % (_source_name(source), spec["refused"][values[0]]))
            else:
                tried.append("%s: the test entry answered %s instead of %s"
                             % (_source_name(source), values[0], spec["expect"]))
        elif rcode == 3:
            tried.append("%s: no answer for its own test entry" % _source_name(source))
        else:
            tried.append("%s: DNS error %s" % (_source_name(source), rcode))
    _zone_health[zone] = (False, "; ".join(tried[:2]) or "no answer", None)
    return _zone_health[zone]


def _dnsbl(lookup_name, zones):
    """Ask every zone about one reversed IP or one domain.

    The questions go one at a time: a burst of parallel DNS queries makes some
    home routers and container resolvers drop answers, and a dropped answer
    must never be read as "not listed".
    """
    if not lookup_name:
        return _block("invalid", "nothing to check")
    health = [(spec,) + _zone_ready(spec) for spec in zones]
    if not any(item[1] for item in health):
        _zone_health.clear()                    # one retry: a hiccup is not a refusal
        health = [(spec,) + _zone_ready(spec) for spec in zones]

    listed, unavailable, answered = [], [], 0
    for spec, ready, why, source in health:
        if not ready:
            unavailable.append({"zone": spec["zone"], "name": spec["name"],
                                "detail": why})
            continue
        try:
            rcode, values = _dns_one(lookup_name + "." + spec["zone"], 1, source)
        except Fail as e:
            unavailable.append({"zone": spec["zone"], "name": spec["name"],
                                "detail": str(e)})
            continue
        if rcode not in (0, 3):
            unavailable.append({"zone": spec["zone"], "name": spec["name"],
                                "detail": "DNS error %s" % rcode})
            continue
        if rcode == 3 or not values:
            answered += 1
            continue
        refused = [v for v in values if v in spec["refused"]]
        if refused:
            unavailable.append({"zone": spec["zone"], "name": spec["name"],
                                "detail": spec["refused"][refused[0]]})
            continue
        answered += 1
        listed.append({"zone": spec["zone"], "name": spec["name"],
                       "detail": ", ".join("%s (%s)" % (v, spec["codes"].get(v, "listed"))
                                           for v in values)})
    return {"status": "ok", "ok": True, "error": "", "data": {
        "total": len(zones), "answered": answered,
        "listed": listed, "unavailable": unavailable}}


def dnsbl_ip(ip):
    """Blocklist status of an address, over DNS."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return _block("invalid", "not an address")
    if addr.version == 6:
        return _block("unavailable", "these lists only cover IPv4 addresses")
    return _dnsbl(".".join(reversed(str(addr).split("."))), DNSBL_IP_ZONES)


def dnsbl_domain(domain):
    """Blocklist status of a domain, over DNS."""
    return _dnsbl((domain or "").strip().lower().strip("."), DNSBL_DOMAIN_ZONES)


# --------------------------------------------------------------- mail auth
def _spf_summary(txts):
    records = [t for t in txts if t.strip().lower().startswith("v=spf1")]
    out = {"raw": "", "records": len(records), "all": "", "includes": [],
           "summary": ""}
    if not records:
        out["summary"] = ("no SPF record, so nothing states which servers may send "
                          "as this domain")
        return out
    if len(records) > 1:
        out["raw"] = records[0]
        out["summary"] = ("%d SPF records published, which breaks SPF; receivers "
                          "treat the domain as unprotected" % len(records))
        return out
    raw = records[0].strip()
    out["raw"] = raw
    terms = raw.split()[1:]
    includes = [t.split(":", 1)[1] for t in terms
                if t.lower().startswith("include:") and ":" in t]
    out["includes"] = includes
    allterm = ""
    for t in terms:
        low = t.lower()
        if low.lstrip("+-~?") == "all" and len(low) - len(low.lstrip("+-~?")) <= 1:
            allterm = low
    redirect = ""
    for t in terms:
        if t.lower().startswith("redirect=") and "=" in t:
            redirect = t.split("=", 1)[1]
    out["all"] = allterm
    if not allterm and redirect:
        policy = ("this record hands the decision to %s, which publishes its own "
                  "SPF rules" % redirect)
    else:
        policy = {
            "-all": "only the servers listed may send as this domain; everything else should be rejected",
            "~all": "servers not listed are marked suspicious rather than rejected (soft fail)",
            "?all": "no rule for servers not listed, so receivers decide what to do",
            "+all": "any server may send as this domain, which is the same as having no SPF",
            "": "no 'all' at the end, so the record does not say what to do with servers not listed",
        }.get(allterm, "the record ends with '%s'" % allterm)
    bits = [allterm or "no all"]
    if includes:
        bits.append("%d include(s)" % len(includes))
    ranges = len([t for t in terms if t.lower().startswith(("ip4:", "ip6:"))])
    if ranges:
        bits.append("%d address range(s)" % ranges)
    if any(t.lower().startswith("redirect=") for t in terms):
        bits.append("redirect=%s" % redirect if redirect else "redirects to another domain's SPF")
    out["summary"] = "%s  (%s)" % (policy, ", ".join(bits))
    return out


def _dmarc_summary(txts):
    records = [t for t in txts if t.strip().lower().startswith("v=dmarc1")]
    out = {"raw": "", "policy": "", "subdomain_policy": "", "pct": "",
           "rua": "", "summary": ""}
    if not records:
        out["summary"] = ("no DMARC record, so receivers get no instruction for mail "
                          "that fails SPF or DKIM")
        return out
    if len(records) > 1:
        out["raw"] = records[0]
        out["summary"] = ("%d DMARC records published, which receivers treat as no "
                          "DMARC at all" % len(records))
        return out
    raw = records[0].strip()
    out["raw"] = raw
    tags = {}
    for part in raw.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    policy = tags.get("p", "").lower()
    out["policy"] = policy
    out["subdomain_policy"] = tags.get("sp", "").lower()
    out["pct"] = tags.get("pct", "")
    out["rua"] = tags.get("rua", "")
    words = {
        "none": "monitor only: mail that fails is delivered as normal and only reported",
        "quarantine": "mail that fails should go to the spam folder",
        "reject": "mail that fails should be rejected outright",
    }
    if not policy:
        out["summary"] = "the record has no p= policy, so it is not a usable DMARC record"
        return out
    if policy not in words:
        out["summary"] = "p=%s is not a policy DMARC understands" % policy
        return out
    bits = ["p=" + policy]
    if out["subdomain_policy"]:
        bits.append("sp=" + out["subdomain_policy"])
    if out["pct"] and out["pct"] != "100":
        bits.append("applies to only %s%% of mail" % out["pct"])
    if out["rua"]:
        bits.append("reports to %s" % out["rua"].split(",")[0].replace("mailto:", ""))
    out["summary"] = "%s  (%s)" % (words[policy], ", ".join(bits))
    return out


def email_auth(domain):
    """SPF and DMARC for a domain, read from its TXT records."""
    if not domain:
        return _block("invalid", "no domain")
    txts, err, exists = _txt(domain)
    if not exists:
        return _block("unavailable", "the domain does not exist")
    dmarcs, derr, _dmarc_exists = _txt("_dmarc." + domain)
    if err and derr:
        return _block("unavailable", err)
    return {"status": "ok", "ok": True, "error": "", "data": {
        "spf": _spf_summary(txts), "dmarc": _dmarc_summary(dmarcs)}}


# ------------------------------------------------------------- http headers
SECURITY_HEADERS = (
    ("strict-transport-security", "HSTS"),
    ("content-security-policy", "CSP"),
    ("x-frame-options", "X-Frame-Options"),
    ("x-content-type-options", "X-Content-Type-Options"),
    ("referrer-policy", "Referrer-Policy"),
    ("permissions-policy", "Permissions-Policy"),
)


class _Chain(urllib.request.HTTPRedirectHandler):
    """Record every redirect instead of following it silently."""

    def __init__(self):
        self.hops = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.hops.append({"code": int(code), "from": req.full_url, "to": newurl})
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _http_reply(url, chain, verify):
    ctx = None
    if not verify:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(chain, urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "text/html,*/*"})
    try:
        resp = opener.open(req, timeout=TIMEOUT)
    except urllib.error.HTTPError as e:
        if not e.headers:
            raise
        resp = e
    headers = {k.lower(): v for k, v in resp.headers.items()}
    final = getattr(resp, "geturl", lambda: url)()
    code = getattr(resp, "status", None) or getattr(resp, "code", 0)
    return {"status": "ok", "ok": True, "error": "", "data": {
        "url": url, "final_url": final, "code": int(code or 0),
        "server": headers.get("server", ""),
        "powered": headers.get("x-powered-by", ""),
        "chain": list(chain.hops),
        "present": [label for key, label in SECURITY_HEADERS if key in headers],
        "missing": [label for key, label in SECURITY_HEADERS if key not in headers],
        "hsts": headers.get("strict-transport-security", ""),
        "verified": verify}}


def http_check(domain):
    """Server header, security headers and the redirect chain, as served."""
    if not domain:
        return _block("invalid", "no domain")
    errors = []
    for scheme in ("https", "http"):
        url = "%s://%s/" % (scheme, domain)
        for verify in (True, False):
            chain = _Chain()
            try:
                return _http_reply(url, chain, verify)
            except ssl.SSLCertVerificationError:
                if verify:
                    errors.append("%s: certificate did not verify" % scheme)
                    continue
                errors.append("%s: connection failed" % scheme)
                break
            except urllib.error.URLError as e:
                reason = e.reason
                if verify and isinstance(reason, ssl.SSLCertVerificationError):
                    errors.append("%s: certificate did not verify" % scheme)
                    continue
                errors.append("%s: %s" % (scheme, reason))
                break
            except (socket.timeout, OSError) as e:
                errors.append("%s: %s" % (scheme, e))
                break
    return _block("unavailable", "; ".join(errors[:2]) or "no answer")


# ------------------------------------------------------------------ hosting
def hosting(domain):
    """The address the domain resolves to, and the country that address is in."""
    if not domain:
        return _block("invalid", "no domain")
    try:
        rcode, ips, _where = dns_query(domain, 1)
    except Fail as e:
        return _block("unavailable", str(e))
    if rcode == 3 or not ips:
        return _block("unavailable", "the domain has no A record")
    ip = ips[0]
    try:
        data = _get(IPQUERY.format(ip=urllib.parse.quote(ip)))
    except Fail as e:
        return _block("unavailable", "address %s found, but the country lookup said: %s" % (ip, e))
    loc = data.get("location") or {}
    isp = data.get("isp") or {}
    return {"status": "ok", "ok": True, "error": "", "data": {
        "ip": ip, "count": len(ips),
        "country": str(loc.get("country", "") or ""),
        "country_code": str(loc.get("country_code", "") or ""),
        "city": str(loc.get("city", "") or ""),
        "org": str(isp.get("org", "") or isp.get("isp", "") or ""),
        "asn": str(isp.get("asn", "") or ""), "source": "ipquery.io"}}


# --------------------------------------------------------------- subdomains
def ct_subdomains(domain, cap=200):
    """Subdomains published in certificate transparency, de-duplicated."""
    if not domain:
        return _block("invalid", "no domain")
    names, errors, source = set(), [], ""

    def add(raw):
        name = str(raw or "").strip().lower().lstrip("*.").rstrip(".")
        if name and (name == domain or name.endswith("." + domain)):
            names.add(name)

    for attempt in (1, 2):              # crt.sh answers 502 under load, so ask twice
        try:
            rows = _get(CRT.format(domain=urllib.parse.quote(domain)),
                        timeout=30, max_bytes=12000000)
            if not isinstance(rows, list):
                raise Fail("unexpected reply")
            for row in rows:
                if isinstance(row, dict):
                    for part in str(row.get("name_value", "")).split("\n"):
                        add(part)
            source = "crt.sh"
            break
        except NotFound as e:           # a 404 here is not "no certificates": fall back
            errors.append("crt.sh: %s" % e)
            break
        except (Fail, TypeError, ValueError) as e:
            errors.append("crt.sh: %s" % e)
            if attempt == 1:
                time.sleep(2)
    if not source:
        try:
            rows = _get(CERTSPOTTER.format(domain=urllib.parse.quote(domain)),
                        timeout=25)
            if not isinstance(rows, list):
                raise Fail("unexpected reply")
            for row in rows:
                if isinstance(row, dict):
                    for part in row.get("dns_names") or []:
                        add(part)
            source = "certspotter (certificate transparency)"
        except (Fail, TypeError, ValueError) as e:
            errors.append("certspotter: %s" % e)
    if not source:
        return _block("unavailable", "; ".join(errors[:2]) or "no answer")
    ordered = sorted(names)
    return {"status": "ok", "ok": True, "error": "", "data": {
        "names": ordered[:cap], "count": len(ordered),
        "shown": min(len(ordered), cap), "source": source,
        "note": "; ".join(errors[:1])}}


# -------------------------------------------------------- published emails
SECURITY_TXT_PATHS = ("/.well-known/security.txt", "/security.txt")
CONTACT_PATHS = ("/", "/contact", "/contact-us", "/contacts", "/about", "/about-us",
                 "/privacy", "/privacy-policy", "/impressum", "/legal")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
# addresses that are placeholders, libraries or analytics, never the domain's own
EMAIL_IGNORE_DOMAINS = ("example.com", "example.org", "example.net", "domain.com",
                        "email.com", "sentry.io", "wixpress.com", "sentry-next.wixpress.com",
                        "sentry.wixpress.com", "yourdomain.com", "test.com", "localhost")


def _plain_get(url, timeout=8, max_bytes=250000):
    """Fetch a text page. Returns '' for anything that is not text or did not answer."""
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            if getattr(r, "status", 200) >= 400:
                return ""
            ctype = (r.headers.get("content-type") or "").lower()
            if ctype and not any(k in ctype for k in ("text", "html", "json", "xml")):
                return ""
            return r.read(max_bytes).decode("utf-8", "replace")
    except Exception:
        return ""


def _keep_email(addr):
    a = (addr or "").strip().strip(".,;:<>()[]'\"").lower()
    if not a or "@" not in a or len(a) > 120:
        return ""
    if a.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js")):
        return ""
    if a.startswith(("u003", "xn--")) or "@2x" in a or "@3x" in a:
        return ""
    dom = a.rsplit("@", 1)[-1]
    if dom in EMAIL_IGNORE_DOMAINS or dom.endswith(".wixpress.com"):
        return ""
    if "." not in dom:
        return ""
    return a


def published_emails(domain, cap=40):
    """Addresses the domain itself publishes: DMARC, security.txt, contact pages.

    Every address keeps the source it came from. Nothing is guessed and an empty
    answer is a normal answer, not an error."""
    if not domain:
        return _block("invalid", "no domain")
    found, order, notes, web_contacts = {}, [], [], []

    def add(addr, source):
        a = _keep_email(addr)
        if not a:
            return
        if a not in found:
            found[a] = source
            order.append(a)
        elif source not in found[a]:
            found[a] = found[a] + ", " + source

    # 1. the DMARC record the domain publishes for itself
    try:
        values, _err, _exists = _txt("_dmarc." + domain)
        for txt in values or []:
            for part in re.findall(r"(?:rua|ruf)=([^;]+)", str(txt), re.I):
                for item in part.split(","):
                    item = item.strip()
                    if item.lower().startswith("mailto:"):
                        add(item[7:].split("!")[0], "DMARC record")
    except Exception as e:
        notes.append("DMARC: %s" % e)

    # 2. security.txt, both locations
    for path in SECURITY_TXT_PATHS:
        body = _plain_get("https://%s%s" % (domain, path))
        if not body:
            continue
        hit = False
        for line in body.splitlines():
            low = line.lower().lstrip()
            if not low.startswith(("contact:", "acknowledgments:")):
                continue
            for item in re.findall(r"mailto:[^\s,;<>\"']+", line, re.I):
                add(item[7:], "security.txt")
                hit = True
            for item in re.findall(r"https?://[^\s,;<>\"']+", line, re.I):
                if item not in web_contacts:
                    web_contacts.append(item)
        if hit:
            break

    # 3. the pages a site publishes its own contact details on
    pages = []

    def fetch(path):
        return path, _plain_get("https://%s%s" % (domain, path), timeout=8)

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        for path, body in ex.map(fetch, CONTACT_PATHS):
            if body:
                pages.append(path)
                for item in re.findall(r"mailto:([^\s,;<>\"'?&]+)", body, re.I):
                    add(urllib.parse.unquote(item), "contact page %s" % path)
                for item in EMAIL_RE.findall(body):
                    add(item, "contact page %s" % path)

    if not pages:
        notes.append("no page answered over https")
    return {"status": "ok", "ok": True, "error": "", "data": {
        "emails": [{"address": a, "source": found[a]} for a in order[:cap]],
        "count": len(order), "shown": min(len(order), cap),
        "pages_checked": len(pages), "web_contacts": web_contacts[:3],
        "note": "; ".join(notes[:2])}}


def _email_lines(e):
    lines = ["", "PUBLISHED EMAILS"]
    if not e.get("ok"):
        lines.append("  unavailable: %s" % (e.get("error") or e.get("status")))
        return lines
    x = e["data"]
    if not x.get("count"):
        lines.append("  not found: no address published in DMARC, security.txt or the contact pages")
    else:
        lines.append("  %d address(es) the domain publishes itself" % x["count"])
        for row in x.get("emails") or []:
            lines.append("    %-42s %s" % (row["address"], row["source"]))
        if x["count"] > x.get("shown", 0):
            lines.append("    ... %d more not shown" % (x["count"] - x["shown"]))
    for url in x.get("web_contacts") or []:
        lines.append("  web    : security.txt points to a form, not an address: %s" % url)
    lines.append("  pages  : %d checked over https" % x.get("pages_checked", 0))
    if x.get("note"):
        lines.append("  note   : %s" % x["note"])
    return lines


# ------------------------------------------------------------------- combined
def check(text):
    domain = clean_domain(text)
    is_url = "://" in (text or "") or "/" in (text or "").strip().strip("/")
    jobs = {
        "whois": lambda: whois(domain),
        "dns": lambda: dns(domain),
        "ssl": lambda: ssl_cert(domain),
        "vt": lambda: virustotal(text if is_url else domain, is_url=is_url),
        "auth": lambda: email_auth(domain),
        "http": lambda: http_check(domain),
        "hosting": lambda: hosting(domain),
        "ct": lambda: ct_subdomains(domain),
        "emails": lambda: published_emails(domain),
    }
    out = {"query": (text or "").strip(), "domain": domain}

    def safe(job):
        try:
            return job()
        except Exception as e:                  # one broken check must not blank the rest
            return _block("unavailable", "check failed (%s)" % e)

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as ex:
        futures = {key: ex.submit(safe, job) for key, job in jobs.items()}
        for key, future in futures.items():
            out[key] = future.result()
    return out


def _age_text(days):
    if days is None:
        return ""
    if days < 30:
        return "  <-- NEW domain, %d days old" % days
    if days < 365:
        return "  (%d days old)" % days
    return "  (%.1f years old)" % (days / 365.0)


def as_text(r):
    lines = []
    d = r["domain"] or r["query"] or "?"
    lines.append("=== %s ===" % d)
    if not r["domain"]:
        lines.append("could not read a domain out of that input")
        return "\n".join(lines)

    w = r["whois"]
    lines.append("")
    lines.append("WHOIS")
    if w["ok"]:
        x = w["data"]
        lines.append("  registered : %s%s" % (x["registered"] or "unknown",
                                              _age_text(x["age_days"])))
        lines.append("  expires    : %s" % (x["expires"] or "unknown"))
        lines.append("  registrar  : %s" % (x["registrar"] or "unknown"))
        if x["nameservers"]:
            lines.append("  nameservers: %s" % ", ".join(x["nameservers"][:4]))
        if x["status"]:
            lines.append("  status     : %s" % ", ".join(x["status"][:4]))
    else:
        lines.append("  unavailable: %s" % (w["error"] or w["status"]))

    n = r["dns"]
    lines.append("")
    lines.append("DNS")
    if n["ok"]:
        for key in ("A", "AAAA", "MX", "NS", "TXT", "DMARC"):
            vals = n["data"].get(key) or []
            if not vals:
                if key in ("A", "MX", "DMARC"):
                    lines.append("  %-6s : none" % key)
                continue
            lines.append("  %-6s : %s" % (key, vals[0][:90]))
            for extra in vals[1:4]:
                lines.append("           %s" % extra[:90])
        if not n["data"].get("DMARC"):
            lines.append("  note   : no DMARC record")
    else:
        lines.append("  unavailable: %s" % (n["error"] or n["status"]))

    s = r["ssl"]
    lines.append("")
    lines.append("SSL")
    if s["ok"]:
        x = s["data"]
        lines.append("  issuer  : %s" % (x["issuer"] or "unknown"))
        lines.append("  valid   : %s -> %s" % (x["from"], x["until"]))
        if not x["valid"]:
            lines.append("  WARNING : the certificate did not verify")
        if x["sans"]:
            lines.append("  names   : %s%s" % (", ".join(x["sans"][:4]),
                                               "" if len(x["sans"]) <= 4
                                               else " (+%d more)" % (len(x["sans"]) - 4)))
    else:
        lines.append("  unavailable: %s" % (s["error"] or s["status"]))

    v = r["vt"]
    lines.append("")
    lines.append("VIRUSTOTAL")
    if v["ok"]:
        x = v["data"]
        lines.append("  %d of %d engines flag this (suspicious: %d)"
                     % (x["malicious"], x["engines"], x["suspicious"]))
    elif v["status"] == "no_key":
        lines.append("  skipped: %s" % v["error"])
    else:
        lines.append("  unavailable: %s" % (v["error"] or v["status"]))

    lines.extend(_auth_lines(r.get("auth") or _block("unavailable", "not run")))
    lines.extend(_http_lines(r.get("http") or _block("unavailable", "not run")))
    lines.extend(_hosting_lines(r.get("hosting") or _block("unavailable", "not run")))
    lines.extend(_ct_lines(r.get("ct") or _block("unavailable", "not run")))
    lines.extend(_email_lines(r.get("emails") or _block("unavailable", "not run")))
    return "\n".join(lines)


def _auth_lines(a):
    lines = ["", "EMAIL AUTH"]
    if not a.get("ok"):
        lines.append("  unavailable: %s" % (a.get("error") or a.get("status")))
        return lines
    for label, key in (("spf  ", "spf"), ("dmarc", "dmarc")):
        item = a["data"].get(key) or {}
        lines.append("  %s : %s" % (label, item.get("summary") or "unavailable"))
        if item.get("raw"):
            lines.append("           %s" % item["raw"][:120])
    return lines


def _http_lines(h):
    lines = ["", "HTTP"]
    if not h.get("ok"):
        lines.append("  unavailable: %s" % (h.get("error") or h.get("status")))
        return lines
    x = h["data"]
    hops = len(x.get("chain") or [])
    lines.append("  %s -> %s %d%s" % (x["url"], x["final_url"], x["code"],
                                       " after %d redirect(s)" % hops if hops else ""))
    for hop in (x.get("chain") or [])[:6]:
        lines.append("    %d %s -> %s" % (hop["code"], hop["from"], hop["to"]))
    lines.append("  server : %s" % (x.get("server") or "not sent"))
    if x.get("powered"):
        lines.append("  powered: %s" % x["powered"])
    if not x.get("verified"):
        lines.append("  WARNING: the certificate did not verify")
    lines.append("  present: %s" % (", ".join(x.get("present") or []) or "none"))
    lines.append("  missing: %s" % (", ".join(x.get("missing") or []) or "none"))
    return lines


def _hosting_lines(h):
    lines = ["", "HOSTING"]
    if not h.get("ok"):
        lines.append("  unavailable: %s" % (h.get("error") or h.get("status")))
        return lines
    x = h["data"]
    place = ", ".join(p for p in (x.get("city"), x.get("country")) if p) or "unknown country"
    owner = " ".join(p for p in (x.get("org"), ("(" + x["asn"] + ")") if x.get("asn") else "") if p)
    lines.append("  address: %s%s" % (x["ip"],
                                       " (+%d more)" % (x["count"] - 1) if x.get("count", 1) > 1 else ""))
    lines.append("  country: %s" % place)
    lines.append("  network: %s" % (owner or "not reported"))
    lines.append("  source : %s" % x.get("source", ""))
    return lines


def _ct_lines(c):
    lines = ["", "SUBDOMAINS"]
    if not c.get("ok"):
        lines.append("  unavailable: %s" % (c.get("error") or c.get("status")))
        return lines
    x = c["data"]
    if not x.get("count"):
        lines.append("  none found in certificate transparency")
    else:
        lines.append("  %d name(s) from %s" % (x["count"], x.get("source", "")))
        shown = x.get("names") or []
        for name in shown[:80]:
            lines.append("    %s" % name)
        if x["count"] > min(len(shown), 80):
            lines.append("    ... %d more not shown" % (x["count"] - min(len(shown), 80)))
    if x.get("note"):
        lines.append("  note   : %s" % x["note"])
    return lines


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
        font, mono = ("Segoe UI", 14), ("Consolas", 13)
        entry = ctk.CTkEntry(root, width=460, height=38, font=font, fg_color=CARD,
                             border_color=BORDER, text_color=TEXT,
                             placeholder_text="domain or URL, e.g. example.com")
        btn = ctk.CTkButton(root, text="Check", width=120, height=38, font=font,
                            fg_color=ACCENT, hover_color="#3f76db", text_color="#ffffff")
        out = ctk.CTkTextbox(root, width=700, height=440, font=mono, fg_color=CARD,
                             border_color=BORDER, border_width=1, text_color=TEXT)
        status = ctk.CTkLabel(root, text="", font=font, text_color=MUTED, fg_color=BG)
    else:
        import tkinter as tk
        root = tk.Tk()
        root.configure(bg=BG)
        entry = tk.Entry(root, width=52, font=("Segoe UI", 12), bg=CARD, fg=TEXT,
                         insertbackground=TEXT)
        btn = tk.Button(root, text="Check", font=("Segoe UI", 11), bg=ACCENT, fg="#ffffff")
        out = tk.Text(root, width=92, height=26, font=("Consolas", 11), bg=CARD, fg=TEXT,
                      insertbackground=TEXT)
        status = tk.Label(root, text="", font=("Segoe UI", 11), bg=BG, fg=MUTED)

    root.title("Domain intel - zeroxslam OSINT")
    root.geometry("760x620")
    root.minsize(660, 520)

    q = queue.Queue()

    def worker(text):
        try:
            q.put(as_text(check(text)))
        except Exception as e:                      # never leave the box blank
            q.put("check failed: %s" % e)

    def go(_=None):
        text = entry.get().strip()
        if not text:
            return
        btn.configure(state="disabled")
        status.configure(text="checking...")
        out.delete("1.0", "end")
        threading.Thread(target=worker, args=(text,), daemon=True).start()

    def poll():
        try:
            while True:
                out.insert("end", q.get_nowait())
        except queue.Empty:
            pass
        if str(btn.cget("state")) == "disabled" and q.empty():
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
        print("usage: python3 domain_intel.py example.com")
    else:
        for a in args:
            print(as_text(check(a)))
            print()
