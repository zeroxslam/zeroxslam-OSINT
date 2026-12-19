#!/usr/bin/env python3
"""CheckLink certificate watch - one scan window.

  python3 watch_scan.py --out watchlist.json

What it does, in plain words:
  1. Asks crtlog.com (a public certificate-transparency search) for every
     certificate name that contains one of the brand words in watch_brands.json.
  2. Asks crt.sh the same question; crt.sh is often degraded, so a failure
     there is recorded in source_health and the run carries on.
  3. Keeps the names that carry a brand word AND a payment/urgency word, and
     throws away domains the brand itself owns.
  4. Looks up each survivor in RDAP to get the registration date, registrar,
     status and name servers. No date means "under review", never "safe".
  5. Writes the same JSON shape the site's certificate-watch section reads.

The numbers describe ONE window (the last --window-days days of certificates
plus whatever the sources still return). They are recomputed from scratch on
every run, so they do not climb forever.

Nothing is uploaded, pushed or sent by this script. It only writes --out.
"""

import argparse
import base64
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from watch_acronym_rule import would_drop

try:
    from cryptography import x509
except ImportError:  # the live tail needs it; the other two legs do not
    x509 = None

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

CRTLOG = "https://crtlog.com/api/v1/query"
# crtlog's documented limits: anonymous 20 searches a day and 1 per 5 s,
# with an API key 500 a day and 1 per second. A rate limit does not clear by
# retrying inside one run, so the scan stops and says so instead of grinding.
CRTLOG_KEY = os.environ.get("CRTLOG_API_KEY", "").strip()
CRTLOG_SPACING = 1.05 if CRTLOG_KEY else 5.2
CRTSH = "https://crt.sh/"
RDAP = "https://www.rdap.net/domain/"
CT_LOG_LIST = "https://www.gstatic.com/ct/log_list/v3/log_list.json"

# payment / urgency words that turn a brand name into a lure
LURES = [
    "pay", "pays", "payment", "payments", "paying", "paid", "cash", "wallet",
    "invoice", "invoices", "transfer", "refund", "urgent", "verify", "verified",
    "secure", "security", "login", "signin", "update", "billing", "bill",
    "topup", "recharge", "voucher", "gift", "bonus", "claim", "support",
    "service", "services", "account", "accounts", "online", "portal", "help",
    "confirm", "sadad", "collect", "kiosk", "branch", "loan", "credit", "card",
]

# second-level public suffixes we have to keep together when we cut a domain
TWO_LEVEL = {
    "com.eg", "net.eg", "org.eg", "gov.eg", "edu.eg", "info.eg", "science.eg",
    "com.sa", "com.ae", "co.uk", "org.uk", "com.br", "com.tr", "co.in",
    "com.cn", "com.au", "co.jp", "com.my", "com.ng", "com.qa", "com.kw",
}

FOUND_AT = dt.datetime.now(dt.timezone.utc).date()
AGE_LIMIT_DAYS = 730


def fetch(url, timeout=30, tries=3, backoff=6.0):
    last = None
    for attempt in range(tries):
        try:
            headers = {"User-Agent": UA, "Accept": "application/json"}
            if CRTLOG_KEY and url.startswith("https://crtlog.com/"):
                headers["Authorization"] = "Bearer " + CRTLOG_KEY
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read().decode("utf-8", "replace"), r.status
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (400, 401, 403, 404):
                return None, e.code
            if e.code == 429:
                return None, 429
            if e.code in (500, 502, 503, 504):
                time.sleep(backoff * (attempt + 1))
                continue
        except Exception as e:  # timeouts, resets, dns
            last = e
        time.sleep(backoff * (attempt + 1))
    return None, getattr(last, "code", 0)


def brand_in_name(token, name):
    """The brand word has to be a whole label, or sit at a label boundary.

    fawry.com matches "fawry". my-fawry.com and fawry_pay.com match, because a
    hyphen or underscore separates the word. fawry2.com matches, because a digit
    does. fawrypay.com does not match, and neither does bronbemaling.com for
    "nbe": a word glued inside a longer word is not the brand.
    """
    token = (token or "").lower()
    if not token:
        return False
    for label in name.lower().split("."):
        if label == token:
            return True
        for part in re.split(r"[-_]", label):
            if part == token:
                return True
            if part.startswith(token) and part[len(token):len(token) + 1].isdigit():
                return True
            if part.endswith(token) and part[:-len(token)][-1:].isdigit():
                return True
    return False


def registrable(name):
    """a.b.c.com -> c.com, and keep com.eg / com.ph / co.uk style suffixes whole."""
    name = name.lower().strip().lstrip("*.").rstrip(".")
    parts = [p for p in name.split(".") if p]
    if len(parts) < 2:
        return name
    last2 = ".".join(parts[-2:])
    if last2 in TWO_LEVEL and len(parts) >= 3:
        return ".".join(parts[-3:])
    # any com.XX / co.XX / org.XX / net.XX / gov.XX / edu.XX / ac.XX is a public suffix
    if len(parts) >= 3 and parts[-2] in ("com", "co", "org", "net", "gov", "edu", "ac", "or", "ne", "go") \
            and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return last2


def clean_name(raw):
    n = str(raw or "").lower().strip().lstrip("*.").rstrip(".")
    if not n or " " in n or "@" in n or n.startswith("-"):
        return None
    if "." not in n or len(n) > 253:
        return None
    if not re.match(r"^[a-z0-9.\-]+$", n):
        return None
    if n.endswith((".local", ".internal", ".invalid", ".test", ".example")):
        return None
    return n


def crtlog_brand(token, per_brand, max_pages, pause):
    """Every certificate name crtlog returns for this token."""
    names = {}
    offset = 0
    pages = 0
    health = "ok"
    while pages < max_pages:
        q = "%s?q=%s&limit=%d&offset=%d" % (
            CRTLOG, urllib.parse.quote(token), min(per_brand, 1000), offset)
        body, status = fetch(q)
        if body is None:
            if status == 429:
                health = "rate_limited"
            else:
                health = "failed" if status in (0, 403, 500, 502, 503) else "degraded"
            break
        try:
            data = json.loads(body)
        except ValueError:
            health = "degraded"
            break
        rows = data.get("results") or []
        for row in rows:
            for san in (row.get("sans") or []):
                n = clean_name(san)
                if n:
                    names.setdefault(n, row.get("not_before"))
            pd = clean_name(row.get("parent_domain"))
            if pd:
                names.setdefault(pd, row.get("not_before"))
        pages += 1
        offset += per_brand
        if not data.get("has_more") or not rows:
            break
        time.sleep(pause)
    return names, health


def crtsh_brand(token, timeout=25):
    """crt.sh keyword search. Often 502; that is recorded, not hidden."""
    q = "%s?q=%s&output=json" % (CRTSH, urllib.parse.quote("%" + token + "%"))
    body, status = fetch(q, timeout=timeout, tries=1)
    if body is None:
        return {}, ("failed" if status in (0, 500, 502, 503) else "degraded")
    try:
        rows = json.loads(body)
    except ValueError:
        return {}, "degraded"
    if not isinstance(rows, list):
        return {}, "degraded"
    names = {}
    for row in rows:
        for field in ("name_value", "common_name"):
            for line in str(row.get(field) or "").splitlines():
                n = clean_name(line)
                if n:
                    names.setdefault(n, row.get("not_before_ts"))
    return names, "ok"


def read_cursor(url, timeout=15):
    """Where the last run stopped, kept in the published dataset itself."""
    body, status = fetch((url or "").rstrip("/") + "/", timeout=timeout, tries=1)
    if body is None:
        return 0
    try:
        data = json.loads(body)
    except ValueError:
        return 0
    watch = data.get("watch") or {}
    try:
        return int(watch.get("cursor") or 0)
    except (TypeError, ValueError):
        return 0


def ct_logs(limit=2, timeout=20):
    """A couple of usable logs from Google's public CT log list."""
    body, status = fetch(CT_LOG_LIST, timeout=timeout, tries=1)
    if body is None:
        return []
    try:
        data = json.loads(body)
    except ValueError:
        return []
    picked = []
    for operator in data.get("operators") or []:
        for log in operator.get("logs") or []:
            state = log.get("state") or {}
            url = (log.get("url") or "").rstrip("/")
            if ("usable" in state or "readonly" in state) and url.startswith("https://"):
                picked.append(url)
    return picked[:limit]


def leaf_sans(leaf_input):
    """The DNS names inside one CT log entry (base64 MerkleTreeLeaf)."""
    if x509 is None:
        return []
    try:
        raw = base64.b64decode(leaf_input)
    except Exception:
        return []
    if len(raw) < 15:
        return []
    if int.from_bytes(raw[10:12], "big") != 0:      # 0 = x509_entry
        return []
    clen = int.from_bytes(raw[12:15], "big")
    der = raw[15:15 + clen]
    if not der:
        return []
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception:
        return []
    out = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        out.extend(ext.value.get_values_for_type(x509.DNSName))
    except Exception:
        pass
    return out


def _ct_page(job):
    log_url, first, last, timeout = job
    body, status = fetch("%s/ct/v1/get-entries?start=%d&end=%d" % (log_url, first, last),
                         timeout=timeout, tries=1)
    if body is None:
        return []
    try:
        return json.loads(body).get("entries") or []
    except ValueError:
        return []


def live_tail(tokens, entries=6000, logs_limit=6, workers=8, timeout=20):
    """The newest entries in public CT logs, kept only where a brand word appears.

    A certificate appears here minutes after it is issued, before the keyword
    indexes have picked it up. Bounded: a fixed number of entries per log, and
    the log answers about 27 entries per request however many are asked for.
    """
    if x509 is None:
        return {}, "unavailable"
    jobs = []
    for log_url in ct_logs(limit=logs_limit):
        body, status = fetch(log_url + "/ct/v1/get-sth", timeout=timeout, tries=1)
        if body is None:
            continue
        try:
            size = int(json.loads(body).get("tree_size") or 0)
        except (ValueError, TypeError):
            continue
        if size <= 0:
            continue
        first = max(0, size - entries)
        while first < size:
            last = min(first + 127, size - 1)
            jobs.append((log_url, first, last, timeout))
            first = last + 1
    if not jobs:
        return {}, "failed"
    names = {}
    seen = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for rows in pool.map(_ct_page, jobs):
            seen += len(rows)
            for row in rows:
                for san in leaf_sans(row.get("leaf_input") or ""):
                    n = clean_name(san)
                    if n and any(t in n for t in tokens):
                        names.setdefault(n, None)
    return names, ("ok" if seen else "failed")


def rdap_lookup(domain, timeout=20):
    body, status = fetch(RDAP + urllib.parse.quote(domain), timeout=timeout, tries=1)
    if body is None:
        return {"ok": False, "status": status}
    try:
        d = json.loads(body)
    except ValueError:
        return {"ok": False, "status": status}
    out = {"ok": True, "registered": None, "expires": None, "registrar": None,
           "registrar_iana": None, "status": [], "ns": [], "country": None}
    for ev in d.get("events") or []:
        action = (ev.get("eventAction") or "").lower()
        if action == "registration":
            out["registered"] = (ev.get("eventDate") or "")[:10]
        elif action == "expiration":
            out["expires"] = (ev.get("eventDate") or "")[:10]
    for ent in d.get("entities") or []:
        roles = ent.get("roles") or []
        if "registrar" in roles:
            vc = ent.get("vcardArray") or []
            if len(vc) > 1:
                for item in vc[1]:
                    if item and item[0] == "fn" and len(item) > 3:
                        out["registrar"] = str(item[3])[:120]
            for sub in ent.get("publicIds") or []:
                if (sub.get("type") or "").lower() == "iana registrar id":
                    out["registrar_iana"] = str(sub.get("identifier") or "")
        if "registrant" in roles:
            vc = ent.get("vcardArray") or []
            if len(vc) > 1:
                for item in vc[1]:
                    if item and item[0] == "adr" and len(item) > 3 and isinstance(item[3], dict):
                        out["country"] = item[3].get("cc") or out["country"]
    out["status"] = [str(s) for s in (d.get("status") or [])][:8]
    out["ns"] = sorted({str(n.get("ldhName") or "").lower()
                        for n in (d.get("nameservers") or []) if n.get("ldhName")})[:6]
    return out


def asn_for_ip(ip, timeout=10):
    body, status = fetch("https://ipinfo.io/%s/json" % ip, timeout=timeout, tries=1)
    if body is None:
        return None, None
    try:
        d = json.loads(body)
    except ValueError:
        return None, None
    org = d.get("org") or ""
    asn = None
    m = re.match(r"^(AS\d+)\s+(.*)$", org)
    if m:
        asn, org = m.group(1), m.group(2)
    return asn, (org or None)



# ---------------------------------------------------------------------------
# the per-domain "panel": everything a row shows inline, gathered once here so
# the page never has to look anything up. Every key is a value or null.
# ---------------------------------------------------------------------------
PANEL_KEYS = [
    "archive_first", "ssl_issuer", "ssl_expiry", "ssl_valid", "security_txt",
    "published_emails", "subdomains", "dns_a", "dns_ns", "dns_spf", "dns_dmarc",
    "hsts", "csp", "x_frame_options",
]

DOH = "https://cloudflare-dns.com/dns-query?name=%s&type=%s"


def doh(name, rtype, timeout=8):
    url = DOH % (urllib.parse.quote(name), rtype)
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": UA, "Accept": "application/dns-json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None
    answers = data.get("Answer")
    if answers is None:
        return [] if data.get("Status") == 0 else None
    return answers


def tls_facts(domain, timeout=8):
    import socket
    import ssl
    out = {"ssl_issuer": None, "ssl_expiry": None, "ssl_valid": None}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert()
    except Exception:
        out["ssl_valid"] = False
        return out
    out["ssl_valid"] = True
    issuer = cert.get("issuer") or []
    parts = []
    for rdn in issuer:
        for k, v in rdn:
            if k in ("organizationName", "commonName"):
                parts.append(str(v))
    out["ssl_issuer"] = " / ".join(dict.fromkeys(parts))[:120] or None
    nb = cert.get("notAfter")
    if nb:
        try:
            out["ssl_expiry"] = dt.datetime.strptime(nb, "%b %d %H:%M:%S %Y %Z").date().isoformat()
        except ValueError:
            out["ssl_expiry"] = None
    return out


def http_facts(domain, timeout=8):
    out = {"hsts": None, "csp": None, "x_frame_options": None,
           "security_txt": None, "published_emails": None}
    try:
        req = urllib.request.Request("https://%s/" % domain, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            h = r.headers
            out["hsts"] = (h.get("Strict-Transport-Security") or "").strip() or None
            out["csp"] = (h.get("Content-Security-Policy") or "").strip()[:300] or None
            out["x_frame_options"] = (h.get("X-Frame-Options") or "").strip() or None
    except Exception:
        pass
    try:
        req = urllib.request.Request("https://%s/.well-known/security.txt" % domain,
                                     headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(8192).decode("utf-8", "replace")
        out["security_txt"] = body.strip()[:600] or None
        mails = re.findall(r"[Mm]ailto:([^\s,;>]+@[^\s,;>]+)", body)
        out["published_emails"] = sorted(set(mails))[:5]
    except Exception:
        pass
    return out


def wayback_first(domain, timeout=10):
    url = ("https://archive.org/wayback/available?url=%s&timestamp=1996"
           % urllib.parse.quote(domain))
    body, status = fetch(url, timeout=timeout, tries=1, backoff=2)
    if body is None:
        return None
    try:
        d = json.loads(body)
    except ValueError:
        return None
    snap = (d.get("archived_snapshots") or {}).get("closest") or {}
    ts = str(snap.get("timestamp") or "")
    if len(ts) >= 8:
        return "%s-%s-%s" % (ts[0:4], ts[4:6], ts[6:8])
    return None


def panel_for(domain, names_under, timeout=8):
    panel = {k: None for k in PANEL_KEYS}
    a = doh(domain, "A")
    if a is not None:
        panel["dns_a"] = sorted({str(x.get("data")) for x in a if x.get("type") == 1})[:6]
    ns = doh(domain, "NS")
    if ns is not None:
        panel["dns_ns"] = sorted({str(x.get("data")).rstrip(".") for x in ns if x.get("type") == 2})[:6]
    txt = doh(domain, "TXT")
    if txt is not None:
        spf = [str(x.get("data")) for x in txt if "v=spf1" in str(x.get("data") or "")]
        panel["dns_spf"] = spf[0][:300] if spf else None
    dm = doh("_dmarc." + domain, "TXT")
    if dm is not None:
        rec = [str(x.get("data")) for x in dm if "v=DMARC1" in str(x.get("data") or "")]
        panel["dns_dmarc"] = rec[0][:300] if rec else None
    panel.update(tls_facts(domain, timeout=timeout))
    panel.update(http_facts(domain, timeout=timeout))
    panel["archive_first"] = wayback_first(domain, timeout=timeout + 2)
    panel["subdomains"] = names_under[:15] if names_under else []
    return panel


def build_entry(domain, brand, lures, first_seen, rdap, hosting, panel=None, matched_name=None):
    age_days = None
    registered = rdap.get("registered") if rdap else None
    if registered:
        try:
            d = dt.date.fromisoformat(registered)
            age_days = (FOUND_AT - d).days
        except ValueError:
            age_days = None
    state = "listed" if (age_days is not None and age_days <= 120) else "review"
    reasons = []
    if registered:
        reasons.append("registered_%d_days_ago" % age_days)
    else:
        reasons.append("registration_date_unknown")
    if age_days is not None and age_days > 120:
        reasons.append("outside_120d_window")
    reasons.append("context_tokens:%s" % ",".join(lures[:3]))
    return {
        "domain": domain,
        "state": state,
        "brand": brand["name"],
        "brand_id": brand["token"],
        "brand_token": brand["token"],
        "brand_match": "exact",
        "matched_in": "name",
        "matched_name": matched_name or domain,
        "lures": lures[:6],
        "registered": registered,
        "age_days": age_days,
        "registrar": (rdap or {}).get("registrar"),
        "registrar_iana": (rdap or {}).get("registrar_iana"),
        "registrant_country": (rdap or {}).get("country"),
        "domain_status": (rdap or {}).get("status") or [],
        "ns": (rdap or {}).get("ns") or [],
        "asn": hosting[0] if hosting else None,
        "hosting_org": hosting[1] if hosting else None,
        "cloudflare": bool(hosting and hosting[1] and "cloudflare" in (hosting[1] or "").lower()),
        "first_seen_ct": first_seen,
        "found_at": FOUND_AT.isoformat(),
        "recency_basis": "registration" if registered else "unknown",
        "days_listed": 1,
        "ct_sources": ["crtlog"],
        "ct_logs": [],
        "wayback_first": None,
        "page": None,
        "family_id": None,
        "family_size": None,
        "family_state": None,
        "reasons": reasons,
        "evidence": {
            "rdap": "https://rdap.org/domain/" + domain,
            "ct_search": "https://crt.sh/?q=" + domain,
            "crtlog_query": "%s?q=%s" % (CRTLOG, brand["token"]),
        },
        "panel": panel or {k: None for k in PANEL_KEYS},
        "owner": None,
        "deep": None,
        "takedown": None,
    }


def main():
    ap = argparse.ArgumentParser()
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--brands", default=os.path.join(here, "watch_brands.json"))
    ap.add_argument("--out", default="watchlist.json")
    ap.add_argument("--per-brand", type=int, default=1000)
    ap.add_argument("--max-pages", type=int, default=1)
    ap.add_argument("--enrich-limit", type=int, default=250)
    ap.add_argument("--entry-limit", type=int, default=60)
    ap.add_argument("--pause", type=float, default=0.5)
    ap.add_argument("--max-seconds", type=int, default=1500)
    ap.add_argument("--skip-crtsh", action="store_true")
    ap.add_argument("--skip-live-tail", action="store_true")
    ap.add_argument("--live-tail-entries", type=int, default=6000)
    ap.add_argument("--live-tail-logs", type=int, default=6)
    ap.add_argument("--brands-per-run", type=int, default=20,
                    help="how many brands one run covers (crtlog's free tier allows 20 lookups a day)")
    ap.add_argument("--start-at", type=int, default=-1,
                    help="brand index to start from; -1 reads the cursor the last run left in the dataset")
    ap.add_argument("--watch-url", default="https://checklink-watch.elmarakbyeyad.workers.dev")
    ap.add_argument("--names-out", default="",
                    help="also write every certificate name seen, with its first date, for the merge")
    ap.add_argument("--window-days", type=int, default=120)
    ap.add_argument("--panel-workers", type=int, default=8)
    ap.add_argument("--no-panel", action="store_true")
    args = ap.parse_args()

    cfg = json.load(open(args.brands, encoding="utf-8"))
    brands = cfg["brands"]
    official = set()
    for b in brands:
        for d in b.get("official") or []:
            official.add(d.lower())

    all_names = {}
    source_health = {"crtlog": {"health": "ok", "names": 0},
                     "crtsh": {"health": "skipped", "names": 0},
                     "live_tail": {"health": "skipped", "names": 0}}
    started = time.time()

    # ---- which slice of the brand list this run covers ----
    total_brands = len(brands)
    cursor = args.start_at
    if cursor < 0:
        cursor = read_cursor(args.watch_url)
    cursor = cursor % total_brands if total_brands else 0
    if args.brands_per_run and args.brands_per_run < total_brands:
        run_brands = [brands[(cursor + i) % total_brands] for i in range(args.brands_per_run)]
    else:
        run_brands = list(brands)
    next_cursor = (cursor + len(run_brands)) % total_brands if total_brands else 0
    print("brand window %d..%d of %d (next run starts at %d)"
          % (cursor + 1, cursor + len(run_brands), total_brands, next_cursor + 1), file=sys.stderr)

    crtsh_failures = 0
    for i, brand in enumerate(run_brands, 1):
        names, health = crtlog_brand(brand["token"], args.per_brand, args.max_pages, args.pause)
        if health != "ok":
            source_health["crtlog"]["health"] = health
        for n, nb in names.items():
            if n not in all_names or (nb and nb > (all_names[n] or 0)):
                all_names[n] = nb
        source_health["crtlog"]["names"] += len(names)
        print("[%d/%d] crtlog %-14s %5d names (%s)" % (i, len(brands), brand["token"], len(names), health),
              file=sys.stderr)
        if health == "rate_limited":
            print("crtlog rate limit reached at brand %d of %d. Anonymous access allows 20 searches a day; "
                  "set CRTLOG_API_KEY for 500 a day. Stopping the brand loop here."
                  % (i, len(run_brands)), file=sys.stderr)
            break
        if time.time() - started > args.max_seconds:
            print("time budget of %d s reached after brand %d of %d; stopping the brand loop here."
                  % (args.max_seconds, i, len(run_brands)), file=sys.stderr)
            break
        if not args.skip_crtsh and crtsh_failures < 3:
            cnames, chealth = crtsh_brand(brand["token"])
            if chealth != "ok":
                source_health["crtsh"]["health"] = chealth
                crtsh_failures += 1
                if crtsh_failures == 3:
                    print("crt.sh failed three times in a row, skipping it for the rest of this run",
                          file=sys.stderr)
            else:
                crtsh_failures = 0
            source_health["crtsh"]["names"] += len(cnames)
            for n, nb in cnames.items():
                if n not in all_names:
                    all_names[n] = nb
            time.sleep(args.pause)
        time.sleep(CRTLOG_SPACING)

    # ---- live tail: the newest CT entries, filtered to the brand words ----
    if not args.skip_live_tail:
        lt_names, lt_health = live_tail({b["token"].lower() for b in brands},
                                       entries=args.live_tail_entries,
                                       logs_limit=args.live_tail_logs)
        source_health["live_tail"] = {"health": lt_health, "names": len(lt_names)}
        for n in lt_names:
            all_names.setdefault(n, None)
        print("[live_tail] %5d names (%s)" % (len(lt_names), lt_health), file=sys.stderr)

    # ---- the name list, so the daily run can merge instead of replace ----
    if args.names_out:
        names_seen = {}
        for n, ts in all_names.items():
            first = None
            if ts:
                try:
                    first = dt.datetime.fromtimestamp(int(ts), dt.timezone.utc).date().isoformat()
                except (ValueError, OSError, OverflowError):
                    first = None
            names_seen[n] = first
        with open(args.names_out, "w", encoding="utf-8") as fh:
            json.dump({"generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
                       "count": len(names_seen), "names": names_seen}, fh,
                      ensure_ascii=False, separators=(",", ":"))
        print("wrote %s: %d names" % (args.names_out, len(names_seen)), file=sys.stderr)

    # ---- matching ----
    brand_tokens = [(b["token"].lower(), b) for b in brands]
    matched = {}          # registrable domain -> (brand, lures, first_seen)
    owned = set()
    for name in all_names:
        # the brand word has to be in the domain people would visit, not in a
        # subdomain of somebody else's domain: contact.heineken.nl is Heineken's
        # own host and says nothing about heineken.nl belonging to "Contact".
        reg = registrable(name)
        if reg in official:
            owned.add(reg)
            continue
        hit_brand = None
        for token, brand in brand_tokens:
            if brand_in_name(token, reg):
                hit_brand = brand
                break
        if not hit_brand:
            continue
        lures = [w for w in LURES if w in name]
        if not lures:
            continue
        prev = matched.get(reg)
        first = all_names.get(name)
        if prev is None:
            matched[reg] = (hit_brand, lures, first, name)
        else:
            b0, l0, f0, n0 = prev
            lures = sorted(set(l0) | set(lures))
            if first and (f0 is None or first > f0):
                first = f0
            matched[reg] = (b0, lures, first, n0)

    matched = {k: v for k, v in matched.items() if k.count(".") >= 1 and not k.startswith(".")}
    candidates = sorted(matched.items(), key=lambda kv: (kv[1][0]["token"], kv[0]))
    print("names seen: %d | registrable: %d | brand+lure candidates: %d | brand-owned skipped: %d"
          % (len(all_names), len({registrable(n) for n in all_names}), len(candidates), len(owned)),
          file=sys.stderr)

    # ---- enrichment ----
    enrich = candidates[:args.enrich_limit]
    results = {}

    def work(item):
        domain = item[0]
        return domain, rdap_lookup(domain)

    with ThreadPoolExecutor(max_workers=6) as pool:
        for domain, rd in pool.map(work, enrich):
            results[domain] = rd
            print("  rdap %-40s %s" % (domain, (rd or {}).get("registered") or "-"), file=sys.stderr)

    # names seen under each candidate domain, for the subdomains field
    under = {}
    for name in all_names:
        reg = registrable(name)
        if name != reg:
            under.setdefault(reg, []).append(name)
    for k in under:
        under[k] = sorted(set(under[k]))[:15]

    panels = {}
    if not args.no_panel:
        todo = [d for d, _ in enrich]
        t0 = time.time()

        def pwork(d):
            return d, panel_for(d, under.get(d, []))

        with ThreadPoolExecutor(max_workers=args.panel_workers) as pool:
            for d, pnl in pool.map(pwork, todo):
                panels[d] = pnl
                print("  panel %-40s %s" % (d, "ok" if any(v is not None for v in pnl.values()) else "empty"),
                      file=sys.stderr)
        print("panel pass: %d domains in %.1fs" % (len(todo), time.time() - t0), file=sys.stderr)

    entries = []
    listed = review = dead = aged = 0
    for domain, (brand, lures, first, matched_name) in enrich:
        rd = results.get(domain) or {}
        if not rd.get("ok") and rd.get("status") == 404:
            dead += 1
            continue
        first_seen = None
        if first:
            try:
                first_seen = dt.datetime.fromtimestamp(int(first), dt.timezone.utc).date().isoformat()
            except (ValueError, OSError, OverflowError):
                first_seen = None
        entry = build_entry(domain, brand, lures, first_seen, rd if rd.get("ok") else None, None,
                            panels.get(domain), matched_name)
        # an old domain that has carried the brand word for years is far more
        # likely the brand's own or a long-standing unrelated holder than a fresh
        # impersonation, so it does not become a row at all
        if would_drop(entry, AGE_LIMIT_DAYS)[0]:
            aged += 1
            continue
        entries.append(entry)
        if entry["state"] == "listed":
            listed += 1
        else:
            review += 1

    entries.sort(key=lambda e: (e["state"] != "listed", e["registered"] or "", e["domain"]))
    entries = entries[:args.entry_limit]
    listed = sum(1 for e in entries if e["state"] == "listed")
    review = sum(1 for e in entries if e["state"] == "review")

    legs_missing = [leg for leg, info in source_health.items() if (info.get("names") or 0) == 0]
    publish_ok = len(legs_missing) < len(source_health)
    if not publish_ok:
        print("no source answered this run (%s): nothing to publish, the Worker keeps what it has."
              % ", ".join(legs_missing), file=sys.stderr)
    elif legs_missing:
        print("leg(s) with no data this run: %s; the names already stored for them are kept."
              % ", ".join(legs_missing), file=sys.stderr)

    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    payload = {
        "version": 1,
        "generated_at": now.isoformat(),
        "what_this_is": (
            "Domains that combine an Egyptian brand name with a payment or urgency word and "
            "appeared in public certificate logs. Each row carries its evidence. listed means the "
            "registration is inside the window; review means the evidence is incomplete. Nothing "
            "here is a verdict of fraud."),
        "counts": {"listed": listed, "review": review},
        "funnel": {
            "ct_names_seen": len(all_names),
            "registrable_domains": len({registrable(n) for n in all_names}),
            "brand_matched": len(matched) + len(owned),
            "brand_plus_lure": len(matched),
            "brand_owned_skipped": len(owned),
            "enriched": len(enrich),
            "not_registered": dead,
            "listed": listed,
            "review": review,
            "cleared": 0,
            "dead": dead,
        },
        "brands_covered": total_brands,
        "brands_this_run": [b["token"] for b in run_brands],
        "cursor_next": next_cursor,
        "source_health": source_health,
        "publish_ok": publish_ok,
        "legs_missing": legs_missing,
        "entries": entries,
        "families": [],
    }

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, separators=(",", ":"))
    print("wrote %s in %.1fs: %d names, %d brand+lure, %d entries (%d listed / %d review)"
          % (args.out, time.time() - started, payload["funnel"]["ct_names_seen"],
             payload["funnel"]["brand_plus_lure"], len(entries), listed, review), file=sys.stderr)


if __name__ == "__main__":
    main()
