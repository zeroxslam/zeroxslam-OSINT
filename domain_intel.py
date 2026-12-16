"""
domain_intel.py - domain and site checks for the zeroxslam OSINT tool.

Four checks, all real, each with its own status so a failure never looks clean:

  whois   - who registered the domain, when, and when it expires (RDAP)
  dns     - A, AAAA, MX, NS, TXT and the DMARC record
  ssl     - issuer, validity dates and the other names on the certificate
  vt      - VirusTotal: how many engines flag the domain or URL

The first three need no account and no key. VirusTotal needs a free API key
in the VT_API_KEY environment variable.

Run it alone:
    python3 domain_intel.py example.com
    python3 domain_intel.py --gui
"""

import base64
import json
import os
import socket
import ssl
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


class Fail(Exception):
    pass


def _get(url, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "application/json"})
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise Fail("not found")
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
    host = urllib.parse.urlparse(t).hostname or ""
    return host.lstrip(".").rstrip(".")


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


# ------------------------------------------------------------------- combined
def check(text):
    domain = clean_domain(text)
    is_url = "://" in (text or "") or "/" in (text or "").strip().strip("/")
    return {
        "query": (text or "").strip(),
        "domain": domain,
        "whois": whois(domain),
        "dns": dns(domain),
        "ssl": ssl_cert(domain),
        "vt": virustotal(text if is_url else domain, is_url=is_url),
    }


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
