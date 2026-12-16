"""
ip_lookup.py - IP and domain lookup for the zeroxslam OSINT tool.

Looks up one address (or several, separated by spaces or commas) and returns
real data only. If the source cannot answer, the status is "unavailable" -
never a made-up or empty "clean" result.

Data source: a small Cloudflare Worker (PROXY_DEFAULT below) that answers with
real city-level data. It needs the app key in PROXY_KEY_DEFAULT; both are set
here so the tool works with no setup, and the IPINFO_PROXY / IPINFO_PROXY_KEY
environment variables still override them. Without the proxy it falls back to
ipinfo.io directly, and IPINFO_TOKEN is sent there as a Bearer token.

Run it alone:
    python3 ip_lookup.py 8.8.8.8
    python3 ip_lookup.py google.com 1.1.1.1
    python3 ip_lookup.py --gui
"""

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
PROXY_KEY_DEFAULT = "07c1f3914080cf7f1262a44caefc5594"
TIMEOUT = 12
USER_AGENT = "zeroxslam-osint/1.0"

_cache = {}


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


def _empty(status, query, error="", kind="ip"):
    return {"ok": status == "ok", "status": status, "query": query,
            "kind": kind, "error": error, "ip": "", "hostname": "",
            "city": "", "region": "", "country": "", "country_flag": "",
            "postal": "", "timezone": "", "lat": None, "lon": None,
            "loc": "", "org": "", "asn": "", "maps_url": "", "source": "",
            "cached": False}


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
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
            return _empty("invalid", q, "private address, nothing public to look up", kind)

    proxy = (os.environ.get("IPINFO_PROXY") or "").strip() or PROXY_DEFAULT
    extra = {}
    if proxy:
        url = "%s?q=%s" % (proxy.rstrip("/"), urllib.parse.quote(ip))
        key = (os.environ.get("IPINFO_PROXY_KEY") or "").strip() or PROXY_KEY_DEFAULT
        if key:
            extra["x-app-key"] = key
    else:
        url = API_ME if not ip else API_FREE.format(q=urllib.parse.quote(ip))
    try:
        data = _get_json(url, extra)
    except LookupError as e:
        return _empty("unavailable", q, str(e), kind)

    if not isinstance(data, dict) or not data.get("ip"):
        return _empty("unavailable", q, "source returned no data", kind)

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
    _cache[key] = dict(out)
    return out


def as_text(r):
    """Readable block for the terminal or a text box."""
    if r["status"] == "invalid":
        return "%s -> not a public address (%s)" % (r["query"] or "this machine", r["error"])
    if not r["ok"]:
        return "%s -> unavailable (%s)" % (r["query"] or "this machine", r["error"])
    lines = []
    head = r["query"] or "this machine"
    lines.append("%s  ->  %s" % (head, r["ip"]))
    if r["kind"] == "domain":
        lines.append("  resolved from domain")
    if r["hostname"]:
        lines.append("  hostname : %s" % r["hostname"])
    place = " ".join(x for x in (r["country_flag"], r["city"], r["region"], r["country"]) if x)
    lines.append("  location : %s" % (place or "unknown"))
    if r["postal"]:
        lines.append("  postal   : %s" % r["postal"])
    if r["timezone"]:
        lines.append("  timezone : %s" % r["timezone"])
    if r["org"]:
        lines.append("  network  : %s%s" % (r["asn"] + " " if r["asn"] else "", r["org"]))
    if r["loc"]:
        lines.append("  coords   : %s" % r["loc"])
    lines.append("  source   : %s" % r["source"])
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
