"""
identity_intel.py - one window, four lookup tabs, for the zeroxslam OSINT tool.

    IP      -> country, city, network owner, timezone, coordinates
    DOMAIN  -> WHOIS, DNS, SSL certificate, VirusTotal
    EMAIL   -> syntax, mail server, Gravatar, disposable, breach (HIBP key)
    PHONE   -> country, network, line type

Every tab shows what it really found. When a source cannot answer it says
"unavailable" and never a made-up clean result.

The IP and DOMAIN tabs use ip_lookup.py and domain_intel.py, which must sit in
the same folder as this file.

Optional keys, as environment variables:
    IPINFO_TOKEN    ipinfo.io account token (city-level data is free without it)
    VT_API_KEY      VirusTotal, free key
    HIBP_API_KEY    Have I Been Pwned, paid key

Run it:
    python3 identity_intel.py
"""

import hashlib
import json
import os
import re
import socket
import urllib.error
import urllib.request

try:
    import ip_lookup
except ImportError:
    ip_lookup = None
try:
    import domain_intel
except ImportError:
    domain_intel = None

TIMEOUT = 15
USER_AGENT = "zeroxslam-osint/1.0"
HIBP_ENV = "HIBP_API_KEY"

DISPOSABLE = {
    "10minutemail.com", "guerrillamail.com", "guerrillamail.net", "mailinator.com",
    "tempmail.com", "temp-mail.org", "throwawaymail.com", "yopmail.com",
    "sharklasers.com", "getnada.com", "dispostable.com", "trashmail.com",
    "maildrop.cc", "mytemp.email", "spam4.me", "fakeinbox.com", "mailnesia.com",
    "tempinbox.com", "burnermail.io", "mohmal.com", "emailondeck.com",
    "tempr.email", "discard.email", "mailcatch.com", "spambox.us",
}

# calling code -> (country, main network sample note)
CALLING = {
    "1": "United States / Canada", "7": "Russia / Kazakhstan", "20": "Egypt",
    "27": "South Africa", "30": "Greece", "31": "Netherlands", "32": "Belgium",
    "33": "France", "34": "Spain", "36": "Hungary", "39": "Italy", "40": "Romania",
    "41": "Switzerland", "43": "Austria", "44": "United Kingdom", "45": "Denmark",
    "46": "Sweden", "47": "Norway", "48": "Poland", "49": "Germany",
    "51": "Peru", "52": "Mexico", "53": "Cuba", "54": "Argentina", "55": "Brazil",
    "56": "Chile", "57": "Colombia", "58": "Venezuela", "60": "Malaysia",
    "61": "Australia", "62": "Indonesia", "63": "Philippines", "64": "New Zealand",
    "65": "Singapore", "66": "Thailand", "81": "Japan", "82": "South Korea",
    "84": "Vietnam", "86": "China", "90": "Turkey", "91": "India",
    "92": "Pakistan", "93": "Afghanistan", "94": "Sri Lanka", "95": "Myanmar",
    "98": "Iran", "212": "Morocco", "213": "Algeria", "216": "Tunisia",
    "218": "Libya", "220": "Gambia", "221": "Senegal", "233": "Ghana",
    "234": "Nigeria", "249": "Sudan", "251": "Ethiopia", "254": "Kenya",
    "255": "Tanzania", "256": "Uganda", "260": "Zambia", "263": "Zimbabwe",
    "351": "Portugal", "352": "Luxembourg", "353": "Ireland", "358": "Finland",
    "370": "Lithuania", "371": "Latvia", "372": "Estonia", "380": "Ukraine",
    "381": "Serbia", "385": "Croatia", "420": "Czechia", "421": "Slovakia",
    "961": "Lebanon", "962": "Jordan", "963": "Syria", "964": "Iraq",
    "965": "Kuwait", "966": "Saudi Arabia", "967": "Yemen", "968": "Oman",
    "971": "United Arab Emirates", "972": "Israel", "973": "Bahrain",
    "974": "Qatar", "977": "Nepal", "994": "Azerbaijan", "995": "Georgia",
}

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")


def _get(url, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except urllib.error.URLError as e:
        raise RuntimeError("no connection (%s)" % (e.reason,))
    except socket.timeout:
        raise RuntimeError("timed out")


# ---------------------------------------------------------------------- email
def email_check(address):
    lines = []
    addr = (address or "").strip()
    lines.append("=== %s ===" % (addr or "?"))
    if not addr:
        lines.append("nothing typed")
        return "\n".join(lines)
    if not EMAIL_RE.match(addr):
        lines.append("syntax   : not a valid email address")
        return "\n".join(lines)
    lines.append("syntax   : valid")

    local, _, domain = addr.rpartition("@")
    domain = domain.lower()
    lines.append("domain   : %s" % domain)

    if domain in DISPOSABLE:
        lines.append("type     : disposable / temporary  <-- will be thrown away")
    else:
        lines.append("type     : not on the known disposable list")

    if domain_intel is None:
        lines.append("mail srv : unavailable (domain_intel.py not found next to this file)")
    else:
        d = domain_intel.dns(domain)
        if d["ok"]:
            mx = d["data"].get("MX") or []
            lines.append("mail srv : %s" % (mx[0] if mx else "no MX record  <-- cannot receive mail"))
            if len(mx) > 1:
                for extra in mx[1:3]:
                    lines.append("           %s" % extra)
        else:
            lines.append("mail srv : unavailable (%s)" % d["error"])

    digest = hashlib.md5(addr.lower().encode()).hexdigest()
    try:
        status, body = _get("https://gravatar.com/%s.json" % digest)
        if status == 200:
            data = json.loads(body or "{}")
            entry = (data.get("entry") or [{}])[0]
            name = entry.get("displayName") or entry.get("preferredUsername") or ""
            lines.append("gravatar : yes%s" % (" (name: %s)" % name if name else ""))
            lines.append("           profile: https://gravatar.com/%s" % digest)
        elif status == 404:
            lines.append("gravatar : no profile")
        else:
            lines.append("gravatar : unavailable (HTTP %s)" % status)
    except RuntimeError as e:
        lines.append("gravatar : unavailable (%s)" % e)

    key = (os.environ.get(HIBP_ENV) or "").strip()
    if not key:
        lines.append("breaches : skipped (set %s)" % HIBP_ENV)
    else:
        try:
            status, body = _get(
                "https://haveibeenpwned.com/api/v3/breachedaccount/%s?truncateResponse=true"
                % urllib.request.quote(addr),
                headers={"hibp-api-key": key})
            if status == 200:
                found = json.loads(body or "[]")
                names = [b.get("Name", "?") for b in found]
                lines.append("breaches : %d  <-- change the password there" % len(names))
                for n in names[:8]:
                    lines.append("           %s" % n)
            elif status == 404:
                lines.append("breaches : none found in HIBP")
            elif status == 429:
                lines.append("breaches : rate limited, try again in a minute")
            else:
                lines.append("breaches : unavailable (HTTP %s)" % status)
        except RuntimeError as e:
            lines.append("breaches : unavailable (%s)" % e)
    return "\n".join(lines)


# ---------------------------------------------------------------------- phone
def _line_type(number):
    try:
        import phonenumbers
    except ImportError:
        return "", "install phonenumbers for the network and line type"
    try:
        p = phonenumbers.parse(number, None)
    except phonenumbers.NumberParseException as e:
        return "", str(e)
    if not phonenumbers.is_possible_number(p):
        return "", "not a possible number"
    kinds = {0: "fixed line", 1: "mobile", 2: "fixed line or mobile",
             3: "toll free", 4: "premium rate", 5: "shared cost", 6: "VoIP",
             7: "personal number", 8: "pager", 9: "universal access", 10: "voicemail"}
    try:
        from phonenumbers import carrier as pn_carrier
        carrier = pn_carrier.name_for_number(p, "en") or ""
    except Exception:
        carrier = ""
    kind = kinds.get(phonenumbers.number_type(p), "unknown")
    region = phonenumbers.region_code_for_number(p) or ""
    return " | ".join(x for x in (region, carrier, kind) if x), ""


def phone_check(number):
    lines = []
    raw = (number or "").strip()
    lines.append("=== %s ===" % (raw or "?"))
    if not raw:
        lines.append("nothing typed")
        return "\n".join(lines)

    digits = re.sub(r"[^\d+]", "", raw)
    if not digits.startswith("+"):
        lines.append("format   : no country code. Type it with +, e.g. +201234567890")
        return "\n".join(lines)

    code = ""
    for size in (3, 2, 1):
        cand = digits[1:1 + size]
        if cand in CALLING:
            code = cand
            break
    country = CALLING.get(code, "")
    lines.append("country  : %s" % (country or "unknown calling code +%s" % (code or "?")))
    lines.append("e.164    : %s" % digits)
    lines.append("length   : %d digits after the +" % (len(digits) - 1))

    extra, err = _line_type(digits)
    if extra:
        lines.append("network  : %s" % extra)
    elif err:
        lines.append("network  : %s" % err)

    lines.append("")
    lines.append("Note: this says where the number is from and what kind of line")
    lines.append("it is. It does not return the owner's name or address.")
    return "\n".join(lines)


# ------------------------------------------------------------------------ GUI
def run_gui():
    try:
        import customtkinter as ctk
    except ImportError:
        print("This window needs customtkinter:  pip install customtkinter")
        return
    import queue
    import threading

    BG, CARD, BORDER = "#0f1320", "#171c2b", "#2a3147"
    TEXT, MUTED, ACCENT = "#e6e9f2", "#8b93a7", "#4f8cff"

    ctk.set_appearance_mode("dark")
    root = ctk.CTk()
    root.title("Identity intel - zeroxslam OSINT")
    root.geometry("820x660")
    root.minsize(720, 560)
    root.configure(fg_color=BG)

    font, mono = ("Segoe UI", 14), ("Consolas", 13)
    tabs = ctk.CTkTabview(root, fg_color=BG, segmented_button_selected_color=ACCENT,
                          segmented_button_selected_hover_color="#3f76db",
                          text_color=TEXT)
    tabs.pack(fill="both", expand=True, padx=16, pady=(16, 8))

    def ip_work(text):
        if ip_lookup is None:
            return "ip_lookup.py is not next to this file."
        parts = [p for p in text.replace(",", " ").split() if p][:10] or [""]
        return "\n\n".join(ip_lookup.as_text(ip_lookup.lookup(p)) for p in parts)

    def domain_work(text):
        if domain_intel is None:
            return "domain_intel.py is not next to this file."
        return domain_intel.as_text(domain_intel.check(text))

    def email_work(text):
        return email_check(text)

    def phone_work(text):
        return phone_check(text)

    specs = [
        ("IP", "IP address or domain, e.g. 8.8.8.8 or google.com", ip_work),
        ("DOMAIN", "domain or URL, e.g. example.com", domain_work),
        ("EMAIL", "email address, e.g. someone@gmail.com", email_work),
        ("PHONE", "phone with country code, e.g. +201234567890", phone_work),
    ]

    jobs = []

    for title, hint, work in specs:
        tab = tabs.add(title)
        entry = ctk.CTkEntry(tab, height=38, font=font, fg_color=CARD,
                             border_color=BORDER, text_color=TEXT, placeholder_text=hint)
        btn = ctk.CTkButton(tab, text="Check", width=110, height=38, font=font,
                            fg_color=ACCENT, hover_color="#3f76db", text_color="#ffffff")
        out = ctk.CTkTextbox(tab, font=mono, fg_color=CARD, border_color=BORDER,
                             border_width=1, text_color=TEXT)
        status = ctk.CTkLabel(tab, text="", font=font, text_color=MUTED, fg_color=BG)
        entry.pack(fill="x", pady=(14, 8), padx=8)
        btn.pack(pady=(0, 10))
        out.pack(fill="both", expand=True, padx=8)
        status.pack(pady=(0, 10))
        jobs.append((entry, btn, out, status, work, queue.Queue()))

    def make_go(job):
        entry, btn, out, status, work, q = job

        def go(_=None):
            text = entry.get().strip()
            if not text:
                return
            btn.configure(state="disabled")
            status.configure(text="checking...")
            out.delete("1.0", "end")

            def run():
                try:
                    q.put(work(text))
                except Exception as e:                 # a crash must not blank the box
                    q.put("check failed: %s" % e)

            threading.Thread(target=run, daemon=True).start()

        btn.configure(command=go)
        entry.bind("<Return>", go)

    for job in jobs:
        make_go(job)

    def poll():
        for entry, btn, out, status, work, q in jobs:
            try:
                while True:
                    out.insert("end", q.get_nowait())
            except queue.Empty:
                pass
            if str(btn.cget("state")) == "disabled" and q.empty():
                btn.configure(state="normal")
                status.configure(text="")
        root.after(120, poll)

    root.after(120, poll)
    root.mainloop()


if __name__ == "__main__":
    run_gui()
