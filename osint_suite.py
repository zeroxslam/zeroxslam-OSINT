"""
osint_suite.py - the whole tool in one window, six tabs.

    USERNAME  one handle checked across every site in data.json (481)
    NAME      a display name turned into handles, then looked for
    IP        country, city, network owner, timezone, coordinates
    DOMAIN    a plain verdict first, then WHOIS, DNS, SSL, VirusTotal
    EMAIL     syntax, mail server, disposable, Gravatar, breaches
    PHONE     country, network, line type

Everything shown comes from a live source. When a source cannot answer the
tab says "unavailable" and the verdict says "not enough information" - it
never reports an empty result as safe.

Files that must sit next to this one:
    data.json, engine.py           username + name tabs
    ip_lookup.py                   ip tab
    domain_intel.py                domain tab
    verdict.py                     the verdict at the top of the domain tab
    username_check.py, name_search.py
    identity_intel.py              email + phone tabs

Run it:
    python3 osint_suite.py
"""

import queue
import threading

import domain_intel
import identity_intel
import ip_lookup
import name_search
import username_check
import verdict

BG, CARD, BORDER = "#0f1320", "#171c2b", "#2a3147"
TEXT, MUTED, ACCENT = "#e6e9f2", "#8b93a7", "#4f8cff"
GREEN, AMBER, RED = "#4ecb8f", "#e0a83c", "#e05c5c"

VERDICT_COLOR = {"looks safe": GREEN, "caution": AMBER, "suspicious": AMBER,
                 "dangerous": RED, "unknown": MUTED, "invalid": MUTED}

FONT = ("Segoe UI", 14)
MONO = ("Consolas", 13)
BOLD = ("Segoe UI", 15, "bold")


# ------------------------------------------------------------------- workers
def work_username(text, emit):
    table = username_check.load_sites()
    seen = {"n": 0}

    def progress(_site, _status, _url):
        seen["n"] += 1
        if seen["n"] % 40 == 0:
            emit("checked %d of %d..." % (seen["n"], len(table)))

    emit("checking @%s across %d sites, this takes about 30 seconds\n"
         % (text.lstrip("@"), len(table)))
    result = username_check.check_username(text, sites=table, on_result=progress)
    emit(username_check.as_text(result))


def work_name(text, emit):
    emit("building handles from the name and checking the major sites...\n")
    result = name_search.search_name(text)
    emit(name_search.as_text(result))


def work_ip(text, emit):
    parts = [p for p in text.replace(",", " ").split() if p][:10] or [""]
    emit("\n\n".join(ip_lookup.as_text(ip_lookup.lookup(p)) for p in parts))


def work_domain(text, emit):
    result = verdict.assess(text)
    emit(verdict.as_text(result))
    emit("\n" + "-" * 60 + "\n")
    emit(domain_intel.as_text(domain_intel.check(text)))


def work_email(text, emit):
    emit(identity_intel.email_check(text))


def work_phone(text, emit):
    emit(identity_intel.phone_check(text))


TABS = [
    ("USERNAME", "username, e.g. zeroxslam", work_username),
    ("NAME", "full name, e.g. Eyad Hassan", work_name),
    ("IP", "IP or domain, e.g. 8.8.8.8", work_ip),
    ("DOMAIN", "domain or URL, e.g. example.com", work_domain),
    ("EMAIL", "email, e.g. someone@gmail.com", work_email),
    ("PHONE", "number with country code, e.g. +201234567890", work_phone),
]


# ----------------------------------------------------------------------- UI
def run():
    """Build the window. customtkinter is imported here so the rest of this
    module (the workers) can be imported and tested without a display."""
    import customtkinter as ctk

    class Suite(ctk.CTk):
        def __init__(self):
            super().__init__()
            ctk.set_appearance_mode("dark")
            self.title("zeroxslam OSINT - suite")
            self.geometry("1000x720")
            self.minsize(880, 600)
            self.configure(fg_color=BG)

            head = ctk.CTkFrame(self, fg_color=BG)
            head.pack(fill="x", padx=18, pady=(14, 0))
            ctk.CTkLabel(head, text="zeroxslam OSINT", font=("Segoe UI", 22, "bold"),
                         text_color=TEXT, fg_color=BG).pack(side="left")
            ctk.CTkLabel(head, text="six lookups, real sources only", font=FONT,
                         text_color=MUTED, fg_color=BG).pack(side="left", padx=14)

            self.tabs = ctk.CTkTabview(
                self, fg_color=BG, text_color=TEXT,
                segmented_button_selected_color=ACCENT,
                segmented_button_selected_hover_color="#3f76db",
                segmented_button_unselected_color=CARD)
            self.tabs.pack(fill="both", expand=True, padx=18, pady=(10, 16))

            self.jobs = []
            for title, hint, work in TABS:
                self._build_tab(self.tabs.add(title), hint, work)

            self.after(120, self._poll)

        def _build_tab(self, tab, hint, work):
            entry = ctk.CTkEntry(tab, height=38, font=FONT, fg_color=CARD,
                                 border_color=BORDER, text_color=TEXT,
                                 placeholder_text=hint)
            row = ctk.CTkFrame(tab, fg_color=BG)
            btn = ctk.CTkButton(row, text="Check", width=110, height=36, font=FONT,
                                fg_color=ACCENT, hover_color="#3f76db",
                                text_color="#ffffff")
            status = ctk.CTkLabel(row, text="", font=FONT, text_color=MUTED, fg_color=BG)
            out = ctk.CTkTextbox(tab, font=MONO, fg_color=CARD, border_color=BORDER,
                                 border_width=1, text_color=TEXT)

            entry.pack(fill="x", pady=(14, 8), padx=8)
            row.pack(fill="x", padx=8)
            btn.pack(side="left")
            status.pack(side="left", padx=12)
            out.pack(fill="both", expand=True, padx=8, pady=(10, 8))

            q = queue.Queue()

            def go(_event=None):
                text = entry.get().strip()
                if not text:
                    return
                btn.configure(state="disabled")
                status.configure(text="working...")
                out.delete("1.0", "end")

                def run():
                    def emit(line):
                        q.put(line if line.endswith("\n") else line + "\n")

                    try:
                        work(text, emit)
                    except Exception as e:              # a crash must not blank the tab
                        emit("\ncheck failed: %s: %s" % (type(e).__name__, e))
                    finally:
                        q.put(None)

                threading.Thread(target=run, daemon=True).start()

            btn.configure(command=go)
            entry.bind("<Return>", go)
            self.jobs.append((btn, out, status, q))

        def _poll(self):
            for btn, out, status, q in self.jobs:
                done = False
                while True:
                    try:
                        line = q.get_nowait()
                    except queue.Empty:
                        break
                    if line is None:
                        done = True
                        break
                    out.insert("end", line)
                    out.see("end")
                if done:
                    btn.configure(state="normal")
                    status.configure(text="")
            self.after(120, self._poll)



    Suite().mainloop()


if __name__ == "__main__":
    run()
