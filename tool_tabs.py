"""
tool_tabs.py - the four extra lookups (IP, Domain, Email, Phone) as one panel.

app.py builds this panel once and shows it when one of those four is picked in
the mode switch. All the real work lives here so app.py only needs a few lines.

Nothing here invents a value: every line comes from ip_lookup, domain_intel or
identity_intel, and a source that cannot answer says so.
"""

import threading

import domain_intel
import identity_intel
import ip_lookup
import verdict

MODE_LABEL = {
    "ip": "IP",
    "domain": "Domain",
    "email": "Email",
    "phone": "Phone",
}
MODE_HINT = {
    "ip": "Enter an IP address or a domain, e.g. 8.8.8.8",
    "domain": "Enter a domain or a link, e.g. example.com",
    "email": "Enter an email address",
    "phone": "Enter a number with the country code, e.g. +201234567890",
}
MODE_STATUS = {
    "ip": "IP lookup  |  country, network, timezone",
    "domain": "Domain check  |  a verdict first, then the evidence",
    "email": "Email check  |  mail server, disposable, gravatar, breaches",
    "phone": "Phone check  |  country, network, line type",
}

MODES = tuple(MODE_LABEL)


def describe(mode, value, emit):
    """Do one lookup and write it out a line at a time through emit()."""
    value = (value or "").strip()
    if not value:
        emit("nothing typed")
        return
    if mode == "ip":
        emit(ip_lookup.as_text(ip_lookup.lookup(value)))
    elif mode == "domain":
        emit(verdict.as_text(verdict.assess(value)))
        emit("")
        emit("-" * 58)
        emit("")
        emit(domain_intel.as_text(domain_intel.check(value)))
    elif mode == "email":
        emit(identity_intel.email_check(value))
    elif mode == "phone":
        emit(identity_intel.phone_check(value))
    else:
        emit("unknown tool: %s" % mode)


def build(parent, ctk, bg, card, border, text, mono, on_open=None):
    """Create the panel. Returns the frame; the textbox is frame.out."""
    frame = ctk.CTkFrame(parent, fg_color=bg)
    out = ctk.CTkTextbox(frame, font=mono, fg_color=card, border_color=border,
                         border_width=1, text_color=text, wrap="word")
    out.pack(fill="both", expand=True, pady=(10, 8))

    # The four lookups answer in plain text, not in rows, so the link they
    # found is opened from one button under the box instead of one per line.
    if on_open is not None:
        bar = ctk.CTkFrame(frame, fg_color=bg)
        bar.pack(fill="x", pady=(0, 4))
        button = ctk.CTkButton(bar, text="Open result in browser", width=190, height=32,
                               fg_color=card, border_width=1, border_color=border,
                               hover_color="#202638", text_color=text,
                               command=lambda: on_open(out.get("1.0", "end")))
        button.pack(side="right")
        frame.open_btn = button

    def _no_typing(event):
        # The results box is for reading and copying. Ctrl+C and Ctrl+A still
        # work; every other key is swallowed so nothing can be edited by mistake.
        if event.state & 0x4:
            return None
        return "break"

    out.bind("<Key>", _no_typing)
    frame.out = out
    return frame


def run_in_thread(mode, value, on_text=None, on_done=None):
    """Run one lookup off the UI thread.

    The worker only builds a string. on_text(text) and on_done() are called
    from that worker thread, so the caller must hop back to the UI thread -
    in app.py that means widget.after(0, ...). Tkinter widgets are never
    touched from here.
    """
    buf = []

    def work():
        try:
            describe(mode, value, buf.append)
        except Exception as e:                      # a crash must not blank the panel
            buf.append("check failed: %s: %s" % (type(e).__name__, e))
        text = "\n".join(buf)
        if on_text:
            try:
                on_text(text)
            except Exception:
                pass
        if on_done:
            try:
                on_done()
            except Exception:
                pass

    t = threading.Thread(target=work, daemon=True)
    t.start()
    return t
