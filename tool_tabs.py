"""
tool_tabs.py - the extra lookups (IP, Domain, Email, Phone, Owner, Image) as one panel.

app.py builds this panel once and shows it when one of those is picked in the
mode switch. All the real work lives here so app.py only needs a few lines.

Nothing here invents a value: every line comes from ip_lookup, domain_intel,
identity_intel, domain_owner or image_forensics, and a source that cannot
answer says so.

Two of the tabs answer in a different shape:

  owner  "مين ورا الدومين" - a report that arrives a section at a time, so the
         first lines show while the slow sources are still running.
  image  "تفتيش الصورة" - a local file, read on this machine, with three
         buttons that open the reverse-image engines in the browser.
"""

import re
import threading
import webbrowser

import domain_intel
import identity_intel
import ip_lookup
import verdict

MODE_LABEL = {
    "ip": "IP",
    "domain": "Domain",
    "email": "Email",
    "phone": "Phone",
    "owner": "Owner",
    "image": "Image",
}
MODE_HINT = {
    "ip": "Enter an IP address or a domain, e.g. 8.8.8.8",
    "domain": "Enter a domain or a link, e.g. example.com",
    "email": "Enter an email address",
    "phone": "Enter a number with the country code, e.g. +201234567890",
    "owner": "Enter a domain, e.g. example.com",
    "image": "Paste an image path, or press Choose image",
}
MODE_STATUS = {
    "ip": "IP lookup  |  country, network, timezone",
    "domain": "Domain check  |  verdict, evidence, then subdomains and public emails",
    "email": "Email check  |  accounts found / not found / unknown, then the mail check",
    "phone": "Phone check  |  country, network, line type",
    "owner": "مين ورا الدومين  |  registrar, hosting, ASN, certificates, neighbours",
    "image": "تفتيش الصورة  |  EXIF, GPS, camera, hashes, then reverse search",
}

MODES = tuple(MODE_LABEL)


_SKIP_LINE = re.compile(
    r"(skipped|not configured|no api key|set [A-Z0-9_]*API_KEY|requires? an? api key"
    r"|not available in this build|disabled)", re.I)


def _answers_only(text):
    """Drop lines that report a capability as skipped or missing.

    A line that says "breaches: skipped (set HIBP_API_KEY)" is not a result,
    so it is not printed. A source that failed at run time is different: that
    stays, because "unavailable, here is why" is the answer.
    """
    lines = []
    for line in (text or "").splitlines():
        if _SKIP_LINE.search(line) and "unavailable" not in line.lower():
            continue
        lines.append(line)
    return "\n".join(lines)


def _email_accounts(value):
    """Email -> the sites where that address has an account (holehe).

    Imported here, not at the top of the file, so the app still starts if the
    module is missing: it then says so in the panel instead of failing to open.
    """
    try:
        import email_intel
    except Exception as exc:
        return ("email_intel.py is not next to app.py (%s)\n"
                "copy it there, then run: pip install holehe" % exc)
    try:
        return email_intel.format_report(email_intel.check_email(value))
    except Exception as exc:
        return "accounts check failed: %s: %s" % (type(exc).__name__, exc)


def _domain_harvest(value):
    """Domain -> subdomains from certificate transparency, public addresses."""
    try:
        import domain_harvest
    except Exception as exc:
        return "domain_harvest.py is not next to app.py (%s)" % exc
    try:
        return domain_harvest.format_report(domain_harvest.harvest(value))
    except Exception as exc:
        return "harvest failed: %s: %s" % (type(exc).__name__, exc)


def _owner_module():
    try:
        import domain_owner
        return domain_owner, ""
    except Exception as exc:
        return None, ("domain_owner.py is not next to app.py (%s)\n"
                      "copy it there and run the tab again" % exc)


def _image_module():
    try:
        import image_forensics
        return image_forensics, ""
    except Exception as exc:
        return None, ("image_forensics.py is not next to app.py (%s)\n"
                      "copy it there and run the tab again" % exc)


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
        emit("")
        emit("-" * 58)
        emit("")
        emit("SUBDOMAINS AND PUBLIC EMAILS  |  certificate transparency + the site")
        emit("")
        emit(_domain_harvest(value))
    elif mode == "email":
        emit("EMAIL ACCOUNTS  |  found / not found / unknown")
        emit("")
        emit(_email_accounts(value))
        emit("")
        emit("-" * 58)
        emit("")
        emit(_answers_only(identity_intel.email_check(value)))
    elif mode == "phone":
        emit(_answers_only(identity_intel.phone_check(value)))
    elif mode == "owner":
        module, error = _owner_module()
        if module is None:
            emit(error)
            return
        for chunk in module.report_chunks(value):
            emit(chunk)
    elif mode == "image":
        module, error = _image_module()
        if module is None:
            emit(error)
            return
        emit(module.format_report(module.analyze(value)))
    else:
        emit("unknown tool: %s" % mode)


# ------------------------------------------------------------------- panel
def build(parent, ctk, bg, card, border, text, mono, on_open=None,
          on_pick_image=None, on_copy=None):
    """Create the panel. Returns the frame; the textbox is frame.out."""
    frame = ctk.CTkFrame(parent, fg_color=bg)

    # IMAGE TOOLS  |  shown only on the image tab, packed by show_mode()
    bar = ctk.CTkFrame(frame, fg_color=bg)
    frame.tools_bar = bar
    frame.links = []
    frame.result = None

    def button(label, command, width=120, master=None):
        return ctk.CTkButton(master or bar, text=label, width=width, height=32,
                             fg_color=card, border_width=1, border_color=border,
                             hover_color="#202638", text_color=text,
                             command=command)

    frame.pick_btn = button("Choose image...",
                            lambda: on_pick_image() if on_pick_image else None, 160)
    frame.pick_btn.pack(side="left")
    frame.copy_path_btn = button(
        "Copy path",
        lambda: on_copy(frame.result["path"]) if (on_copy and frame.result) else None, 100)
    frame.copy_path_btn.pack(side="left", padx=(8, 0))

    # the three engines: they open that site's own upload page, with the path
    # on the clipboard, because a local file cannot be handed over by a link
    frame.engine_btns = []
    for index, label in enumerate(("Google Lens", "Yandex", "TinEye")):
        btn = button(label, lambda i=index: _open_engine(frame, i), 110)
        btn.pack(side="left", padx=(8, 0))
        btn.configure(state="disabled")
        frame.engine_btns.append(btn)
    frame.hint = ctk.CTkLabel(
        bar, text="", text_color="#7d8599", fg_color=bg, font=mono)
    frame.hint.pack(side="left", padx=(12, 0))

    out = ctk.CTkTextbox(frame, font=mono, fg_color=card, border_color=border,
                         border_width=1, text_color=text, wrap="word")
    out.pack(fill="both", expand=True, pady=(10, 8))

    # the four original lookups answer in plain text, not in rows, so the link
    # they found is opened from one button under the box instead of one per line
    if on_open is not None:
        bar2 = ctk.CTkFrame(frame, fg_color=bg)
        bar2.pack(fill="x", pady=(0, 4))
        button_open = ctk.CTkButton(bar2, text="Open result in browser", width=190,
                                    height=32, fg_color=card, border_width=1,
                                    border_color=border, hover_color="#202638",
                                    text_color=text,
                                    command=lambda: on_open(out.get("1.0", "end")))
        button_open.pack(side="right")
        frame.open_btn = button_open

    def _no_typing(event):
        # The results box is for reading and copying. Ctrl+C and Ctrl+A still
        # work; every other key is swallowed so nothing can be edited by mistake.
        if event.state & 0x4:
            return None
        return "break"

    out.bind("<Key>", _no_typing)
    frame.out = out
    return frame


def show_mode(frame, mode, on_copy=None):
    """Pack the tool bar for the tab that is being shown, and only for it."""
    try:
        if mode == "image":
            frame.tools_bar.pack(fill="x", pady=(0, 2), before=frame.out)
        else:
            frame.tools_bar.pack_forget()
    except Exception:
        pass


def set_result(frame, result):
    """Hand a finished image analysis to the panel so its buttons can use it."""
    frame.result = result
    frame.links = []
    try:
        module, _ = _image_module()
        if module is not None and result:
            frame.links = module.reverse_links(result)
    except Exception:
        frame.links = []
    for index, btn in enumerate(getattr(frame, "engine_btns", [])):
        try:
            btn.configure(state="normal" if index < len(frame.links) else "disabled")
        except Exception:
            pass
    try:
        if result and result.get("ok"):
            frame.hint.configure(text="the path is on the clipboard, ready to paste")
        else:
            frame.hint.configure(text="")
    except Exception:
        pass


def clear_result(frame):
    frame.result = None
    frame.links = []
    for btn in getattr(frame, "engine_btns", []):
        try:
            btn.configure(state="disabled")
        except Exception:
            pass
    try:
        frame.hint.configure(text="")
    except Exception:
        pass


def _open_engine(frame, index):
    if index >= len(getattr(frame, "links", [])):
        return
    url = frame.links[index][1]
    try:
        webbrowser.open(url)
    except Exception:
        pass


def image_paths(frame):
    """The file the panel last analysed, for the copy-path button."""
    result = getattr(frame, "result", None) or {}
    return result.get("path", "")


# -------------------------------------------------------------------- worker
def run(mode, value, on_chunk=None, on_done=None, on_result=None):
    """Run one lookup off the UI thread.

    The worker only builds strings. on_chunk(text), on_result(result) and
    on_done() are called from that worker thread, so the caller must hop back
    to the UI thread - in app.py that means widget.after(0, ...). Tkinter
    widgets are never touched from here.
    """
    def work():
        try:
            if mode == "owner":
                module, error = _owner_module()
                if module is None:
                    if on_chunk:
                        on_chunk(error)
                else:
                    for chunk in module.report_chunks(value):
                        if on_chunk:
                            on_chunk(chunk)
            elif mode == "image":
                module, error = _image_module()
                if module is None:
                    if on_chunk:
                        on_chunk(error)
                else:
                    result = module.analyze(value)
                    if on_result:
                        try:
                            on_result(result)
                        except Exception:
                            pass
                    if on_chunk:
                        on_chunk(module.format_report(result))
            else:
                buf = []
                describe(mode, value, buf.append)
                if on_chunk:
                    on_chunk("\n".join(buf))
        except Exception as e:                  # a crash must not blank the panel
            if on_chunk:
                on_chunk("check failed: %s: %s" % (type(e).__name__, e))
        finally:
            if on_done:
                try:
                    on_done()
                except Exception:
                    pass

    t = threading.Thread(target=work, daemon=True)
    t.start()
    return t


def run_in_thread(mode, value, on_text=None, on_done=None):
    """The older entry point: one finished block of text."""
    return run(mode, value, on_chunk=on_text, on_done=on_done)
