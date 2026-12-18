# =====================================================================
# NOTICE  |  إشعار
#
# هذا الملف نسخة معدّلة من Twm3 - Users.
# الأصل: https://github.com/mo-hussien-20/Twm3-User-Osint
# الرخصة: MIT. التعديلات والإضافات بواسطة zeroxslam.
#
# This file is a modified version of Twm3 - Users.
# Original: https://github.com/mo-hussien-20/Twm3-User-Osint (MIT License).
# Modifications and additions by zeroxslam.
# =====================================================================

"""
zeroxslam OSINT
Username lookup across social platforms. Dark UI built with customtkinter.
Needs next to this file: engine.py, tools.py, data.json (+ optional icon.ico and icons/ folder).
"""
import base64
import csv
import html
import io
import json
import os
import queue
import re
import shutil
import socket
import subprocess
import secrets
import string
import sys
import threading
import time
import tkinter as tk
import unicodedata
import tkinter.font as tkfont
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk
import requests
from PIL import Image, ImageDraw, ImageFilter, ImageFont

import tools
import tool_tabs
from engine import check_site

APP_NAME = "zeroxslam OSINT"
VERSION = "1.0.0"
MODE_LABELS = {"username": "Username lookup", "name": "Name search",
               "ip": "IP", "domain": "Domain", "email": "Email", "phone": "Phone"}
FONT = "Segoe UI"

# How many sites data.json holds. It is filled in when the file is loaded, and
# every label that used to say "481" reads it instead, so the number in the
# text always matches the list the scan actually ran on.
SITE_COUNT = 481

# ---------------------------------------------------------------------
# TEXT SCALE  |  every font size in the app goes through ui_px(), so one
# value enlarges or shrinks all of it: main window, rows, history,
# settings and every dialog. The level is saved in config.json.
# ---------------------------------------------------------------------
# right-to-left display
# Tk draws text left to right and has no bidi support, so a line of Arabic
# comes out mirrored. python-bidi reorders a line into the visual order Tk
# actually draws. Anything without Arabic is left exactly as it is.
try:
    from bidi.algorithm import get_display as _bidi_display
except Exception:
    _bidi_display = None

# Shaping is the other half: without it the letters are drawn in their isolated
# forms and an Arabic word looks like separate letters in the wrong order.
try:
    import arabic_reshaper as _reshaper
except Exception:
    _reshaper = None

_ARABIC_RE = re.compile(r"[\u0600-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF]")


def rtl_line(line):
    """One line of Arabic, shaped and reordered into the order Tk draws."""
    if not line or not _ARABIC_RE.search(line):
        return line
    out = line
    if _reshaper is not None:
        try:
            out = _reshaper.reshape(out)
        except Exception:
            out = line
    if _bidi_display is not None:
        try:
            out = _bidi_display(out)
        except Exception:
            pass
    return out


def rtl(text):
    """A line that has Arabic in it, reordered for Tk. Everything else untouched."""
    if not text or not _ARABIC_RE.search(text):
        return text
    return "\n".join(rtl_line(line) for line in text.split("\n"))


def insert_rtl(box, text, base=13):
    """Write text into a results box so Arabic is readable.

    Two things have to be true for an Arabic line to come out right in Tk: the
    line is shaped and reordered before it is written, and the font it is drawn
    with carries Arabic glyphs. The box's monospace font does not, so an Arabic
    line is written with a tag that switches to the UI font. Latin lines are
    written exactly as before, character for character.
    """
    inner = getattr(box, "_textbox", box)
    try:
        inner.tag_configure("arabic", font=("Segoe UI", int(ui_px(base))))
    except Exception:
        pass
    try:
        inner.delete("1.0", "end")
    except Exception:
        pass
    for index, line in enumerate((text or "").split("\n")):
        if index:
            inner.insert("end", "\n")
        if _ARABIC_RE.search(line):
            # the indent is written before the shaped run, so it stays on the
            # left where it was put instead of being reordered into the text
            stripped = line.lstrip(" ")
            pad = line[:len(line) - len(stripped)]
            if pad:
                inner.insert("end", pad)
            inner.insert("end", rtl_line(stripped), "arabic")
        else:
            inner.insert("end", line)


# ---------------------------------------------------------------------
UI_SCALE = 1.70
UI_SCALE_MIN = 0.85
UI_SCALE_MAX = 2.00
UI_SCALE_STEP = 0.10
UI_SCALE_DEFAULT = 1.70

_CTK_FONTS = {}
_TK_FONTS = {}
_SIZED_WIDGETS = []
_WRAPPED_LABELS = []


def ui_px(base):
    """One base size in, the size actually used on screen out."""
    return max(8, int(round(base * UI_SCALE)))


def ctk_font(base, weight=None):
    key = (base, weight)
    font = _CTK_FONTS.get(key)
    if font is None:
        font = ctk.CTkFont(FONT, ui_px(base), weight) if weight else ctk.CTkFont(FONT, ui_px(base))
        _CTK_FONTS[key] = font
    return font


def mono_font(base, weight=None):
    key = ("mono", base, weight)
    font = _CTK_FONTS.get(key)
    if font is None:
        font = ctk.CTkFont("Consolas", ui_px(base), weight) if weight \
            else ctk.CTkFont("Consolas", ui_px(base))
        _CTK_FONTS[key] = font
    return font


def tk_font(base, weight=None):
    key = (base, weight)
    font = _TK_FONTS.get(key)
    if font is None:
        font = tkfont.Font(family=FONT, size=ui_px(base), weight=weight or "normal")
        _TK_FONTS[key] = font
    return font


def tk_mono(base):
    key = ("mono", base, None)
    font = _TK_FONTS.get(key)
    if font is None:
        font = tkfont.Font(family="Consolas", size=ui_px(base))
        _TK_FONTS[key] = font
    return font


def _resize_widget(widget, width, height, font_base):
    """Width scales with the zoom; height also has to clear the text inside."""
    try:
        new_w = max(1, int(round(width * UI_SCALE))) if width else width
        new_h = max(1, int(round(height * UI_SCALE))) if height else height
        if font_base:
            new_h = max(new_h or 0, ui_px(font_base) + 20)
        widget.configure(width=new_w, height=new_h)
    except Exception:
        pass


def sized(widget, width=None, height=None, font_base=None):
    """Remember a pixel size so the zoom control can scale it too."""
    _SIZED_WIDGETS.append((widget, width, height, font_base))
    _resize_widget(widget, width, height, font_base)
    return widget


def wrapped(widget, base):
    _WRAPPED_LABELS.append((widget, base))
    try:
        widget.configure(wraplength=int(round(base * UI_SCALE)))
    except Exception:
        pass
    return widget


def apply_scale(value):
    """Set the scale, then resize every font and every registered widget."""
    global UI_SCALE
    try:
        value = float(value)
    except (TypeError, ValueError):
        value = UI_SCALE_DEFAULT
    UI_SCALE = max(UI_SCALE_MIN, min(UI_SCALE_MAX, round(value, 2)))
    # keys are (base, weight) for ctk_font/tk_font and ("mono", base, weight)
    # for the monospace fonts, so read the base size by position instead of
    # unpacking a fixed pair - a three-part key used to abort this whole loop
    # and leave every font and button at the old size.
    for key, font in list(_CTK_FONTS.items()):
        base = key[1] if len(key) == 3 else key[0]
        try:
            font.configure(size=ui_px(base))
        except Exception:
            pass
    for key, font in list(_TK_FONTS.items()):
        base = key[1] if len(key) == 3 else key[0]
        try:
            font.configure(size=ui_px(base))
        except Exception:
            pass
    for widget, width, height, font_base in list(_SIZED_WIDGETS):
        _resize_widget(widget, width, height, font_base)
    for widget, base in list(_WRAPPED_LABELS):
        try:
            widget.configure(wraplength=int(round(base * UI_SCALE)))
        except Exception:
            pass

THREADS_MIN = 5
THREADS_MAX = 200
DEFAULT_THREADS = 120

# ---- palette (black theme, one accent colour) ----
BG = "#08090c"
CARD = "#10121a"
CARD_HI = "#171b27"
BORDER = "#232838"
TEXT = "#e6e8ee"
MUTED = "#7d8599"
ACCENT = "#2f81f7"
GREEN = "#2ecc71"
RED = "#ef4444"
AMBER = "#f59e0b"

# ---- pinned platforms, shown first, in this order ----
# To pin another platform, add one more line to SOCIAL or WORK.
SOCIAL = [
    dict(key="Facebook",  aliases=["facebook"],                     color="#1877F2", glyph="f",    fallback="https://www.facebook.com/{}"),
    dict(key="Instagram", aliases=["instagram"],                    color="#E1306C", glyph="IG",   fallback="https://www.instagram.com/{}/"),
    dict(key="Telegram",  aliases=["telegram"],                     color="#26A5E4", glyph="TG",   fallback="https://t.me/{}"),
    dict(key="TikTok",    aliases=["tiktok"],                       color="#161823", glyph="TT",   fallback="https://www.tiktok.com/@{}"),
    dict(key="X",         aliases=["x", "twitter", "x (twitter)"],  color="#1d2026", glyph="X",    fallback="https://x.com/{}"),
    dict(key="YouTube",   aliases=["youtube"],                      color="#FF0000", glyph="play", fallback="https://www.youtube.com/@{}"),
    dict(key="Snapchat",  aliases=["snapchat"],                     color="#FFFC00", glyph="SC",   fallback="https://www.snapchat.com/add/{}", fg="#111111"),
]
WORK = [
    dict(key="LinkedIn",  aliases=["linkedin"],                     color="#0A66C2", glyph="in",   fallback="https://www.linkedin.com/in/{}"),
    dict(key="GitHub",    aliases=["github"],                       color="#21262d", glyph="GH",   fallback="https://github.com/{}"),
]
ALL_PINNED = SOCIAL + WORK
SOCIAL_KEYS = {p["key"] for p in SOCIAL}
WORK_KEYS = {p["key"] for p in WORK}
DARK_ICONS = {"X", "TikTok", "GitHub"}     # black logos that vanish on a black UI

STATUS = {
    "waiting":   ("Waiting",                      MUTED),
    "checking":  ("Checking...",                  MUTED),
    "found":     ("Found",                        GREEN),
    "not found": ("Not found",                    MUTED),
    "invalid":   ("Invalid username format",      MUTED),
    "error":     ("Blocked / unverified",         AMBER),
    "unknown":   ("Unknown - site not verified",  AMBER),
    "manual":    ("Not checked - open to verify", AMBER),
}


def resource_path(name):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


def random_username(n=12):
    return "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def short_url(url):
    return re.sub(r"^https?://(www\.)?", "", url)


# ---------------------------------------------------------------- icons
def _font(px):
    for f in ("arialbd.ttf", "segoeuib.ttf", "DejaVuSans-Bold.ttf"):
        try:
            return ImageFont.truetype(f, px)
        except OSError:
            continue
    try:
        return ImageFont.load_default(size=px)
    except TypeError:
        return ImageFont.load_default()


def make_badge(color, glyph, size=96, fg="white"):
    s = size * 4
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((0, 0, s - 1, s - 1), radius=s // 4, fill=color, outline="#2a2f3d", width=3)
    if glyph == "play":
        d.polygon([(s * .39, s * .30), (s * .39, s * .70), (s * .72, s * .50)], fill=fg)
    else:
        px = int(s * (0.55 if len(glyph) == 1 else 0.38))
        try:
            d.text((s / 2, s / 2), glyph, font=_font(px), fill=fg, anchor="mm")
        except Exception:
            d.text((s * .3, s * .3), glyph, fill=fg)
    return img.resize((size, size), Image.LANCZOS)


def add_outline(img, color="#6b7694", width=4):
    """Adds a thin light ring that follows the logo's shape."""
    big = Image.new("RGBA", (img.width + 2 * width, img.height + 2 * width), (0, 0, 0, 0))
    big.paste(img, (width, width))
    grown = big.getchannel("A").filter(ImageFilter.MaxFilter(2 * width + 1))
    out = Image.new("RGBA", big.size, (0, 0, 0, 0))
    out.paste(Image.new("RGBA", big.size, color), (0, 0), grown)
    out.alpha_composite(big)
    return out


def load_icon_pil(p):
    """icons/<key or alias>.png if present, otherwise a generated badge."""
    img = None
    for n in [p["key"].lower()] + p["aliases"]:
        cand = resource_path(os.path.join("icons", n + ".png"))
        if os.path.exists(cand):
            try:
                img = Image.open(cand).convert("RGBA")
                break
            except Exception:
                img = None
    if img is None:
        img = make_badge(p["color"], p["glyph"], 96, p.get("fg", "white"))
    if p["key"] in DARK_ICONS:
        img = add_outline(img)
    return img


def pil_to_uri(img):
    buf = io.BytesIO()
    img.save(buf, "PNG", optimize=True)
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def is_web_link(url):
    """True only for a real http(s) address with a host in it."""
    url = (url or "").strip()
    if not url or " " in url:
        return False
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.netloc)


def open_link(url):
    """Open a real link in the default browser. Returns True when it was opened."""
    if not is_web_link(url):
        return False
    try:
        return bool(webbrowser.open(url.strip()))
    except Exception:
        return False


def first_link(text):
    """The first http(s) link in a block of text, or ''."""
    for found in re.findall(r"https?://[^\s<>\"'()\[\]]+", text or ""):
        candidate = found.rstrip(".,;:")
        if is_web_link(candidate):
            return candidate
    return ""


def flash_taskbar(window):
    """Flashes the taskbar button until the window is brought to the front (Windows only)."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        from ctypes import wintypes

        class FLASHWINFO(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.UINT), ("hwnd", wintypes.HWND),
                        ("dwFlags", wintypes.DWORD), ("uCount", wintypes.UINT),
                        ("dwTimeout", wintypes.DWORD)]

        hwnd = ctypes.windll.user32.GetParent(window.winfo_id())
        info = FLASHWINFO(ctypes.sizeof(FLASHWINFO), hwnd, 0x3 | 0xC, 5, 0)   # ALL | TIMERNOFG
        ctypes.windll.user32.FlashWindowEx(ctypes.byref(info))
    except Exception:
        pass


# ---------------------------------------------------------------- app
# =====================================================================
# NAME SEARCH  (display name -> accounts on Instagram, Facebook, Snapchat, X)
# ---------------------------------------------------------------------
# The platforms do not expose name search to outside tools, so the only
# route is a search engine: ask Bing for `site:<platform> "<name>"`, read
# the handle out of the result title / snippet / URL, then check that the
# profile link resolves. Standard library only, no logins, no API keys.
#
# Each platform ends in exactly one state, and the UI prints which one:
#   Found N        real profile links, each one checked
#   Not found      the site was searched, nothing matched the name
#   Not searched   the engine answered from other sites, so it ignored the
#                  site: filter and that platform was never really searched
#   No answer      the engine returned nothing at all for the query
#   Refused        the engine served a block / captcha page
# =====================================================================

NAME_PROXY = None                     # set from the tool's Settings -> proxy field
NAME_SEARCH_DELAY = 5.0          # seconds between platform queries
NAME_REQUEST_TIMEOUT = 25
NAME_VERIFY_TIMEOUT = 12
NAME_LIMIT_DEFAULT = 15          # accounts per platform
NAME_MAX_LIMIT = 50
NAME_PLATFORM_QUERY_BUDGET = 63  # engine queries per platform: every spelling and shape
                                 # (the run his own recording shows made 63 per platform)
NAME_PAGES_PER_SHAPE = 3         # page 1, plus two more on the three best shapes
NAME_DIRECT_MAX = 8              # handles read one by one on the platform's own page
NAME_SOURCE_RETRY = 3            # attempts on one source query before it is called refused
NAME_SOURCE_RETRY_WAIT = 2.0     # seconds before the second attempt, doubled for the third

# ---- optional proxy pool for the engine queries -----------------------
# Off unless a pool is loaded: an empty pool leaves every request exactly as
# it was. When it is on, each engine query takes the next live proxy from the
# pool, and a proxy that fails is dropped instead of being retried.
NAME_PROXY_POOL = []
NAME_PROXY_ENABLED = False
NAME_PROXY_ENV = "OSINT_PROXY_POOL"
_name_proxy_lock = threading.Lock()
_name_proxy_next = [0]
_name_proxy_dead = set()
_name_proxy_current = None        # the proxy the query in flight is using


def name_set_proxy_pool(text):
    """Load a proxy pool from a comma, semicolon or newline separated list."""
    global NAME_PROXY_POOL, NAME_PROXY_ENABLED
    parts = [p.strip() for p in re.split(r"[,;\n]+", text or "") if p.strip()]
    NAME_PROXY_POOL = parts
    NAME_PROXY_ENABLED = bool(parts)
    _name_proxy_dead.clear()
    _name_proxy_next[0] = 0
    return len(parts)


def name_pool_proxy():
    """The next live proxy in the pool, or None when the pool is off or spent."""
    if not NAME_PROXY_ENABLED:
        return None
    with _name_proxy_lock:
        for _ in range(len(NAME_PROXY_POOL)):
            proxy = NAME_PROXY_POOL[_name_proxy_next[0] % len(NAME_PROXY_POOL)]
            _name_proxy_next[0] += 1
            if proxy not in _name_proxy_dead:
                return proxy
    return None


def name_drop_proxy(proxy):
    """A proxy that failed is taken out of the pool, never retried forever."""
    if proxy:
        _name_proxy_dead.add(proxy)


def name_effective_proxy():
    """Exactly one proxy for a request, never both.

    The pool and the single Settings proxy are alternatives, not layers:
    with a pool loaded the pool decides (and a spent pool means a direct
    connection, never the Settings proxy); with no pool the Settings proxy
    works on its own, exactly as it did before the pool existed.
    """
    if NAME_PROXY_ENABLED:
        return _name_proxy_current          # None means direct: no fallback
    return NAME_PROXY


def name_pool_state():
    return {"pool": len(NAME_PROXY_POOL), "dead": len(_name_proxy_dead),
            "enabled": NAME_PROXY_ENABLED}


if os.environ.get(NAME_PROXY_ENV):
    name_set_proxy_pool(os.environ[NAME_PROXY_ENV])
NAME_USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36")

NAME_PLATFORMS = {
    "instagram": {
        "site": "instagram.com",
        "hosts": ("instagram.com", "instagr.am"),
        "url": "https://www.instagram.com/{handle}/",
        "reserved": {
            "p", "reel", "reels", "reelsaudio", "explore", "tv", "stories",
            "accounts", "about", "legal", "directory", "web", "developer",
            "challenge", "emails", "s", "static", "graphql", "api", "privacy",
            "terms", "help", "press", "session", "oauth", "download",
        },
        "not_found": (
            "sorry, this page isn't available",
            "page not found",
            "the link you followed may be broken",
        ),
        "wall": ("log in", "login", "sign up", "create an account"),
        # Instagram answers a handle it cannot resolve with the same logged-out
        # shell it answers a plain request, so a clean "no account" from it is
        # not evidence: it reads as blocked/unverified, never as "not found".
        "blocked_is_unverified": True,
    },
    "facebook": {
        "site": "facebook.com",
        "hosts": ("facebook.com", "fb.com", "fb.me"),
        "url": "https://www.facebook.com/{handle}",
        "reserved": {
            "profile.php", "people", "pages", "groups", "watch", "events",
            "marketplace", "photo", "photo.php", "story.php", "permalink.php",
            "sharer", "sharer.php", "login", "login.php", "help", "policies",
            "public", "reel", "reels", "stories", "gaming", "business", "ads",
            "search", "hashtag", "notes", "media", "video.php", "plugins",
            "dialog", "home.php", "bookmarks", "fundraisers", "settings",
            "privacy", "terms", "legal", "careers", "messages", "notifications",
        },
        "not_found": (
            "this content isn't available right now",
            "this page isn't available",
            "page not found",
            "the link may be broken",
        ),
        "wall": ("log in", "login", "sign up", "create new account"),
    },
    "snapchat": {
        "site": "snapchat.com",
        "hosts": ("snapchat.com",),
        "url": "https://www.snapchat.com/add/{handle}",
        "reserved": {
            "add", "discover", "spotlight", "download", "p", "t", "lens",
            "story", "privacy", "terms", "support", "explore",
            "safety", "community", "ads", "business", "news", "en-us",
        },
        "not_found": (
            "this account doesn't exist",
            "page not found",
            "this page isn't available",
            "sorry, we couldn't find",
        ),
        "wall": ("log in", "login", "sign up"),
    },
    "x": {
        "site": "x.com",
        "hosts": ("x.com", "twitter.com"),
        "url": "https://x.com/{handle}",
        "reserved": {
            "i", "home", "explore", "search", "hashtag", "intent", "share",
            "settings", "login", "logout", "signup", "tos", "privacy",
            "messages", "notifications", "compose", "account", "about",
            "download", "jobs", "help", "en", "ar", "rules", "status",
            "search-home", "explore-trending", "personalization",
        },
        "not_found": (
            "this account doesn't exist",
            "account suspended",
            "page doesn't exist",
            "this page doesn't exist",
            "something went wrong",
        ),
        "wall": ("log in", "login", "sign up", "javascript is not available"),
    },
}

# row order in the window, and the pinned platform each one reuses for its icon
NAME_ORDER = [
    ("instagram", "Instagram"),
    ("facebook", "Facebook"),
    ("snapchat", "Snapchat"),
    ("x", "X"),
]

# The sites he asked for, added to the name search. Each one is a profile URL
# with {handle} in it, so the same check-links path works on it unchanged.
# The "not found" and "wall" strings are the generic ones: when a page says
# none of them the row says "could not tell", never "no account".
NAME_GENERIC_NOT_FOUND = (
    "page not found", "404 not found", "couldn't find", "could not find",
    "could not be found", "doesn't exist", "does not exist", "user not found",
    "no longer available", "sorry, this page", "profile not found",
)
NAME_GENERIC_WALL = ("log in", "login", "sign up", "signup", "create an account",
                     "join now", "captcha", "are you a robot")
NAME_EXTRA_PLATFORMS = {
    "tiktok": ("TikTok", "tiktok.com", ("tiktok.com",), "https://www.tiktok.com/@{handle}"),
    "reddit": ("Reddit", "reddit.com", ("reddit.com",), "https://www.reddit.com/user/{handle}"),
    "pinterest": ("Pinterest", "pinterest.com", ("pinterest.com",), "https://www.pinterest.com/{handle}/"),
    "linkedin": ("LinkedIn", "linkedin.com", ("linkedin.com",), "https://www.linkedin.com/in/{handle}"),
    "github": ("GitHub", "github.com", ("github.com",), "https://github.com/{handle}"),
    "twitch": ("Twitch", "twitch.tv", ("twitch.tv",), "https://www.twitch.tv/{handle}"),
    "medium": ("Medium", "medium.com", ("medium.com",), "https://medium.com/@{handle}"),
    "vk": ("VK", "vk.com", ("vk.com",), "https://vk.com/{handle}"),
    "threads": ("Threads", "threads.net", ("threads.net",), "https://www.threads.net/@{handle}"),
    "tumblr": ("Tumblr", "tumblr.com", ("tumblr.com",), "https://{handle}.tumblr.com"),
    "flickr": ("Flickr", "flickr.com", ("flickr.com",), "https://www.flickr.com/people/{handle}"),
    "behance": ("Behance", "behance.net", ("behance.net",), "https://www.behance.net/{handle}"),
    "dribbble": ("Dribbble", "dribbble.com", ("dribbble.com",), "https://dribbble.com/{handle}"),
    "soundcloud": ("SoundCloud", "soundcloud.com", ("soundcloud.com",), "https://soundcloud.com/{handle}"),
    "steam": ("Steam", "steamcommunity.com", ("steamcommunity.com",), "https://steamcommunity.com/id/{handle}"),
    "gitlab": ("GitLab", "gitlab.com", ("gitlab.com",), "https://gitlab.com/{handle}"),
    "goodreads": ("Goodreads", "goodreads.com", ("goodreads.com",), "https://www.goodreads.com/{handle}"),
}
for _key, (_label, _site, _hosts, _url) in NAME_EXTRA_PLATFORMS.items():
    NAME_PLATFORMS[_key] = {"site": _site, "hosts": _hosts, "url": _url,
                            "reserved": set(), "not_found": NAME_GENERIC_NOT_FOUND,
                            "wall": NAME_GENERIC_WALL}
    NAME_ORDER.append((_key, _label))

NAME_CHALLENGE_MARKERS = (
    "captcha", "unusual traffic", "verify you are human", "are you a robot",
    "challenge-form", "b_captcha", "please complete the following challenge",
)

NAME_HANDLE_RE = re.compile(r"^[A-Za-z0-9._]{1,50}$")


# =====================================================================
# MERGED PASS  (display name -> candidate usernames -> every site in data.json)
# ---------------------------------------------------------------------
# The Bing pass above finds accounts that carry the display name. It
# misses everyone who uses a username instead. So the same display name
# is turned into a short list of likely usernames, and each one is run
# through this tool's own engine.check_site over data.json, exactly like
# the username lookup does it.
#
# Every row that comes out of this pass is a real profile page on a real
# site: check_site only reports "found" when the site answers the profile
# URL with a page that is not its "no such user" page, and a random
# username is checked on the same site first, so a site that answers
# "found" to anything cannot put a fake row in the list.
# =====================================================================

NAME_CAND_DEFAULT = 6            # usernames tried per name, out of the box
NAME_CAND_MAX = 12
NAME_CAND_MIN = 1
SITE_HDR_IDLE = ("USERNAME CHECK  |  the same name as usernames, on the tool's %d sites"
                 % SITE_COUNT)

# Arabic -> Latin. The first spelling of each letter is the default one.
AR_LETTERS = {
    "\u0627": ["a"], "\u0623": ["a"], "\u0625": ["i"], "\u0622": ["a"],
    "\u0628": ["b"], "\u062a": ["t"], "\u062b": ["th"], "\u062c": ["g", "j"],
    "\u062d": ["h"], "\u062e": ["kh"], "\u062f": ["d"], "\u0630": ["z"],
    "\u0631": ["r"], "\u0632": ["z"], "\u0633": ["s"], "\u0634": ["sh"],
    "\u0635": ["s"], "\u0636": ["d"], "\u0637": ["t"], "\u0638": ["z"],
    "\u0639": ["a"], "\u063a": ["gh"], "\u0641": ["f"], "\u0642": ["q", "k"],
    "\u0643": ["k"], "\u0644": ["l"], "\u0645": ["m"], "\u0646": ["n"],
    "\u0647": ["h"], "\u0648": ["w", "o", "ou"], "\u064a": ["y", "i"],
    "\u0649": ["a"], "\u0629": ["a", "h"], "\u0621": [""], "\u0624": ["o"],
    "\u0626": ["e"],
}

# The usual Latin spellings of the most common Arabic names. Arabic script
# leaves out the short vowels, so letter-by-letter transliteration gives
# "mhmd" where people actually write "mohamed"; these cover that gap.
AR_NAMES = {
    "\u0627\u064a\u0627\u062f": ["eyad", "iyad", "ayad", "eiad", "aiad"],
    "\u0627\u064a\u0647": ["aya", "aiya"],
    "\u0645\u062d\u0645\u062f": ["mohamed", "mohammed", "muhammad"],
    "\u0627\u062d\u0645\u062f": ["ahmed", "ahmad"],
    "\u0645\u062d\u0645\u0648\u062f": ["mahmoud", "mahmud"],
    "\u0645\u0635\u0637\u0641\u0649": ["mostafa", "moustafa", "mustafa"],
    "\u064a\u0648\u0633\u0641": ["yousef", "youssef", "yusuf"],
    "\u062d\u0633\u0646": ["hassan", "hasan"],
    "\u062d\u0633\u064a\u0646": ["hussein", "hussain", "husain"],
    "\u0639\u0644\u064a": ["ali"],
    "\u0639\u0645\u0631": ["omar", "amr"],
    "\u062e\u0627\u0644\u062f": ["khaled", "khalid"],
    "\u0627\u0628\u0631\u0627\u0647\u064a\u0645": ["ibrahim", "ebrahim"],
    "\u0643\u0631\u064a\u0645": ["karim", "kareem"],
    "\u0637\u0627\u0631\u0642": ["tarek", "tarik", "tareq"],
    "\u0634\u0631\u064a\u0641": ["sherif", "sharif"],
    "\u0639\u0645\u0631\u0648": ["amr"],
    "\u0647\u0627\u0646\u064a": ["hany", "hani"],
    "\u062d\u0633\u0627\u0645": ["hossam", "husam"],
    "\u0627\u0633\u0644\u0627\u0645": ["islam"],
    "\u0645\u062d\u0633\u0646": ["mohsen", "muhsin"],
    "\u0639\u0627\u062f\u0644": ["adel", "adil"],
    "\u0627\u064a\u0647\u0627\u0628": ["ehab", "ihab"],
    "\u0648\u0627\u0626\u0644": ["wael", "wail"],
    "\u0633\u0627\u0645\u062d": ["sameh", "sameh"],
    "\u0627\u0634\u0631\u0641": ["ashraf"],
    "\u062c\u0645\u0627\u0644": ["gamal", "jamal"],
    "\u0645\u062c\u062f\u064a": ["magdy", "magdi"],
    "\u0646\u0627\u062f\u0631": ["nader"],
    "\u0631\u0627\u0645\u064a": ["ramy", "rami"],
    "\u0632\u064a\u0627\u062f": ["ziad", "ziyad"],
    "\u064a\u0627\u0633\u064a\u0646": ["yassin", "yaseen", "yasin"],
    "\u0639\u0628\u062f\u0627\u0644\u0644\u0647": ["abdullah", "abdallah"],
    "\u0639\u0628\u062f\u0627\u0644\u0631\u062d\u0645\u0646": ["abdelrahman", "abdulrahman"],
    "\u0639\u0628\u062f\u0648": ["abdo", "abdou"],
    "\u0633\u0639\u064a\u062f": ["saeed", "said"],
    "\u0635\u0644\u0627\u062d": ["salah"],
    "\u0633\u0645\u064a\u0631": ["samir"],
    "\u0645\u064a\u0646\u0627": ["mina"],
    "\u0628\u064a\u0634\u0648\u064a": ["bishoy", "bishoi"],
    "\u0633\u0627\u0631\u0629": ["sara", "sarah"],
    "\u0645\u0646\u0649": ["mona", "muna"],
    "\u0646\u062f\u0649": ["nada"],
    "\u0647\u0627\u0644\u0629": ["hala"],
    "\u0645\u0627\u064a": ["mai", "may"],
    "\u0631\u064a\u0645": ["reem", "rim"],
    "\u0633\u0644\u0645\u0649": ["salma"],
    "\u0646\u0648\u0631": ["nour", "noor"],
    "\u0641\u0631\u064a\u062f\u0629": ["farida"],
    "\u0622\u064a\u0629": ["aya"],
    "\u0645\u0646\u0629": ["menna"],
    "\u0634\u064a\u0645\u0627\u0621": ["shaimaa", "shaima"],
    "\u0647\u0628\u0629": ["heba"],
    "\u062f\u0639\u0627\u0621": ["doaa"],
    "\u0627\u0633\u0631\u0627\u0621": ["esraa", "israa"],
    "\u0645\u0631\u064a\u0645": ["mariam", "maryam"],
    "\u064a\u0627\u0633\u0645\u064a\u0646": ["yasmin", "yasmeen"],
    "\u0631\u0627\u0646\u064a\u0627": ["rania", "ranya"],
    "\u062f\u0627\u0644\u064a\u0627": ["dalia"],
    "\u0627\u0645\u064a\u0631\u0629": ["amira"],
    "\u0647\u062f\u0649": ["hoda", "huda"],
}

NAME_CAND_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,29}$")
AR_RANGE = re.compile(r"[\u0600-\u06FF]")


def name_has_arabic(text):
    return bool(AR_RANGE.search(text or ""))


# ---- what earlier searches of the same name already confirmed ----------
# One small JSON file next to the app: no browser, no database, no big data.
# A search merges its rows into it and reports the union, so repeating a name
# gives the same count instead of whatever one engine returned this minute.
NAME_CACHE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "name_cache.json")


def name_cache_load():
    try:
        with open(NAME_CACHE_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def name_cache_save(data):
    tmp = NAME_CACHE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=0, sort_keys=True)
    os.replace(tmp, NAME_CACHE_PATH)


def name_check_rank(value):
    value = value or ""
    if value.startswith("OK"):
        return 3
    if value.startswith("reachable"):
        return 2
    return 1 if value else 0


def name_strongest_check(old, new):
    """A page that was read once stays read: a later login wall is not a downgrade."""
    return old if name_check_rank(old) >= name_check_rank(new) else new


NAME_JUNK_NAMES = {"login", "log in", "sign up", "signup", "sign in", "instagram",
                   "facebook", "profile", "home", "-", ""}


def name_row_named(searched, row):
    """Does the row's own name or listing carry the searched name?"""
    shown = str(row.get("name") or "")
    handle = str(row.get("handle") or "")
    # a page that only answered with "Login" or "Instagram" did not tell us a
    # name at all: then the handle alone has to carry the searched name
    if shown.strip().lower() in NAME_JUNK_NAMES:
        try:
            words = [w for w in name_fold(searched).split() if len(w) > 2]
            flat = name_fold(handle.replace(".", " ").replace("_", " "))
            return bool(words) and all(w in flat for w in words)
        except Exception:
            return False
    try:
        if name_carries_query(searched, shown, handle):
            return True
    except Exception:
        pass
    try:
        if name_display_matches(searched, shown, handle) is not False and shown.strip():
            return True
    except Exception:
        pass
    try:
        want = name_fold(searched)
        got = name_fold(shown + " " + handle.replace(".", " ").replace("_", " "))
        if want and want in got:
            return True
        words = [w for w in want.split() if len(w) > 2]
        return bool(words) and all(w in got for w in words)
    except Exception:
        return False


def name_cache_merge(platform, searched, rows):
    data = name_cache_load()
    key = "%s|%s" % (platform, name_fold(searched))
    bucket = data.get(key) or {"handles": {}, "updated": ""}
    known = bucket.get("handles") or {}

    kept = []
    for row in rows:
        check = str(row.get("check") or "")
        # a login wall is not proof the page is this name: only keep it when
        # the listing itself carries the name
        if check.startswith("reachable") and not name_row_named(searched, row):
            continue
        kept.append(row)
    rows = kept

    present = set()
    for row in rows:
        handle = str(row.get("canonical") or row.get("handle") or "").lower()
        present.add(handle)
        entry = known.get(handle) or {}
        row["check"] = name_strongest_check(entry.get("check"), row.get("check"))
        known[handle] = {"name": row.get("name") or entry.get("name") or "",
                         "url": row.get("url") or entry.get("url") or "",
                         "check": row.get("check") or "",
                         "sources": entry.get("sources") or []}

    for handle, entry in known.items():
        if handle in present or not entry.get("url"):
            continue
        if not name_row_named(searched, entry):
            continue
        rows.append({"platform": platform,
                     "name": entry.get("name") or handle,
                     "handle": handle, "url": entry["url"],
                     "check": entry.get("check") or "",
                     "engine": "confirmed by an earlier search of this name",
                     "sources": entry.get("sources") or []})

    bucket["handles"] = known
    bucket["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    data[key] = bucket
    name_cache_save(data)
    return name_sort_rows(rows) if rows else rows


def name_fold(text):
    """Lowercase, strip diacritics and Arabic tatweel, keep letters and digits."""
    text = (text or "").strip().lower()
    text = re.sub(r"[\u064b-\u065f\u0670\u0640]", "", text)      # harakat + tatweel
    # Arabic-Indic digits are the same digits: "٧٠٠" must match "700"
    text = text.translate({0x660 + i: 0x30 + i for i in range(10)})
    text = text.translate({0x6f0 + i: 0x30 + i for i in range(10)})
    # Latin accents are part of the letter, not a separator. Without this,
    # "Ellie Mîna" split into "ellie", "m" and "na" and the tool searched for
    # names nobody typed.
    if any(ord(ch) > 127 for ch in text):
        text = "".join(ch for ch in unicodedata.normalize("NFKD", text)
                       if not unicodedata.combining(ch))
    return text


AR_ALEF = {"\u0623": "\u0627", "\u0625": "\u0627", "\u0622": "\u0627"}
AR_JOIN = ("\u0639\u0628\u062f", "\u0627\u0628\u0648", "\u0623\u0628\u0648",
           "\u0627\u0645", "\u0623\u0645")


def name_lookup_keys(word):
    """The word as typed, then with the alef forms folded to a plain alef."""
    keys = [word]
    folded = "".join(AR_ALEF.get(ch, ch) for ch in word)
    if folded != word:
        keys.append(folded)
    return keys


def name_latin_forms(word):
    """Latin spellings for one word: the usual spelling first, then fallbacks."""
    word = name_fold(word)
    if not word:
        return []
    for key in name_lookup_keys(word):
        if key in AR_NAMES:
            return list(AR_NAMES[key])
    if not name_has_arabic(word):
        return [re.sub(r"[^a-z0-9._-]", "", word)]
    if word.startswith("\u0627\u0644") and len(word) > 3:        # "ال" definite article
        word = word[2:]
        for key in name_lookup_keys(word):
            if key in AR_NAMES:
                return list(AR_NAMES[key])

    base = ""
    first_alt = None
    for position, letter in enumerate(word):
        options = AR_LETTERS.get(letter)
        if options is None:
            continue
        base += options[0]
        if first_alt is None and len(options) > 1 and position > 0:
            first_alt = base[:-len(options[0])] + options[1]
            rest = "".join(AR_LETTERS.get(c, [""])[0] for c in word[position + 1:])
            first_alt += rest
    forms = [base]
    if first_alt and first_alt != base:
        forms.append(first_alt)

    # The first alef is written a, e or i by different people, and the y that
    # follows it is written y or i: the same name comes out iyad, eyad, ayad,
    # eiad. The usual spelling stays first, so nothing that already worked moves.
    if word[0] in ("\u0627", "\u0623", "\u0625", "\u0622") and len(word) > 1:
        rest = "".join(AR_LETTERS.get(c, [""])[0] for c in word[1:])
        for vowel in ("e", "a", "i"):
            candidate = vowel + rest
            if candidate not in forms:
                forms.append(candidate)
            swapped = candidate.replace("y", "i", 1)
            if swapped != candidate and swapped not in forms:
                forms.append(swapped)
    return forms[:4]


GEN_YEARS = [str(y) for y in range(1990, 2011)]
GEN_ENDINGS = ["1", "7", "700", "123", "_", "official", "x", "eg", "2026"]


def name_generate(display_name):
    """Every handle worth trying for one name, in the order he asked for.

    Joined first (eyadhassan), then the separators (eyad.hassan, eyad_hassan,
    eyad-hassan), then the two usual years (eyadhassan19, eyadhassan2000),
    then every year 1990-2010, then the common endings. An Arabic name also
    gets its other Latin spellings (اياد -> eyad, iyad, ayad) in every shape.
    Nothing is guessed about the person: these are shapes of the same name.
    """
    raw = re.split(r"[^0-9A-Za-z\u0600-\u06FF]+", name_fold(display_name))
    words = [w for w in raw if w]
    if not words:
        return []
    forms = [name_latin_forms(w) or [w] for w in words]
    base = [f[0] for f in forms]
    spellings = [base]
    for index, options in enumerate(forms):
        for alt in options[1:]:
            other = list(base)
            other[index] = alt
            if other not in spellings:
                spellings.append(other)

    out = []

    def add(value):
        value = re.sub(r"[^a-z0-9._-]", "", (value or "").lower()).strip("._-")
        if 2 <= len(value) <= 30 and value not in out:
            out.append(value)

    for spelling in spellings:
        add("".join(spelling))
        add(".".join(spelling))
        add("_".join(spelling))
        add("-".join(spelling))
    for spelling in spellings:
        joined = "".join(spelling)
        add(joined + "19")
        add(joined + "2000")
    for year in GEN_YEARS:
        add("".join(base) + year)
    for ending in GEN_ENDINGS:
        add("".join(base) + ending)
    return out[:80]


def name_candidates(display_name, limit=NAME_CAND_DEFAULT):
    """'Yousef Kamal' -> ['yousef', 'yousefkamal', 'yousef_kamal', ...]"""
    try:
        limit = max(NAME_CAND_MIN, min(int(limit), NAME_CAND_MAX))
    except (TypeError, ValueError):
        limit = NAME_CAND_DEFAULT

    raw = re.split(r"[^0-9A-Za-z\u0600-\u06FF]+", name_fold(display_name))
    words = [w for w in raw if len(w) >= 2]
    if not words:
        return []

    # "عبد الرحمن" is written as one word in the name table, so join the pair
    joined = []
    index = 0
    while index < len(words):
        word = words[index]
        if word in AR_JOIN and index + 1 < len(words):
            joined.append(word + words[index + 1])
            index += 2
            continue
        joined.append(word)
        index += 1
    words = joined

    # two spellings of the name: the usual one, and the first alternative
    bases = []
    primary = []
    alternate = []
    for index, word in enumerate(words):
        forms = name_latin_forms(word) or [word]
        primary.append(forms[0])
        alternate.append(forms[1] if len(forms) > 1 else forms[0])
    bases.append(primary)
    if alternate != primary:
        bases.append(alternate)
    # an Arabic name has several Latin spellings and the owner may use any of
    # them in a handle: "اياد 700" must try eyad700, not only ayad700
    for index, word in enumerate(words):
        if not name_has_arabic(word):
            continue
        for form in (name_latin_forms(word) or [])[1:]:
            extra = list(primary)
            extra[index] = form
            if extra not in bases:
                bases.append(extra)

    out = []

    def add(value, keep_underscore=False):
        value = (value or "").strip(".-" if keep_underscore else "._-")
        if not NAME_CAND_OK.match(value or ""):
            return
        low = value.lower()
        if low in [o.lower() for o in out]:
            return
        out.append(low)

    for base in bases:
        first = base[0]
        last = base[-1]
        middle = "".join(base[1:-1])

        add(first)
        if last != first:
            add(first + last)
            # a trailing underscore on the joined form is common enough to try
            # early: the real handle for "Sadie Sink" is sadiesink_
            add(first + last + "_", keep_underscore=True)
            # the short form people actually use: "Mo" + surname, both ways round
            # (only when the first name is long enough for the short form to
            # mean something - "BBC News" must not become "bbnews")
            if len(first) >= 5:
                add(first[:2] + last)
                add(last + first[:2])
            add(first + "_" + last)
            add(first + "." + last)
            add(first + "-" + last)
            add(first + last[0])
            add(first[0] + last)
            add(last)
            add(last + first)
            add(last + "_" + first)
        if middle:
            add(first + middle + last)
            add(first + "_" + middle + "_" + last)

    # numeric tails last: people do use them, but they also match strangers,
    # so they only appear when the user raises the count above the default
    for base in bases[:1]:
        first, last = base[0], base[-1]
        stem = first if last == first else first + last
        for tail in ("1", "7", "99", "20", "0", "01", "123", "2000"):
            add(stem + tail)
            if last != first:
                add(first + "_" + last + tail)

    return out[:limit]


NAME_DEAD_MARKERS = (
    "couldn't find this account", "could not find this account",
    "this account doesn't exist", "this account does not exist",
    "this page isn't available", "this page is not available",
    "sorry, this page isn't available", "page not found",
    "user not found", "no such user", "profile not found",
    "account not found", "the link you followed may be broken",
)


def name_confirm_link(url, timeout=NAME_VERIFY_TIMEOUT):
    """One last look at a profile page that check_site called found.

    Some sites answer 200 with a "we could not find this account" page, so a
    status code alone is not proof. Returns "" when the page looks real, or a
    short reason when it says the account is not there.
    """
    try:
        status, final, body = name_http_get(url, timeout=timeout)
    except urllib.error.HTTPError as exc:
        if exc.code in (404, 410):
            return "dead (HTTP %d)" % exc.code
        return ""                       # a wall or a refusal proves nothing either way
    except Exception:
        return ""
    low = body.lower()
    for marker in NAME_DEAD_MARKERS:
        if marker in low:
            return "dead (page says: %s)" % marker
    if status in (404, 410):
        return "dead (HTTP %d)" % status
    return ""


def name_check_candidate(candidate, sites, stop_event=None, threads=DEFAULT_THREADS,
                         proxy=None, on_found=None, on_progress=None, control=True,
                         confirm=True):
    """Check one username on every site with the tool's own engine.check_site.

    Runs in whatever thread calls it; only calls the callbacks (which must
    be thread-safe, e.g. put an item on a queue). Returns a summary dict.
    """
    total = len(sites)
    done = 0
    found, errors, invalid, dropped = [], 0, 0, []

    def task(item):
        name, info = item
        if stop_event is not None and stop_event.is_set():
            return None
        try:
            res = check_site(name, info, candidate, proxy=proxy)
            if res[2] == "found" and control:
                # control test: a random username must not be found on a healthy site.
                # letters only first: a mixed random name fails many sites' regexCheck,
                # and an "invalid" control would prove nothing.
                probe = "z" + "".join(secrets.choice(string.ascii_lowercase) for _ in range(9))
                ctrl = check_site(name, info, probe, proxy=proxy)
                if ctrl[2] == "invalid":
                    ctrl = check_site(name, info, random_username(), proxy=proxy)
                if ctrl[2] == "found":
                    res = (res[0], res[1], "error")
            return (name, res[1], res[2])
        except Exception:
            return (name, info.get("url", "").format(candidate), "error")

    pool = ThreadPoolExecutor(max_workers=max(1, int(threads)))
    futures = [pool.submit(task, pair) for pair in sites.items()]
    for future in as_completed(futures):
        try:
            item = future.result()
        except Exception:
            item = None
        if item is None:
            continue
        name, url, status = item
        done += 1
        if status == "found":
            reason = name_confirm_link(url) if confirm else ""
            if reason:
                dropped.append({"site": name, "url": url, "username": candidate, "reason": reason})
            else:
                found.append({"site": name, "url": url, "username": candidate})
                if on_found:
                    on_found(name, url, candidate)
        elif status == "error":
            errors += 1
        elif status == "invalid":
            invalid += 1
        if on_progress:
            on_progress(done, total)
    pool.shutdown(wait=False)
    return {"username": candidate, "total": total, "checked": done, "found": found,
            "errors": errors, "invalid": invalid, "dropped": dropped}


# =====================================================================
# SEARCH SOURCES  (DuckDuckGo first, Bing as the back-up)
# ---------------------------------------------------------------------
# Bing answers `site:` queries from a normal home connection, but it also
# silently drops the site: filter and returns generic pages instead, which
# is why a platform could end up "Not searched". DuckDuckGo's HTML endpoint
# honours site: far more reliably, so it is tried first and Bing second.
#
# A platform is only reported as "Not searched" when every source refused.
# When a source answers without honouring site:, that is not a refusal and
# not an answer either: the next source is tried, and the platform says
# which source ignored it.
# =====================================================================

# The sources that honour site: are asked first: a site: query is what turns a
# name into a profile URL. Serper answers with plain words only (its free plan
# refuses site: and quoted phrases), so it goes last and gets what is left
# instead of spending the budget before the others are asked.
NAME_SOURCES = ("duckduckgo", "yahoo", "bing", "brave", "mojeek", "yandex",
                "startpage", "serper")
NAME_SOURCE_LABEL = {"serper": "Serper (Google)", "duckduckgo": "DuckDuckGo", "yahoo": "Yahoo",
                     "brave": "Brave", "mojeek": "Mojeek", "bing": "Bing",
                     "yandex": "Yandex", "startpage": "Startpage"}
NAME_SOURCE_DELAY = 1.5                  # seconds between two sources, same platform
NAME_DDG_URL = "https://html.duckduckgo.com/html/"
NAME_DDG_LITE = "https://lite.duckduckgo.com/lite/"
NAME_DDG_ANOMALY = (
    "anomaly-modal", "anomaly_modal", "unusual traffic",
    "our systems have detected", "if this persists, please let us know",
    "challenge-form", "captcha",
)


def name_ddg_blocked(status, body):
    if status in (202, 403, 418, 429):
        return True
    low = body.lower()
    if any(marker in low for marker in NAME_DDG_ANOMALY):
        return True
    return len(body.strip()) < 400


def name_ddg_target(href):
    """DDG links are either direct or wrapped as //duckduckgo.com/l/?uddg=<url>."""
    if not href:
        return ""
    href = html.unescape(href).strip()
    if href.startswith("//"):
        href = "https:" + href
    if "duckduckgo.com/l/" in href:
        try:
            query = urllib.parse.urlsplit(href).query
        except ValueError:
            return ""
        found = urllib.parse.parse_qs(query).get("uddg")
        if not found:
            return ""
        target = urllib.parse.unquote(found[0])
        return target if target.startswith("http") else ""
    return href if href.startswith("http") else ""


def name_ddg_parse(body):
    """Read results out of the HTML endpoint (or the lite one).

    Both endpoints mark a result with an anchor: class="result__a" in the
    HTML page, class="result-link" in the lite page. The snippet follows in
    a result__snippet / result-snippet element.
    """
    items, seen = [], set()

    def add(url, title, snippet=""):
        if not url or url in seen:
            return
        seen.add(url)
        items.append({"title": title, "url": url, "snippet": snippet})

    # the normal case: anchors the page marks as results
    for match in re.finditer(r"<a\b([^>]*)>(.*?)</a>", body, re.S):
        attrs, inner = match.group(1), match.group(2)
        if "result__a" not in attrs and "result-link" not in attrs:
            continue
        href = re.search(r'href="([^"]*)"', attrs)
        tail = body[match.end():match.end() + 4000]
        snippet = ""
        found = re.search(r'class="[^"]*result__?snippet[^"]*"[^>]*>(.*?)</(?:a|div|td)>', tail, re.S)
        if found:
            snippet = name_clean(found.group(1))
        add(name_ddg_target(href.group(1) if href else ""), name_clean(inner), snippet)
    if items:
        return items

    # markup changed: fall back to every external link on the page. The caller
    # keeps only the links that sit on the platform it asked about, so a stray
    # navigation link cannot become a result.
    for match in re.finditer(r"<a\b([^>]*)>(.*?)</a>", body, re.S):
        attrs, inner = match.group(1), match.group(2)
        href = re.search(r'href="([^"]*)"', attrs)
        url = name_ddg_target(href.group(1) if href else "")
        if not url or "duckduckgo.com" in name_host_of(url):
            continue
        add(url, name_clean(inner))
    return items


def name_ddg_search(query, timeout=NAME_REQUEST_TIMEOUT, page=0):
    """One DuckDuckGo query. Raises NameBlocked when it refuses.

    page 0 is the first page; each further page asks for the next 30 results.
    """
    params = {"q": query, "kl": "wt-wt"}
    if page:
        params["s"] = str(30 * page)
        params["dc"] = str(30 * page + 1)
        params["v"] = "l"
        params["o"] = "json"
        params["api"] = "d.js"
    status, final, body = name_http_get(NAME_DDG_URL + "?" + urllib.parse.urlencode(params),
                                        timeout=timeout)
    if not name_ddg_blocked(status, body):
        items = name_ddg_parse(body)
        if items or "no results" in body.lower():
            return items
    time.sleep(1.5)
    status, final, body = name_http_get(
        NAME_DDG_LITE + "?" + urllib.parse.urlencode(params), timeout=timeout)
    if name_ddg_blocked(status, body):
        if status == 202:
            raise NameBlocked("DuckDuckGo answered HTTP 202 with its bot challenge")
        raise NameBlocked("DuckDuckGo answered HTTP %s with a challenge page" % status)
    return name_ddg_parse(body)


NAME_MOJEEK_URL = "https://www.mojeek.com/search?q="
NAME_MOJEK_ANOMALY = ("captcha", "too many requests", "access denied", "forbidden")


def name_mojeek_blocked(status, body):
    if status in (403, 418, 429):
        return True
    low = body.lower()
    if any(marker in low for marker in NAME_MOJEK_ANOMALY):
        return True
    return len(body.strip()) < 400


def name_mojeek_parse(body):
    """Mojeek keeps its results in one list; the anchors in it are the hits."""
    section = body
    block = re.search(r'<ul[^>]+class="[^"]*results-standard[^"]*".*?</ul>', body, re.S)
    if block:
        section = block.group(0)
    items, seen = [], set()
    for match in re.finditer(r"<a\b([^>]*)>(.*?)</a>", section, re.S):
        attrs, inner = match.group(1), match.group(2)
        href = re.search(r'href="([^"]*)"', attrs)
        url = html.unescape(href.group(1)) if href else ""
        if not url.startswith("http") or "mojeek.com" in name_host_of(url):
            continue
        if url in seen:
            continue
        seen.add(url)
        tail = section[match.end():match.end() + 2000]
        snippet = ""
        found = re.search(r'<p[^>]*class="[^"]*s[^"]*"[^>]*>(.*?)</p>', tail, re.S)
        if found:
            snippet = name_clean(found.group(1))
        items.append({"title": name_clean(inner), "url": url, "snippet": snippet})
    return items


def name_mojeek_search(query, timeout=NAME_REQUEST_TIMEOUT, page=0):
    url = NAME_MOJEEK_URL + urllib.parse.quote(query)
    if page:
        url += "&s=" + str(10 * page)
    status, final, body = name_http_get(url, timeout=timeout)
    if name_mojeek_blocked(status, body):
        if status == 403:
            raise NameBlocked("Mojeek answered HTTP 403: it refuses this network")
        raise NameBlocked("Mojeek answered HTTP %s with a block page" % status)
    return name_mojeek_parse(body)


NAME_BRAVE_URL = "https://search.brave.com/search?q="
NAME_BRAVE_ANOMALY = ("captcha", "too many requests", "access denied", "unusual traffic")


def name_brave_blocked(status, body):
    if status in (403, 418, 429):
        return True
    low = body.lower()
    if any(marker in low for marker in NAME_BRAVE_ANOMALY):
        return True
    return len(body.strip()) < 400


def name_brave_parse(body):
    """Brave hides the result link behind /go/v1, but prints the real address in
    a <cite> element: "https://instagram.com › mosalah". Rebuild the URL from that.
    """
    items, seen = [], set()
    for block in re.split(r'<div class="snippet[ "]', body)[1:]:
        cite = re.search(r"<cite[^>]*>(.*?)</cite>", block, re.S)
        if not cite:
            continue
        shown = name_clean(cite.group(1))
        shown = re.sub(r"\s*[›»]\s*", "/", shown).replace(" ", "")
        if not shown.startswith("http") or shown in seen:
            continue
        seen.add(shown)
        title = ""
        found = re.search(r'class="[^"]*title[^"]*"[^>]*>(.*?)</div>', block, re.S)
        if found:
            title = name_clean(found.group(1))
        snippet = ""
        found = re.search(r'class="[^"]*snippet-description[^"]*"[^>]*>(.*?)</div>', block, re.S)
        if found:
            snippet = name_clean(found.group(1))
        items.append({"title": title, "url": shown, "snippet": snippet})
    return items


def name_brave_search(query, timeout=NAME_REQUEST_TIMEOUT, page=0):
    url = NAME_BRAVE_URL + urllib.parse.quote(query)
    if page:
        url += "&offset=" + str(page + 1)
    status, final, body = name_http_get(url, timeout=timeout)
    if name_brave_blocked(status, body):
        if status == 429:
            raise NameBlocked("Brave answered HTTP 429: it is rate-limiting this connection")
        raise NameBlocked("Brave answered HTTP %s with a block page" % status)
    return name_brave_parse(body)


NAME_YAHOO_URL = "https://search.yahoo.com/search?p="
NAME_YAHOO_PAGE_SIZE = 7                 # Yahoo shows 7 results a page and pages by 7
NAME_YAHOO_ANOMALY = ("captcha", "too many requests", "access denied", "unusual traffic",
                      "before you continue", "temporarily unavailable")


def name_yahoo_blocked(status, body):
    if status in (403, 418, 429, 500, 502, 503):
        return True
    low = body.lower()
    if any(marker in low for marker in NAME_YAHOO_ANOMALY):
        return True
    return len(body.strip()) < 400


def name_yahoo_target(href):
    """Yahoo links are direct now, but older pages wrap them as /RU=<url>/RK=."""
    href = html.unescape(href or "").strip()
    if href.startswith("//"):
        href = "https:" + href
    if "r.search.yahoo.com" in href or "/RU=" in href:
        found = re.search(r"/RU=([^/]+)/", href)
        if not found:
            return ""
        target = urllib.parse.unquote(found.group(1))
        return target if target.startswith("http") else ""
    return href if href.startswith("http") else ""


def name_yahoo_parse(body):
    """Read results out of a Yahoo answer.

    Each result is a <div class="dd ... algo ..."> block whose first anchor
    (inside <div class="compTitle">) carries the real address, with the
    title in the block's <h3> and the snippet in <div class="compText">.
    """
    items, seen = [], set()
    for block in re.split(r'<div class="dd [^"]*algo', body)[1:]:
        anchor = re.search(r'class="compTitle[^"]*"[^>]*>\s*<a\b[^>]*href="([^"]+)"', block)
        if not anchor:
            anchor = re.search(r"<a\b[^>]*href=\"([^\"]+)\"", block)
        url = name_yahoo_target(anchor.group(1)) if anchor else ""
        if not url or name_host_of(url).endswith("yahoo.com"):
            continue
        title = ""
        heading = re.search(r"<h3[^>]*>(.*?)</h3>", block, re.S)
        if heading:
            title = name_clean(heading.group(1))
        snippet = ""
        para = re.search(r'<div class="compText[^"]*"[^>]*>\s*<p[^>]*>(.*?)</p>', block, re.S)
        if not para:
            para = re.search(r"<p[^>]*>(.*?)</p>", block, re.S)
        if para:
            snippet = name_clean(para.group(1))
        if url in seen:
            continue
        seen.add(url)
        items.append({"title": title, "url": url, "snippet": snippet})
    return items


# The main Yahoo host answers some networks with an empty HTTP 500 while the
# regional hosts answer the same query with real results, so every query tries
# them in turn and the host that works is remembered for the rest of the run.
NAME_YAHOO_HOSTS = ("search.yahoo.com", "sg.search.yahoo.com", "de.search.yahoo.com",
                    "fr.search.yahoo.com", "it.search.yahoo.com", "es.search.yahoo.com",
                    "ca.search.yahoo.com", "au.search.yahoo.com")
_name_yahoo_host = [None]


def name_yahoo_fetch(url, timeout):
    """Yahoo answers the same URL with HTTP 200 to a browser-shaped request and
    with an empty HTTP 500 ("INKApi Error") to a bare one, so the request is
    made with the full browser header set instead of the plain one.
    """
    proxy = _name_proxy_current or NAME_PROXY
    response = requests.get(url, headers=NAME_BROWSER_HEADERS, timeout=timeout,
                            allow_redirects=True,
                            proxies=({"http": proxy, "https": proxy} if proxy else None))
    return response.status_code, response.url, response.text


def name_yahoo_search(query, timeout=NAME_REQUEST_TIMEOUT, page=0):
    """One Yahoo query, on the first host that answers it. Raises NameBlocked."""
    hosts = list(NAME_YAHOO_HOSTS)
    if _name_yahoo_host[0] in hosts:
        hosts.remove(_name_yahoo_host[0])
        hosts.insert(0, _name_yahoo_host[0])
    reason = "no Yahoo host answered"
    for host in hosts:
        url = "https://%s/search?p=%s" % (host, urllib.parse.quote(query))
        if page:
            url += "&b=" + str(1 + NAME_YAHOO_PAGE_SIZE * page)      # Yahoo's own step is 7
        try:
            status, final, body = name_yahoo_fetch(url, timeout)
        except Exception as exc:
            reason = "%s: %s" % (host, type(exc).__name__)
            continue
        if name_yahoo_blocked(status, body):
            reason = "%s answered HTTP %s%s" % (
                host, status, " with an empty body" if not body.strip() else " with a block page")
            continue
        items = name_yahoo_parse(body)
        if items:
            _name_yahoo_host[0] = host
            return items
        reason = "%s answered, but the page carried no results" % host
    raise NameBlocked(reason)


NAME_YANDEX_URL = "https://yandex.com/search/?text="
NAME_YANDEX_ANOMALY = ("captcha", "are you a robot", "confirm you are not a robot",
                       "unusual traffic", "access denied", "showcaptcha")
NAME_STARTPAGE_URL = "https://www.startpage.com/sp/search?query="
NAME_STARTPAGE_ANOMALY = ("captcha", "making sure you're not a bot", "anubis",
                          "too many requests", "access denied")


def name_loose_blocked(status, body, markers):
    """A refusal page from an engine whose layout changes: be generous."""
    if status in (403, 418, 429):
        return True
    low = body.lower()
    if any(marker in low for marker in markers):
        return True
    return len(body.strip()) < 400


def name_loose_parse(body, block_hints):
    """Results from an engine whose markup we do not want to depend on.

    The blocks are found by class hints, then every external anchor inside a
    block becomes a candidate. The caller keeps only the links that sit on the
    platform it asked about and carry the searched name, so a stray navigation
    link cannot become a result.
    """
    items, seen = [], set()
    blocks = []
    for hint in block_hints:
        blocks.extend(re.split(r'<(?:li|div|article)\b[^>]*class="[^"]*%s[^"]*"' % hint, body)[1:])
    for block in blocks:
        anchor = re.search(r'<a\b[^>]*href="([^"]+)"', block)
        if not anchor:
            continue
        url = html.unescape(anchor.group(1))
        if url.startswith("//"):
            url = "https:" + url
        if "clck.yandex" in url or "/clck/" in url:
            found = re.search(r"[?&]url=([^&]+)", url)
            url = urllib.parse.unquote(found.group(1)) if found else ""
        if not url.startswith("http"):
            continue
        host = name_host_of(url)
        if not host or "yandex." in host or "startpage." in host or "searx" in host:
            continue
        if url in seen:
            continue
        seen.add(url)
        title = ""
        heading = re.search(r"<h[23][^>]*>(.*?)</h[23]>", block, re.S)
        if heading:
            title = name_clean(heading.group(1))
        items.append({"title": title, "url": url, "snippet": ""})
    return items


def name_yandex_search(query, timeout=NAME_REQUEST_TIMEOUT, page=0):
    url = NAME_YANDEX_URL + urllib.parse.quote(query)
    if page:
        url += "&p=" + str(page)
    status, final, body = name_http_get(url, timeout=timeout)
    if name_loose_blocked(status, body, NAME_YANDEX_ANOMALY):
        raise NameBlocked("Yandex answered HTTP %s with a block page" % status)
    items = name_loose_parse(body, ("serp-item", "OrganicTitle", "organic"))
    if not items:
        raise NameBlocked("Yandex answered with a JavaScript-only page: no results in the HTML")
    return items


SERPER_URL = "https://google.serper.dev/search"
SERPER_KEY_FILE = Path(__file__).resolve().parent / "serper.key"


def name_serper_key():
    """The Serper key: environment first, then serper.key beside the app, then
    ~/.zeroxslam/serper.key. A key is never written into the report or the log."""
    key = (os.environ.get("SERPER_API_KEY") or "").strip()
    if key:
        return key
    for path in (SERPER_KEY_FILE, Path.home() / ".zeroxslam" / "serper.key"):
        try:
            text = path.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if text:
            return text.splitlines()[0].strip()
    return ""


SERPER_SITE_RE = re.compile(r"\bsite:\s*([\w.-]+)", re.I)
SERPER_OPERATOR_RE = re.compile(r"\b(?:inurl|intitle|allintext|allintitle|intext|filetype):\s*", re.I)


def name_serper_query(query):
    """Free Serper accounts reject several Google operators - site: answers
    "Query pattern not allowed for free accounts", and quoted phrases are
    refused the same way. The plain words do the same job here: Google still
    puts that site's pages on top, and the caller keeps only links that sit on
    the platform it asked about, so nothing off-site can leak into a result."""
    def swap(match):
        host = match.group(1).lower()
        word = host.split(".")[0]
        if word in ("www", "m", "web"):
            parts = host.split(".")
            word = parts[-2] if len(parts) > 1 else host
        return word
    query = SERPER_SITE_RE.sub(swap, query)
    query = SERPER_OPERATOR_RE.sub("", query)
    query = query.replace('"', " ").replace("'", " ")
    return " ".join(query.split())


def name_serper_search(query, timeout=NAME_REQUEST_TIMEOUT, page=0):
    """Google results through the Serper API. One query is one credit; the free
    account starts with 2,500 of them. This is the source that answers when the
    scraped engines refuse, so it is asked first."""
    key = name_serper_key()
    if not key:
        raise NameBlocked("Serper: مفيش مفتاح API (SERPER_API_KEY أو serper.key)")
    payload = {"q": name_serper_query(query), "num": 20}
    if page:
        payload["page"] = page + 1
    try:
        response = requests.post(
            SERPER_URL, data=json.dumps(payload),
            headers={"X-API-KEY": key, "Content-Type": "application/json"},
            timeout=timeout)
    except requests.RequestException as exc:
        raise NameBlocked("Serper: الشبكة رفضت الطلب (%s)" % type(exc).__name__)
    if response.status_code == 403:
        raise NameBlocked("Serper: المفتاح مرفوض (HTTP 403)")
    if response.status_code == 429:
        raise NameBlocked("Serper: الكوتة خلصت (HTTP 429)")
    if response.status_code >= 400:
        raise NameBlocked("Serper answered HTTP %s" % response.status_code)
    try:
        data = response.json()
    except ValueError:
        raise NameBlocked("Serper answered with something that is not JSON")
    items = []
    for hit in data.get("organic") or []:
        url = (hit.get("link") or "").strip()
        if not url.startswith("http"):
            continue
        items.append({"title": hit.get("title") or "", "url": url,
                      "snippet": hit.get("snippet") or ""})
    return items


def name_startpage_search(query, timeout=NAME_REQUEST_TIMEOUT, page=0):
    url = NAME_STARTPAGE_URL + urllib.parse.quote(query)
    if page:
        url += "&page=" + str(page + 1)
    status, final, body = name_http_get(url, timeout=timeout)
    if name_loose_blocked(status, body, NAME_STARTPAGE_ANOMALY):
        if "anubis" in body.lower():
            raise NameBlocked("Startpage answered with its JavaScript bot check (Anubis)")
        raise NameBlocked("Startpage answered HTTP %s with a block page" % status)
    items = name_loose_parse(body, ("w-gl__result", "result", "search-result"))
    if not items:
        raise NameBlocked("Startpage answered, but the page carried no results")
    return items


def name_ask_source(source, platform, name, query=None, page=0, proxy=None, stop=None):
    """Ask one source one query until it answers or its budget is spent.

    An engine that refuses once often answers a moment later, and a source set
    that changes between two runs of the same name is what makes the count
    change with it. Only a spent budget counts as a refusal.

    Returns (items, refusal, tries); items is None when the budget was spent.
    """
    refusal, tries = None, 0
    for attempt in range(NAME_SOURCE_RETRY):
        if attempt:
            time.sleep(NAME_SOURCE_RETRY_WAIT * attempt)
            if stop is not None and stop():
                return None, refusal, tries
        tries += 1
        try:
            return name_source_search(source, platform, name, query=query,
                                      page=page, proxy=proxy), None, tries
        except NameBlocked as exc:
            refusal = exc
        except Exception as exc:
            refusal = exc
    return None, refusal, tries


def name_source_search(source, platform, name, query=None, page=0, proxy=None):
    """Run one query on one source. Raises NameBlocked on a refusal.

    `proxy` is the pool proxy this one query goes through; None keeps the
    request on the direct connection (or on the single proxy from Settings).
    """
    global _name_proxy_current
    _name_proxy_current = proxy
    if query is None:
        query = name_query_for(platform, name)
    if source == "serper":
        return name_serper_search(query, page=page)
    if source == "duckduckgo":
        return name_ddg_search(query, page=page)
    if source == "yahoo":
        return name_yahoo_search(query, page=page)
    if source == "brave":
        return name_brave_search(query, page=page)
    if source == "mojeek":
        return name_mojeek_search(query, page=page)
    if source == "yandex":
        return name_yandex_search(query, page=page)
    if source == "startpage":
        return name_startpage_search(query, page=page)
    return name_bing_search(query, page=page)


# ---- spellings and query shapes worth asking for ---------------------
# One quoted query is not enough: people write their name differently on
# each platform, and Arabic names have a Latin spelling of their own. Every
# spelling is tried, and every hit that resolves is kept.
NAME_PLATFORM_WORD = {"instagram": "instagram", "facebook": "facebook",
                      "snapchat": "snapchat", "x": "twitter"}
AR_LATIN_REVERSE = {}
for _ar, _forms in AR_NAMES.items():
    for _form in _forms:
        AR_LATIN_REVERSE.setdefault(_form, _ar)


def name_arabic_spelling(display_name):
    """'Mohamed Kamal' -> 'محمد كمال' when every word is a name we know."""
    tokens = [t for t in re.split(r"\s+", name_fold(display_name)) if t]
    out = []
    for token in tokens:
        if token.isdigit():
            out.append(token)          # a number is written the same in both scripts
            continue
        arabic = AR_LATIN_REVERSE.get(token)
        if not arabic:
            return ""
        out.append(arabic)
    return " ".join(out)


def name_query_names(display_name):
    """The spellings of this name worth searching for, most likely first.

    One spelling is not enough: the accented and unaccented forms of a Latin
    name are different strings to a search engine, and an Arabic name has a
    Latin spelling of its own that its owners actually use.
    """
    out = []

    def add(value):
        value = " ".join((value or "").split())
        if value and value.lower() not in [o.lower() for o in out]:
            out.append(value)

    raw = (display_name or "").strip()
    add(raw)
    if not name_has_arabic(raw):
        # the same name without its accents: "Ellie Mîna" -> "Ellie Mina"
        add("".join(ch for ch in unicodedata.normalize("NFKD", raw)
                    if not unicodedata.combining(ch)))

    if name_has_arabic(raw):
        # every word is kept, in order: an Arabic word gets its Latin spellings
        # and a Latin word or a number stays exactly as it was typed, so
        # "اياد 700" also searches "eyad 700" and not "eyad"
        tokens = [t for t in re.split(r"\s+", name_fold(raw)) if t]
        latin_tokens = []
        for token in tokens:
            if name_has_arabic(token):
                forms_token = name_latin_forms(token)
                latin_tokens.append(forms_token or [token])
            else:
                latin_tokens.append([token])
        words = [w for w in re.split(r"[^\u0600-\u06FF]+", name_fold(raw)) if w]
        forms = [name_latin_forms(w) for w in words]
        if all(latin_tokens):
            primary = [options[0] for options in latin_tokens]
            add(" ".join(primary))
            for index, options in enumerate(latin_tokens):
                for option in options[1:]:
                    alternate = list(primary)
                    alternate[index] = option
                    add(" ".join(alternate))
        if forms and all(forms):
            primary = [f[0] for f in forms]
            # the other ways people write the same name in Latin letters
            for index, options in enumerate(forms):
                for option in options[1:]:
                    alternate = list(primary)
                    alternate[index] = option
                    add(" ".join(alternate))
        stripped = " ".join(w[2:] if w.startswith("\u0627\u0644") and len(w) > 3 else w
                            for w in raw.split())
        add(stripped)
    else:
        add(name_arabic_spelling(raw))
    return out[:5]


def name_query_shapes(platform, spelling):
    """The query shapes tried for one spelling on one platform, most useful first.

    Each shape asks the engine a different question about the same name, and
    they do not return the same accounts: the quoted form finds the name in a
    page, intitle: finds it in the profile's title, and inurl: finds the handle
    itself. Every shape is asked before the platform is called done.
    """
    site = NAME_PLATFORMS[platform]["site"]
    word = NAME_PLATFORM_WORD.get(platform, platform)
    clean = spelling.replace('"', " ").strip()
    words = [w for w in clean.split() if w]
    out = []

    def add(query):
        if query not in out:
            out.append(query)

    plain = "".join(ch for ch in unicodedata.normalize("NFKD", clean)
                    if not unicodedata.combining(ch))
    handleish = re.sub(r"[^A-Za-z0-9]", "", plain)

    add('site:%s "%s"' % (site, clean))                    # the name, quoted
    add('site:%s %s' % (site, clean))                      # the name, as typed
    if platform == "facebook":
        # Facebook writes a profile URL in four shapes, and a plain
        # site:facebook.com search returns mostly posts and groups instead of
        # profiles. Each shape below asks for one of the profile forms by name:
        #   /people/Name/123456          the modern profile URL
        #   /profile.php?id=123456       the older profile URL
        #   /public/Name                 Facebook's own name directory
        add('site:facebook.com/people "%s"' % clean)
        add('site:facebook.com inurl:people "%s"' % clean)
        add('site:facebook.com inurl:profile.php "%s"' % clean)
        add('site:facebook.com/public "%s"' % clean)
        add('site:facebook.com "%s" profile' % clean)
        if len(words) >= 2:
            add('site:facebook.com/people "%s"' % " ".join(reversed(words)))
            add('site:facebook.com/public "%s"' % "-".join(words))
    if len(words) >= 3:
        # the middle name is often the part a profile actually shows
        add('site:%s "%s"' % (site, " ".join(words[:2])))              # first middle
        add('site:%s "%s"' % (site, " ".join(words[-2:])))             # middle last
        add('site:%s "%s"' % (site, " ".join(words[1:])))              # middle last, all
    if len(words) >= 2:
        add('site:%s "%s"' % (site, " ".join(reversed(words))))     # "last first"
        add('site:%s "%s" "%s"' % (site, words[0], " ".join(words[1:])))
        add('site:%s intitle:"%s"' % (site, plain))         # name in the page title
        if handleish:
            add('site:%s inurl:%s' % (site, handleish))     # name inside the handle
    add('site:%s "%s" %s' % (site, clean, word))            # the name plus the platform word
    if len(words) >= 2:
        # the same name written the way handles are written: a.hassan, a_hassan,
        # ahassan - each quoted, so the engine still looks for the name itself
        low = [w.lower() for w in plain.split()]
        for joiner in (".", "_", ""):
            add('site:%s "%s"' % (site, joiner.join(low)))
            add('site:%s "%s"' % (site, joiner.join(reversed(low))))
        # the surname on its own, and the initial-plus-surname form: these find
        # pages that carry the full name but index only part of it. The name
        # filter still has to see every word on the page, so nothing is let in
        # that does not carry the whole name.
        add('site:%s "%s"' % (site, words[-1]))
        add('site:%s "%s %s"' % (site, words[0][0], words[-1]))
    return out


# =====================================================================
# DIRECT PROFILE CHECK  (no search engine, the platform's own page)
# ---------------------------------------------------------------------
# Snapchat and X answer a plain request with the profile page, and their
# missing-profile page is a 404 with a readable og:title, so both can be
# judged on content. Instagram and Facebook answer every handle with a
# login wall, so a 200 from them proves nothing: those two report
# "cannot check directly" instead of guessing.
# =====================================================================

# A plain "User-Agent" is enough for Snapchat and X. Facebook answers a bare
# request with its login page even for a public Page, and serves the real page
# once the request looks like a browser navigation, so the direct check sends
# the full set.
NAME_BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,"
              "image/avif,image/webp,image/apng,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "sec-ch-ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Windows"',
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "Upgrade-Insecure-Requests": "1",
}

NAME_DIRECT = {
    # Instagram: Sherlock's own rule. Instagram itself answers every handle with a
    # login page, but imginn.com (its public mirror) answers 200 for a profile and
    # 410 for a missing one, and prints the display name in the title.
    "instagram": {"url": "https://imginn.com/{}/", "mode": "imginn"},
    # Facebook: a public page or profile answers with its own og:title; a missing
    # handle answers with the generic shell (no og:title, title "Facebook").
    "facebook": {"url": "https://www.facebook.com/{}", "mode": "facebook"},
    "snapchat": {"url": "https://www.snapchat.com/add/{}", "mode": "og"},
    "x": {"url": "https://x.com/{}", "mode": "og"},
}


# =====================================================================
# ARCHIVE ROUTE  (ask the Wayback Machine whether this profile URL was
# ever captured, then read the name out of the captured copy)
# ---------------------------------------------------------------------
# Instagram and Facebook answer a blocked line with a login wall, so neither
# can be read live from here. archive.org keeps copies of both, and a
# captured copy still carries the profile's own og:title and follower line.
#
# What a hit proves is narrower than a live check, and the row says so: the
# URL was crawled on that date and the profile rendered a name then. It does
# not prove the account exists today. A miss proves nothing at all - most
# real profiles were never archived - so "none" is never reported as
# "not found".
#
# archive.org refuses bursts (about fifty requests in two minutes got this
# box cut off for a minute), so requests are spaced, capped per run and
# backed off on failure.
# =====================================================================

NAME_ARCHIVE = {
    "instagram": "instagram.com/{}",
    "facebook": "facebook.com/{}",
}
NAME_ARCHIVE_CDX = ("https://web.archive.org/cdx/search/cdx?url=%s&output=json"
                    "&limit=-3&filter=statuscode:200&collapse=timestamp:6")
NAME_ARCHIVE_GAP = 2.5          # seconds between archive.org requests
NAME_ARCHIVE_BACKOFF = 45.0     # after a refusal or a network error
NAME_ARCHIVE_MAX = 2            # handles per platform per run
_name_archive_lock = threading.Lock()
_name_archive_next = [0.0]


def _name_archive_slot():
    """Space archive.org requests out; one at a time."""
    with _name_archive_lock:
        wait = _name_archive_next[0] - time.time()
        if wait > 0:
            time.sleep(min(wait, NAME_ARCHIVE_GAP))
        _name_archive_next[0] = time.time() + NAME_ARCHIVE_GAP


def _name_archive_backoff(seconds=NAME_ARCHIVE_BACKOFF):
    with _name_archive_lock:
        _name_archive_next[0] = max(_name_archive_next[0], time.time() + seconds)


def _name_archive_get(url, timeout):
    _name_archive_slot()
    return requests.get(url, headers=NAME_BROWSER_HEADERS, timeout=timeout,
                        allow_redirects=True,
                        proxies=({"http": NAME_PROXY, "https": NAME_PROXY}
                                 if NAME_PROXY else None))


def _name_archive_error_page(shown):
    """A capture that is really a rate-limit or block page, not a profile."""
    low = (shown or "").lower()
    if re.search(r"\b(4\d\d|5\d\d)\b", low):
        return True
    return any(marker in low for marker in (
        "too many requests", "forbidden", "not found", "service unavailable",
        "bad gateway", "attention required", "just a moment", "access denied",
        "log in", "login", "sign up", "error"))


# =====================================================================
# LIVE INSTAGRAM MIRROR  (dumpor.io)
# ---------------------------------------------------------------------
# Instagram answers a blocked line with a login page, and imginn (the route
# Sherlock uses) now refuses this line with a 403. dumpor.io serves a public
# profile page with the account's own name, bio and follower counts, and it
# answers from a blocked line. It is a live read, not a snapshot.
#
# It is not complete: famous and ordinary accounts both come back fine, but
# some real accounts (bbcnews, for one) return the empty shell, so a miss
# proves nothing. A miss falls through to the archive and then to imginn,
# and is never reported as "not found".
# =====================================================================

NAME_DUMPOR = "https://dumpor.io/v/{}"


def name_dumpor_profile(handle, timeout=NAME_VERIFY_TIMEOUT):
    """Read one Instagram profile through the dumpor mirror.

    Returns {state: found|none|unknown, name, followers, url, detail}.
    """
    url = NAME_DUMPOR.format(handle)
    try:
        response = requests.get(url, headers=NAME_BROWSER_HEADERS, timeout=timeout,
                                allow_redirects=True,
                                proxies=({"http": NAME_PROXY, "https": NAME_PROXY}
                                         if NAME_PROXY else None))
    except Exception as exc:
        return {"state": "unknown", "detail": "first live route: %s" % type(exc).__name__}
    if response.status_code != 200:
        return {"state": "unknown",
                "detail": "first live route answered HTTP %d" % response.status_code}
    body = response.text

    shown = re.search(r'<p class="font-medium[^"]*">(.*?)</p>', body, re.S)
    name = name_clean(shown.group(1)) if shown else ""
    who = re.search(r"<h1[^>]*>(.*?)</h1>", body, re.S)
    shown_handle = name_clean(who.group(1)) if who else ""
    followers = ""
    for stat_label, stat_value in re.findall(
            r"<dt[^>]*>(.*?)</dt>\s*<dd[^>]*>(.*?)</dd>", body, re.S):
        if "follower" in name_clean(stat_label).lower():
            followers = name_clean(stat_value)
            break
    if not name and not shown_handle:
        return {"state": "none", "detail": "no profile data on the first live route"}
    return {"state": "found", "name": name or handle, "followers": followers,
            "url": "https://www.instagram.com/%s/" % handle,
            "detail": "%s%s" % (name or shown_handle,
                                (", %s followers" % followers) if followers else "")}


# =====================================================================
# LIVE FACEBOOK PAGE  (the public page plugin)
# ---------------------------------------------------------------------
# facebook.com answers a blocked line with the logged-out shell for every
# handle, real or not. The page plugin that sites embed (plugins/page.php)
# renders the page server-side without a login, and its payload carries the
# page's own name ("pageName":"BBC News"). A handle that does not exist
# returns a small shell with no pageName at all.
#
# Not complete: some pages come back without the name (cristiano did), so a
# miss falls through to the archive and is never reported as "not found".
# =====================================================================

NAME_FB_PLUGIN = ("https://www.facebook.com/plugins/page.php"
                  "?href=https%3A%2F%2Fwww.facebook.com%2F{}"
                  "&tabs=timeline&width=340&height=130")


def name_facebook_plugin(handle, timeout=NAME_VERIFY_TIMEOUT):
    """Read one Facebook page through the public page plugin.

    Returns {state: found|none|unknown, name, url, detail}.
    """
    url = NAME_FB_PLUGIN.format(handle)
    try:
        response = requests.get(url, headers=NAME_BROWSER_HEADERS, timeout=timeout,
                                allow_redirects=True,
                                proxies=({"http": NAME_PROXY, "https": NAME_PROXY}
                                         if NAME_PROXY else None))
    except Exception as exc:
        return {"state": "unknown", "detail": "facebook plugin: %s" % type(exc).__name__}
    if response.status_code != 200:
        return {"state": "unknown",
                "detail": "facebook plugin answered HTTP %d" % response.status_code}
    body = response.text
    shown = re.search(r'"pageName":"((?:[^"\\]|\\.)+)"', body)
    if not shown:
        return {"state": "none", "detail": "the plugin returned no page name"}
    name = shown.group(1).encode().decode("unicode_escape", "ignore").strip()
    name = html.unescape(name)
    if not name or name.lower() in ("facebook", "log into facebook"):
        return {"state": "none", "detail": "the plugin returned no page name"}
    return {"state": "found", "name": name,
            "url": "https://www.facebook.com/%s" % handle,
            "detail": name}


# =====================================================================
# FACEBOOK'S OWN NAME DIRECTORY  (facebook.com/public/First-Last)
# ---------------------------------------------------------------------
# facebook.com/public/<First-Last> is Facebook's own list of accounts that
# carry that name. It answers a plain browser request with no login, and it
# prints each account's own display name next to its handle, so the name
# filter can judge the list instead of guessing from a handle.
#
# This is the only route that finds accounts whose handle has nothing to do
# with their name - david.miller.820309, ellie.mina.92 - which is most real
# people. Guessing handles from a name cannot find those, and that is why a
# Facebook name search used to come back with one row: it was reading guessed
# handles, not Facebook's own list.
#
# What a listing proves: Facebook lists the account under that name. Each
# listing is then read on its own page; when the page shows its name the row
# says the page was read, and when the page answers with the login wall the
# row says the name came from Facebook's directory only.
# =====================================================================

NAME_FB_PUBLIC = "https://www.facebook.com/public/{}"
NAME_FB_SKIP_TEXT = {
    "see photos", "see more", "add friend", "follow", "following", "message",
    "view profile", "log in", "login", "like", "photos", "video", "about",
    "forgot account?", "not now", "sign up", "facebook lite", "activity log",
    "create page", "create ad", "privacy policy", "cookies", "careers", "help",
}
# links the directory page carries around its listings; none of them is a person
NAME_FB_SKIP_PATH = {
    "reg", "lite", "allactivity", "recover", "privacy", "ad_campaign", "pages",
    "careers", "policies", "help", "legal", "settings", "watch", "marketplace",
    "friends", "photos", "videos", "reels", "stories", "groups", "events",
    "notifications", "messages", "bookmarks", "fundraisers", "gaming", "ads",
    "business", "hashtag", "notes", "media", "video.php", "plugins", "dialog",
    "home.php", "search", "public", "people", "profile.php", "sharer",
}
NAME_FB_GENERIC_NAME = {"", "facebook", "log into facebook", "log in or sign up to view",
                        "log into facebook | facebook", "meta"}
NAME_FB_ANCHOR = re.compile(
    r'<a[^>]+href="(?:https?://(?:www\.|m\.|mbasic\.)?facebook\.com)?'
    r'(/[^"#?]{2,90})(?:\?[^"]*)?"[^>]*>(.{0,240}?)</a>', re.S)


def name_fb_directory_slugs(display_name):
    """'Ellie M\u00eena' -> ['Ellie-Mina', 'Mina-Ellie'].

    Facebook's directory is keyed by the name written with hyphens. Both word
    orders are asked, because an account may show its name either way round.
    """
    words = [w for w in re.split(r"[^0-9A-Za-z\u0600-\u06FF]+", name_fold(display_name)) if w]
    if not words:
        return []
    if len(words) == 1:
        return [words[0]]
    first_last = "-".join([words[0], words[-1]])
    last_first = "-".join([words[-1], words[0]])
    out = [first_last]
    if last_first.lower() != first_last.lower():
        out.append(last_first)
    return out


def name_fb_public_people(body, reserved=()):
    """The (handle, display name) pairs on one facebook.com/public page."""
    people, seen = [], set()
    for path, text in NAME_FB_ANCHOR.findall(body or ""):
        handle = urllib.parse.unquote(path.strip("/"))
        if not handle or "/" in handle:
            continue
        if handle.lower() in reserved or handle.lower() in NAME_FB_SKIP_PATH:
            continue
        shown = html.unescape(re.sub(r"<[^>]+>", " ", text))
        shown = re.sub(r"\s+", " ", shown).strip()
        if shown.lower() in NAME_FB_SKIP_TEXT:
            continue
        if not NAME_HANDLE_RE.match(handle):
            continue
        key = handle.lower()
        if key in seen:
            continue
        seen.add(key)
        people.append((handle, shown))
    return people


def name_fb_page(handle, timeout=NAME_VERIFY_TIMEOUT):
    """Read one facebook.com page and report what the page itself shows.

    Returns {state: found|wall|missing|unknown, name, url, detail}. "wall" is
    not a failure: it says Facebook answered with the login page, which is
    what it does for most handles whether the account exists or not.
    """
    url = "https://www.facebook.com/%s" % handle
    try:
        response = requests.get(url, headers=NAME_BROWSER_HEADERS, timeout=timeout,
                                allow_redirects=True,
                                proxies=(({"http": NAME_PROXY, "https": NAME_PROXY})
                                         if NAME_PROXY else None))
    except Exception as exc:
        return {"state": "unknown", "url": url, "detail": type(exc).__name__}
    landed = (response.url or "").lower()
    if "/login" in landed or "login.php" in landed:
        return {"state": "wall", "url": url, "detail": "the page answers with a login wall"}
    if response.status_code in (404, 410):
        return {"state": "missing", "url": url, "detail": "HTTP %d" % response.status_code}
    shown = name_og_title(response.text)
    if shown and shown.strip().lower() not in NAME_FB_GENERIC_NAME:
        # the landing URL is the account's own handle, so two spellings of the
        # same account come back to one row
        segs = [s for s in urllib.parse.urlsplit(response.url).path.split("/") if s]
        canonical = urllib.parse.unquote(segs[0]) if segs and segs[0] not in (
            "people", "profile.php") else handle
        return {"state": "found", "name": shown.strip(),
                "url": "https://www.facebook.com/%s" % canonical,
                "canonical": canonical, "detail": shown.strip()[:60]}
    return {"state": "unknown", "url": url, "detail": "the page shows no profile name"}


def name_fb_check_row(searched, row, timeout=NAME_VERIFY_TIMEOUT):
    """Check one Facebook row by reading its own page.

    The link-check used for other platforms sends a plain request, and
    facebook.com answers a plain request with HTTP 400 - so a real page would
    be marked unchecked. This reads the page the way a browser does and lets
    the page's own name decide the row.

    Returns {check, drop, name, canonical, detail}.
    """
    page = name_fb_page(row.get("handle") or "", timeout=timeout)
    state = page.get("state")
    if state == "found":
        shared = name_display_matches(searched, page.get("name"), row.get("handle") or "")
        if shared is False:
            # the page exists but calls itself something else: not this person
            return {"check": "dead (page names another person)", "drop": True,
                    "detail": page.get("detail") or ""}
        return {"check": "OK", "drop": False, "name": page.get("name"),
                "canonical": page.get("canonical"),
                "detail": page.get("detail") or ""}
    if state == "missing":
        return {"check": "dead (HTTP 404)", "drop": True,
                "detail": page.get("detail") or ""}
    if state == "wall":
        # Facebook answers most handles with the login page whether the account
        # exists or not, so this is neither proof nor disproof
        return {"check": "reachable (login wall)", "drop": False,
                "detail": page.get("detail") or ""}
    return {"check": "unchecked (%s)" % (page.get("detail") or "no answer"),
            "drop": False, "detail": page.get("detail") or ""}


# =====================================================================
# INSTAGRAM'S OWN PROFILE PAGE  (read the way a browser preview does)
# ---------------------------------------------------------------------
# A plain request to instagram.com/<handle>/ gets the logged-out shell with
# no profile name in it, so the link check could only say "reachable".
# Instagram still serves the full profile page with its og:title to a link
# preview crawler, and that title is the account's own name:
#   "NASA (@nasa) • Instagram photos and videos"
# A handle that does not exist answers with the plain shell and no og:title,
# so the page itself separates a real account from a guess.
#
# Instagram has no public name directory to match Facebook's: the old
# /web/search/topsearch/ endpoint now answers 404 with the logged-out page,
# and /api/v1/users/web_profile_info/ answers 429 without a session. So a name
# search on Instagram still needs an engine to name candidates; this route is
# what then confirms them without a mirror and reads their real name.
# =====================================================================

NAME_CRAWLER_HEADERS = {
    "User-Agent": "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
    "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}
NAME_IG_GENERIC_NAME = {"", "instagram", "log in", "login", "instagram photos and videos"}


def name_ig_page(handle, timeout=NAME_VERIFY_TIMEOUT):
    """Read one Instagram profile page and return the account's own name.

    Returns {state: found|missing|unknown|rate, name, handle, url, detail}.
    "rate" means Instagram answered with a rate limit; the caller should stop
    asking rather than hammer it.
    """
    handle = (handle or "").strip().lstrip("@")
    if not handle:
        return {"state": "unknown", "detail": "no handle", "url": ""}
    url = "https://www.instagram.com/%s/" % handle
    try:
        response = requests.get(url, headers=NAME_CRAWLER_HEADERS, timeout=timeout,
                                allow_redirects=True,
                                proxies=(({"http": NAME_PROXY, "https": NAME_PROXY})
                                         if NAME_PROXY else None))
    except Exception as exc:
        return {"state": "unknown", "url": url, "detail": type(exc).__name__}
    if response.status_code == 429:
        return {"state": "rate", "url": url, "detail": "Instagram rate limited the page read"}
    if response.status_code in (404, 410):
        return {"state": "missing", "url": url, "detail": "HTTP %d" % response.status_code}
    shown = name_og_title(response.text)
    low = (shown or "").lower()
    if not shown or low in NAME_IG_GENERIC_NAME or "log in" in low:
        # Instagram answers a handle that does not exist with the same shell it
        # answers a plain request, and that shell carries no name
        if response.status_code == 200:
            # a real account answers with its name; a handle that does not exist
            # answers with the same empty shell a plain request gets. It is not
            # proof of absence either way, so it is reported as "nameless"
            return {"state": "nameless", "url": url,
                    "detail": "the page carries no profile name"}
        return {"state": "unknown", "url": url, "detail": "HTTP %d" % response.status_code}
    shown = re.sub(r"\s*[•|]\s*Instagram.*$", "", shown).strip()
    real_handle = ""
    in_title = re.search(r"\(@([A-Za-z0-9._]+)\)", shown)
    if in_title:
        real_handle = in_title.group(1)
        shown = shown[:in_title.start()].strip()
    if not shown:
        return {"state": "unknown", "url": url, "detail": "no name before the handle"}
    return {"state": "found", "name": shown, "handle": real_handle or handle,
            "url": url, "detail": shown[:60]}


def name_facebook_public(display_name, limit=NAME_DIRECT_MAX, timeout=NAME_VERIFY_TIMEOUT):
    """Read Facebook's own name directory for this name.

    Returns {state: found|none|unknown, people: [...], tried: [...], detail}.
    Each person is {handle, name, url, match, read, detail}: match is True when
    the account's own name carries the searched name, None when the name could
    not be read, and False when it does not (those are dropped by the caller).
    """
    slugs = name_fb_directory_slugs(display_name)
    if not slugs:
        return {"state": "unknown", "people": [], "tried": [],
                "detail": "the name has no letters to look up"}
    reserved = NAME_PLATFORMS["facebook"]["reserved"]
    people, seen, tried, answered, notes = [], set(), [], 0, []
    for slug in slugs:
        url = NAME_FB_PUBLIC.format(urllib.parse.quote(slug))
        tried.append(slug)
        try:
            response = requests.get(url, headers=NAME_BROWSER_HEADERS, timeout=timeout,
                                    allow_redirects=True,
                                    proxies=(({"http": NAME_PROXY, "https": NAME_PROXY})
                                             if NAME_PROXY else None))
        except Exception as exc:
            notes.append("%s: %s" % (slug, type(exc).__name__))
            continue
        if response.status_code != 200:
            notes.append("%s: HTTP %d" % (slug, response.status_code))
            continue
        answered += 1
        for handle, shown in name_fb_public_people(response.text, reserved):
            key = handle.lower()
            if key in seen:
                continue
            seen.add(key)
            people.append({"handle": handle, "name": shown, "url":
                           "https://www.facebook.com/%s" % handle,
                           "match": name_display_matches(display_name, shown, handle),
                           "read": "", "detail": "listed under \"%s\"" % slug})
    if not people:
        if not answered:
            return {"state": "unknown", "people": [], "tried": tried,
                    "detail": "the name directory did not answer (%s)" % "; ".join(notes[:2])}
        return {"state": "none", "people": [], "tried": tried,
                "detail": "Facebook's name directory lists no account under %s"
                          % " / ".join(tried)}

    # read each listing on its own page: the page's own name is better evidence
    # than the listing, and its landing URL is the account's real handle
    out, by_canonical = [], {}
    for person in people[:max(limit, 1) * 2]:
        if person["match"] is False:
            out.append(person)
            continue
        page = name_fb_page(person["handle"], timeout=timeout)
        person["read"] = page["state"]
        person["detail"] = page.get("detail") or person["detail"]
        if page["state"] == "found":
            person["name"] = page["name"]
            person["url"] = page["url"]
            person["match"] = name_display_matches(display_name, page["name"],
                                                   person.get("handle") or "")
            canonical = str(page.get("canonical") or person["handle"]).lower()
            if canonical in by_canonical:
                continue                     # the same account, another spelling
            by_canonical[canonical] = True
        elif page["state"] == "missing":
            continue                         # the listing points at no page
        out.append(person)
    return {"state": "found" if out else "none", "people": out, "tried": tried,
            "detail": "Facebook's name directory: %d listing(s) under %s"
                      % (len(out), " / ".join(tried))}


# =====================================================================
# SECOND LIVE INSTAGRAM MIRROR  (insta-stories-viewer.com)
# ---------------------------------------------------------------------
# dumpor answers most handles but comes back empty for some real accounts
# (bbcnews, for one). This mirror answers from the same blocked line and
# carries the post, follower and following counts plus the bio.
#
# It does not print the account's display name, only the handle, so a hit
# here says the account exists and is live, not what it calls itself. It is
# partial too: a real account with no posts and no followers looks exactly
# like a missing handle, so a miss falls through to the archive and is
# never reported as "not found".
# =====================================================================

NAME_IGVIEW = "https://insta-stories-viewer.com/{}/"
NAME_IGVIEW_MIN_FOLLOWERS = 100


def name_igview_profile(handle, timeout=NAME_VERIFY_TIMEOUT):
    """Read one Instagram profile through the insta-stories-viewer mirror.

    Returns {state: found|none|unknown, followers, posts, bio, url, detail}.
    """
    url = NAME_IGVIEW.format(handle)
    try:
        response = requests.get(url, headers=NAME_BROWSER_HEADERS, timeout=timeout,
                                allow_redirects=True,
                                proxies=({"http": NAME_PROXY, "https": NAME_PROXY}
                                         if NAME_PROXY else None))
    except Exception as exc:
        return {"state": "unknown", "detail": "second live route: %s" % type(exc).__name__}
    if response.status_code != 200:
        return {"state": "unknown",
                "detail": "second live route answered HTTP %d" % response.status_code}

    body = response.text
    flat = re.sub(r"<script.*?</script>|<style.*?</style>", " ", body, flags=re.S)
    flat = name_clean(flat)
    block = re.search(r"\(Anonymous profile view\)\s*(.*?)\s*(?:Advertising|Stories\b)",
                      flat, re.S)
    if not block:
        return {"state": "unknown",
                "detail": "second live route: page layout not recognised"}
    stats = re.search(r"([\d.,]+\s*[KMB]?)\s*Posts\s+([\d.,]+\s*[KMB]?)\s*Followers\s+"
                      r"([\d.,]+\s*[KMB]?)\s*Following\s*(.*)$", block.group(1), re.S)
    if not stats:
        return {"state": "unknown",
                "detail": "second live route: no counts on the page"}

    posts = re.sub(r"\s+", "", stats.group(1))
    followers = re.sub(r"\s+", "", stats.group(2))
    following = re.sub(r"\s+", "", stats.group(3))
    bio = name_clean(stats.group(4))
    if len(bio) > 140:
        bio = bio[:137].rstrip() + "..."

    def count(value):
        value = (value or "").strip().upper().replace(",", "")
        scale = {"K": 1000, "M": 1000000, "B": 1000000000}
        try:
            if value[-1:] in scale:
                return int(float(value[:-1]) * scale[value[-1:]])
            return int(float(value))
        except (ValueError, IndexError):
            return 0

    if count(posts) == 0 and count(followers) == 0:
        return {"state": "none",
                "detail": "no profile data on the second live route"}
    # this route shows no display name, so there is nothing to check the name
    # against: a near-empty account on a common handle would read as a hit for
    # the wrong person, so it is not reported as one
    if count(followers) < NAME_IGVIEW_MIN_FOLLOWERS:
        return {"state": "weak",
                "detail": "insta-stories-viewer: %s followers, too small to report" % followers}
    return {"state": "found", "posts": posts, "followers": followers,
            "following": following, "bio": bio,
            "url": "https://www.instagram.com/%s/" % handle,
            "detail": "%s posts, %s followers" % (posts, followers)}


NAME_ARCHIVE_MIN_FOLLOWERS = 100

# platforms whose live routes are tried per handle, so a fatal answer from the
# platform's own page must not cut the handle list short
NAME_LIVE_ROUTES = ("instagram", "facebook")


def name_count(value):
    """'1.2K' -> 1200, '67.7M' -> 67700000, junk -> 0."""
    value = (value or "").strip().upper().replace(",", "").replace(" ", "")
    scale = {"K": 1000, "M": 1000000, "B": 1000000000}
    try:
        if value[-1:] in scale:
            return int(float(value[:-1]) * scale[value[-1:]])
        return int(float(value))
    except (ValueError, IndexError):
        return 0


def name_archive_profile(platform, handle, timeout=NAME_VERIFY_TIMEOUT):
    """Read the newest archived copy of one profile URL.

    Returns {state: found|none|unknown, name, captured, url, detail}.
    "none" means the archive holds no captured copy of that URL. It is not
    evidence that the account is missing.
    """
    target = NAME_ARCHIVE.get(platform)
    if not target:
        return {"state": "unknown", "detail": "no archive route"}
    path = target.format(handle)
    try:
        response = _name_archive_get(NAME_ARCHIVE_CDX % path, timeout)
        rows = json.loads(response.text or "[]")
    except Exception as exc:
        _name_archive_backoff()
        return {"state": "unknown", "detail": "archive index: %s" % type(exc).__name__}
    if not isinstance(rows, list) or len(rows) < 2:
        return {"state": "none", "detail": "no captured copy in the archive"}
    captures = [row for row in rows[1:] if isinstance(row, list) and len(row) >= 3]
    if not captures:
        return {"state": "none", "detail": "no captured copy in the archive"}

    newest = captures[-1]
    newest_stamp = str(newest[1])
    newest_captured = "%s-%s-%s" % (newest_stamp[0:4], newest_stamp[4:6], newest_stamp[6:8])
    detail = "no readable name in the archived copies"
    dropped_low = False
    for row in reversed(captures[-2:]):          # newest first, at most two tries
        stamp, original = str(row[1]), str(row[2])
        if not original.startswith("http"):
            original = "https://" + original.lstrip("/")
        captured = "%s-%s-%s" % (stamp[0:4], stamp[4:6], stamp[6:8])
        snapshot = "https://web.archive.org/web/%sid_/%s" % (stamp, original)
        try:
            page = _name_archive_get(snapshot, max(timeout, 20))
            body = page.text
        except Exception as exc:
            _name_archive_backoff()
            detail = "archived copy: %s" % type(exc).__name__
            continue
        if page.status_code in (403, 429, 503):
            _name_archive_backoff()
            detail = "the archive refused the copy (HTTP %d)" % page.status_code
            continue

        shown = name_og_title(body)
        if not shown:
            title_tag = re.search(r"<title[^>]*>(.*?)</title>", body, re.S)
            shown = name_clean(title_tag.group(1)) if title_tag else ""
        if "(@" in shown:                 # "Mohamed Salah (@mosalah) | Instagram photos"
            shown = shown.split("(@")[0].strip()
        shown = re.sub(r"\s*[\u2022|]\s*Instagram.*$", "", shown, flags=re.I).strip()
        shown = re.sub(r"\s*[-|]\s*(Home|Facebook|Instagram).*$", "", shown, flags=re.I).strip()
        generic = {"", "facebook", "instagram", "log into facebook",
                   "log in or sign up to view", "log in", "login"}
        if shown.strip().lower() in generic or _name_archive_error_page(shown):
            continue
        followers = ""
        follower_count = None
        found_followers = re.search(r"([\d.,]+\s?[KMB]?)\s+Followers", body, re.I)
        if found_followers:
            followers = found_followers.group(1).strip() + " followers then"
            follower_count = name_count(found_followers.group(1))
        # a snapshot of a near-empty account is not the person being searched;
        # it is dropped, and nothing is shown in its place
        if follower_count is not None and follower_count < NAME_ARCHIVE_MIN_FOLLOWERS:
            dropped_low = True
            detail = "only near-empty copies in the archive"
            continue
        return {"state": "found", "name": shown, "captured": captured,
                "url": "https://www.%s/%s/" % (target.split("/")[0], handle),
                "archive_url": snapshot, "followers": followers,
                "detail": "%s (archived %s)" % (shown, captured)}
    if dropped_low:
        return {"state": "none", "detail": "only near-empty copies in the archive"}
    # the index proves the URL was captured even when the copy cannot be read
    return {"state": "archived", "captured": newest_captured,
            "detail": "an archived copy exists (captured %s) but its name could not be "
                      "read - archived snapshot, not a live check" % newest_captured}


def name_og_title(body):
    found = re.search(r'property="og:title"\s+content="([^"]*)"', body)
    if not found:
        found = re.search(r'content="([^"]*)"\s+property="og:title"', body)
    return html.unescape(found.group(1)).strip() if found else ""


def name_shares_words(searched, found_name):
    """Does the profile's own display name look like the name that was searched?"""
    def words(text):
        return {w for w in re.split(r"[^0-9A-Za-z؀-ۿ]+", (text or "").lower()) if len(w) >= 3}
    wanted, got = words(searched), words(found_name)
    if not wanted or not got:
        return None
    return bool(wanted & got)


def name_direct_profile(platform, handle, timeout=NAME_VERIFY_TIMEOUT):
    """Read the platform's own profile page for one handle.

    Returns {state: found|missing|unknown, url, name, detail, fatal}.
    fatal=True means every other handle on this platform will answer the
    same way, so the caller can stop asking.
    """
    cfg = NAME_DIRECT.get(platform)
    if not cfg:
        return {"state": "unknown", "url": "", "detail": "no direct route", "fatal": True}
    url = cfg["url"].format(handle)
    login_platform = cfg["mode"] == "login"
    try:
        # requests, not urllib: Snapchat answers 308 and urllib will not follow it
        response = requests.get(url, headers=NAME_BROWSER_HEADERS,
                                timeout=timeout, allow_redirects=True,
                                proxies=({"http": NAME_PROXY, "https": NAME_PROXY}
                                         if NAME_PROXY else None))
        status, final, body = response.status_code, response.url, response.text
    except Exception as exc:
        return {"state": "unknown", "url": url, "detail": type(exc).__name__, "fatal": False}

    if cfg["mode"] == "facebook":
        landed_fb = (final or "").lower()
        if "/login" in landed_fb or "login.php" in landed_fb:
            return {"state": "unknown", "url": url,
                    "detail": "answers with a login page", "fatal": True}
        og_fb = name_og_title(body)
        title_tag = re.search(r"<title[^>]*>(.*?)</title>", body, re.S)
        title_fb = name_clean(title_tag.group(1)) if title_tag else ""
        generic = {"facebook", "log into facebook", "log in or sign up to view",
                   "log into facebook | facebook", ""}
        if status in (404, 410):
            return {"state": "missing", "url": url, "detail": "HTTP %d" % status, "fatal": False}
        if status == 200 and og_fb and og_fb.strip().lower() not in generic:
            return {"state": "found", "url": url, "name": og_fb.strip(),
                    "detail": og_fb[:60], "fatal": False}
        if status == 200 and (not og_fb or title_fb.strip().lower() in generic):
            # the logged-out shell is what a real page and a missing handle both
            # answer with, so this is "cannot tell", never "no such profile"
            return {"state": "unknown", "url": url,
                    "detail": "facebook.com answers the logged-out shell with no profile title",
                    "fatal": False}
        return {"state": "unknown", "url": url, "detail": "HTTP %d" % status, "fatal": False}

    if cfg["mode"] == "imginn":
        title_tag = re.search(r"<title[^>]*>(.*?)</title>", body, re.S)
        title = name_clean(title_tag.group(1)) if title_tag else ""
        if status in (404, 410):
            return {"state": "missing", "url": url, "detail": "HTTP %d" % status, "fatal": False}
        if status in (401, 403, 429):
            return {"state": "unknown", "url": url,
                    "detail": "the public fallback refused the request (HTTP %d)" % status,
                    "fatal": True}
        if status == 200 and "(@" in title:
            shown = title.split("(@")[0].strip()
            return {"state": "found", "url": "https://www.instagram.com/%s/" % handle,
                    "name": shown or handle, "detail": title[:60], "fatal": False}
        return {"state": "unknown", "url": url, "detail": "no profile marker on the public fallback page",
                "fatal": False}

    landed = (final or "").lower()
    low = body.lower()
    if "accounts/login" in landed or "facebook.com/login" in landed:
        return {"state": "unknown", "url": url, "detail": "answers with a login page", "fatal": True}
    if "accounts/login" in low:
        return {"state": "unknown", "url": url, "detail": "answers with a login page", "fatal": True}

    if status in (404, 410) or "user profile not found" in low or "page isn't available" in low:
        return {"state": "missing", "url": url, "detail": "HTTP %d" % status, "fatal": False}

    og = name_og_title(body)
    if status == 200 and og:
        if " on snapchat" in og.lower():
            return {"state": "found", "url": url,
                    "name": og.lower().rsplit(" on snapchat", 1)[0].strip() or handle,
                    "detail": og, "fatal": False}
        if " on x" in og.lower():
            name = re.sub(r"\s*\(@[^)]*\)\s*$", "", og.rsplit(" on X", 1)[0]).strip()
            return {"state": "found", "url": url, "name": name or handle,
                    "detail": og, "fatal": False}
    return {"state": "unknown", "url": url, "detail": "no readable profile marker",
            "fatal": login_platform}



class NameBlocked(Exception):
    """Search engine answered with a block / challenge page instead of results."""


def name_http_get(url, timeout=NAME_REQUEST_TIMEOUT,
                  accept="text/html,application/xhtml+xml,*/*;q=0.8"):
    req = urllib.request.Request(url, headers={
        "User-Agent": NAME_USER_AGENT,
        "Accept": accept,
        "Accept-Language": "en-US,en;q=0.9,ar;q=0.8",
    })
    proxy = name_effective_proxy()
    try:
        if proxy:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
            with opener.open(req, timeout=timeout) as resp:
                return resp.status, resp.geturl(), resp.read().decode("utf-8", "replace")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.geturl(), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        # A 403, 429 or 500 is an answer, not a crash: hand the status and the
        # body back so the caller can say exactly why an engine refused.
        try:
            body = exc.read().decode("utf-8", "replace")
        except Exception:
            body = ""
        return exc.code, getattr(exc, "url", url), body


def name_looks_blocked(status, body):
    if status in (403, 418, 429):
        return True
    low = body.lower()
    if any(marker in low for marker in NAME_CHALLENGE_MARKERS):
        return True
    return len(body.strip()) < 200      # an empty page is not an answer either


def name_clean(text):
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def name_parse_rss(body):
    """Bing's RSS answer: <item><title/><link/><description/>."""
    items = []
    for raw in re.findall(r"<item>(.*?)</item>", body, re.S):
        def grab(tag):
            m = re.search(r"<%s>(.*?)</%s>" % (tag, tag), raw, re.S)
            if not m:
                return ""
            val = m.group(1)
            val = re.sub(r"^\s*<!\[CDATA\[(.*)\]\]>\s*$", r"\1", val, flags=re.S)
            return name_clean(val)
        link = grab("link")
        if not link:
            continue
        items.append({"title": grab("title"), "url": link, "snippet": grab("description")})
    return items


def name_parse_html(body):
    """Bing's HTML answer: <li class="b_algo"> blocks with an <h2> and a <cite>."""
    items = []
    for block in re.split(r'<li class="b_algo"', body)[1:]:
        h2 = re.search(r"<h2[^>]*>(.*?)</h2>", block, re.S)
        title = name_clean(h2.group(1)) if h2 else ""
        url = ""
        cite = re.search(r"<cite[^>]*>(.*?)</cite>", block, re.S)
        if cite:
            shown = name_clean(cite.group(1))
            shown = re.sub(r"\s*[\u203a\u00bb]\s*", "/", shown)
            if shown.startswith("http"):
                url = shown
        if not url:
            href = re.search(r'<h2[^>]*>\s*<a[^>]+href="([^"]+)"', block, re.S)
            if href:
                url = html.unescape(href.group(1))
        if not url:
            continue
        para = re.search(r"<p[^>]*>(.*?)</p>", block, re.S)
        items.append({"title": title, "url": url,
                      "snippet": name_clean(para.group(1)) if para else ""})
    return items


def name_bing_search(query, timeout=NAME_REQUEST_TIMEOUT, count=30, page=0):
    """One Bing query. RSS first (clean to parse), HTML as a fallback."""
    params = {"q": query, "format": "rss", "count": str(count)}
    if page:
        params["first"] = str(1 + 10 * page)
    url = "https://www.bing.com/search?" + urllib.parse.urlencode(params)
    status, final, body = name_http_get(
        url, timeout=timeout, accept="application/rss+xml,application/xml;q=0.9,*/*;q=0.5")
    if name_looks_blocked(status, body):
        raise NameBlocked("Bing answered HTTP %s with a block/challenge page" % status)
    items = name_parse_rss(body)
    if items:
        return items

    time.sleep(2)
    html_params = {"q": query, "count": str(count)}
    if page:
        html_params["first"] = str(1 + 10 * page)
    url = "https://www.bing.com/search?" + urllib.parse.urlencode(html_params)
    status, final, body = name_http_get(url, timeout=timeout)
    if name_looks_blocked(status, body):
        raise NameBlocked("Bing answered HTTP %s with a block/challenge page" % status)
    return name_parse_html(body)


def name_query_for(platform, name):
    cfg = NAME_PLATFORMS[platform]
    clean_name = name.replace('"', " ").strip()
    return 'site:%s "%s"' % (cfg["site"], clean_name)


def name_host_of(url):
    try:
        host = urllib.parse.urlsplit(url).netloc.lower().split(":")[0]
    except ValueError:
        return ""
    if host.startswith("www."):
        host = host[4:]
    if host.startswith("m.") and host.count(".") > 2:
        host = host[2:]
    return host


def name_on_platform(url, cfg):
    host = name_host_of(url)
    if not host:
        return False
    return any(host == h or host.endswith("." + h) for h in cfg["hosts"])


def name_handle_from_url(url, platform):
    cfg = NAME_PLATFORMS[platform]
    parts = urllib.parse.urlsplit(url)
    segs = [s for s in parts.path.split("/") if s]
    if not segs:
        return None
    first = urllib.parse.unquote(segs[0]).lstrip("@")

    if platform == "facebook":
        if first == "profile.php":
            qs = urllib.parse.parse_qs(parts.query)
            if "id" in qs:
                return "profile.php?id=" + qs["id"][0]
            return None
        if first == "people" and len(segs) >= 3:
            # /people/Name/123456 is the same account as profile.php?id=123456
            if segs[-1].isdigit():
                return "profile.php?id=" + segs[-1]
            return urllib.parse.unquote(segs[1])
        if len(segs) > 1:
            # a post, a photo, a video, a group, a permalink: a real page, but not
            # an account, so it is never a row
            return None
        if first in cfg["reserved"]:
            return None
        return first if NAME_HANDLE_RE.match(first) else None

    if platform == "snapchat":
        if first == "add" and len(segs) >= 2:
            cand = urllib.parse.unquote(segs[1]).lstrip("@")
            return cand if NAME_HANDLE_RE.match(cand) else None
        if first in cfg["reserved"]:
            return None
        return first if NAME_HANDLE_RE.match(first) else None

    if len(segs) > 1:
        return None            # /p/<code>/, /reel/<code>/ and the like: not a profile
    if first in cfg["reserved"]:
        return None
    return first if NAME_HANDLE_RE.match(first) else None


def name_handle_from_text(text):
    """Bing titles read 'Sadie Sink (@sadiesink_) on Instagram'."""
    if not text:
        return None
    for pattern in (r"\(@?([A-Za-z0-9._]{2,50})\)", r"@([A-Za-z0-9._]{2,50})"):
        m = re.search(pattern, text)
        if m:
            return m.group(1).rstrip(".")
    return None


def name_display_from_title(title, handle=None):
    if not title:
        return ""
    text = title
    # a search result title can arrive as a breadcrumb instead of a name:
    # "www. instagram . com › ellie_minaa Ellie Mina". Keep the name.
    if "\u203a" in text or "\u00bb" in text:
        text = re.split(r"[\u203a\u00bb]", text)[-1].strip()
    text = re.sub(r"^(?:www\s*\.\s*)?[a-z0-9-]+\s*\.\s*(?:com|net|org|co|io)\b\s*",
                  "", text, flags=re.I).strip()
    if handle and text.lower().startswith(str(handle).lower()):
        text = text[len(str(handle)):].strip(" -\u2013\u2014|\u2022\u00b7,")
    cuts = [" (@" + handle + ")" if handle else None, " (@", " (", " \u2022", " |",
            " - ", " \u2013 ", " \u2014 "]
    for cut in cuts:
        if not cut:
            continue
        i = text.find(cut)
        if i > 0:
            text = text[:i]
            break
    text = text.strip(" -\u2013\u2014|\u2022\u00b7,")
    return text or title.strip()


def name_words(text):
    """A line folded into comparable words, with the Arabic alef forms merged."""
    folded = name_fold(text)
    folded = "".join(AR_ALEF.get(ch, ch) for ch in folded)
    return [w for w in re.split(r"[^0-9a-z\u0600-\u06FF]+", folded) if w]


def name_matches_query(name, *texts):
    """True only when every word of the searched name appears in the result.

    A search engine that ignores the quoted name still returns pages from the
    right site, and without this check those unrelated profiles were reported
    as found. Better to show nothing than to show the wrong account.
    """
    wanted = name_words(name)
    if not wanted:
        return True
    hay = set()
    for text in texts:
        hay.update(name_words(text))
    return all(word in hay for word in wanted)


def name_word_forms(word):
    """Every spelling of one name word worth accepting: as typed, and in the other script."""
    forms = {word}
    if name_has_arabic(word):
        for form in (name_latin_forms(word) or []):
            forms.add(form)
        forms.add("".join(AR_ALEF.get(ch, ch) for ch in word))
    else:
        arabic = name_arabic_spelling(word)
        if arabic:
            forms.add(arabic)
    return forms


def name_carries_query(name, *texts):
    """True only when every word of the searched name is on the page.

    The words may be written in either script: a search for أحمد حسن accepts a
    page that spells it "Ahmed Hassan", and the other way round. Every word
    still has to be there - no partial match and no fuzzy allowance - and the
    page has to carry the whole name, not a piece of it.
    """
    if name_matches_query(name, *texts):
        return True
    words = [w for w in re.split(r"[^0-9A-Za-z\u0600-\u06FF]+", name_fold(name or "")) if w]
    if not words:
        return True
    hay = set()
    for text in texts:
        hay.update(w for w in re.split(r"[^0-9A-Za-z\u0600-\u06FF]+", name_fold(text or "")) if w)
    return all(name_word_forms(word) & hay for word in words)


def name_words_any_script(text):
    """The words of a name as a set, with Arabic words also in Latin letters."""
    out = set()
    for word in re.split(r"[^0-9A-Za-z\u0600-\u06FF]+", name_fold(text or "")):
        if not word:
            continue
        if name_has_arabic(word):
            out.add("".join(AR_ALEF.get(ch, ch) for ch in word))
            for form in (name_latin_forms(word) or []):
                out.add(form)
        else:
            out.add(word)
    return out


def name_display_matches(searched, shown, handle=""):
    """Does the profile's own name carry the searched name?

    True or False when the page shows a name, None when it shows none: a route
    that cannot print a name can neither confirm nor deny it, and is never
    reported as a match on the strength of its handle alone.
    """
    if not (shown or "").strip():
        return None
    got = name_words_any_script(shown)
    if not got:
        return None
    words = [w for w in re.split(r"[^0-9A-Za-z\u0600-\u06FF]+", name_fold(searched or "")) if w]
    if not words:
        return None
    # every word of the searched name must be on the page, in either script.
    # It is per word, not per spelling: "اياد" and "eyad" are one word, and a
    # page that says "Eyad" carries it.
    handle_low = (handle or "").lower()
    for word in words:
        forms = name_word_forms(word) or {word}
        if forms & got:
            continue
        # A number in a name is usually the handle's suffix, not part of the
        # name the account shows: "eyad 700" and a page called "EYAD" whose
        # handle is eyad700 is that person. Only a number gets this allowance.
        if word.isdigit() and word in handle_low:
            continue
        return False
    return True


def name_sort_rows(rows):
    """Real name matches first; a page whose own name does not carry the searched
    name goes to the bottom and says what it is.

    The row is kept, never silently dropped: the engine did find the name on
    that page, it is just not the account's own name. Marking it "OK" would
    read as a match, which is the one thing these rows must not do.
    """
    good, unsure, weak = [], [], []
    for row in rows:
        state = row.get("name_match")
        if state is False:
            row["check"] = "reachable (the page's own name is someone else)"
            weak.append(row)
        elif state is None:
            unsure.append(row)
        else:
            good.append(row)
    return good + unsure + weak


def name_dedupe_key(platform, row):
    """One key per real account, so two spellings cannot list it twice."""
    handle = str(row.get("handle") or "").strip().lower().rstrip(".")
    if platform == "facebook":
        url = str(row.get("url") or "")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        if query.get("id"):
            return "id:" + query["id"][0]
    return handle


def name_rows_for_platform(platform, items, limit, name="", rejected=None,
                           candidates=None):
    """Pick the results that really are profile pages on this platform.

    A result that sits on the platform but does not carry the searched name is
    not reported; when `rejected` is a list it is collected there, so the
    caller can say how many pages were looked at and thrown out.

    A result that is not a profile page at all but names a handle is not a row:
    no profile URL was seen for it. It goes to `candidates` with the page that
    named it, so the handle can be shown as unconfirmed without inventing a URL.
    """
    cfg = NAME_PLATFORMS[platform]
    found, seen = [], set()
    for item in items:
        url = item["url"]
        if not name_on_platform(url, cfg):
            continue
        handle = name_handle_from_url(url, platform)
        if not handle:
            # A row may only come from a profile URL that was actually seen.
            # Building one out of the title or the snippet reports an account
            # nobody showed us, so the result never becomes a row. The handle it
            # names is still worth showing: it goes to `candidates` with the
            # page that named it, and with no profile URL of its own.
            if candidates is not None:
                title = item.get("title", "") or ""
                snippet = item.get("snippet", "") or ""
                named = name_handle_from_text(title) or name_handle_from_text(snippet)
                # a bare number is a year or a date the title happened to carry,
                # never a handle: a handle has a letter in it
                if named and len(named) >= 3 and re.search(r"[A-Za-z]", named) \
                        and name_carries_query(name, title, snippet, named):
                    candidates.append({
                        "platform": platform,
                        "handle": named,
                        "name": name_display_from_title(title, named),
                        "source_url": url,
                        "source_title": title.strip(),
                    })
            if rejected is not None:
                rejected.append({"platform": platform, "url": url})
            continue
        if not name_carries_query(name, item.get("title", ""), item.get("snippet", ""), handle):
            if rejected is not None:
                rejected.append({"platform": platform, "handle": handle, "url": url})
            continue
        key = handle.lower()
        if key in seen:
            continue
        seen.add(key)
        found.append({
            "platform": platform,
            "name": name_display_from_title(item["title"], handle),
            "handle": handle,
            "url": url,
            "check": "",
        })
        if len(found) >= limit:
            break
    return found


def name_verify_link(url, platform, timeout=NAME_VERIFY_TIMEOUT):
    cfg = NAME_PLATFORMS[platform]
    try:
        status, final, body = name_http_get(url, timeout=timeout)
    except Exception as exc:
        return "unchecked (%s)" % type(exc).__name__
    if status in (404, 410):
        return "dead (HTTP %d)" % status
    if status == 429:
        return "rate limited, open to verify"

    low = body.lower()
    for marker in cfg["not_found"]:
        if marker in low:
            return "dead (page says not found)"
    for marker in cfg["wall"]:
        if marker in low:
            return "reachable (login wall)"
    if status == 200:
        return "OK"
    return "unchecked (HTTP %d)" % status



def name_stable_platform(platform, name, limit, verify=True, candidates=NAME_CAND_DEFAULT,
                     emit=None, stop=None, dead_sources=None, refusals=None,
                     signatures=None):
    """The one platform search: the app's name tab and name_run.py both run this.

    Ask every source, with every spelling and query shape, then keep the hits
    that resolve. A source that refuses is asked again until its budget is
    spent, and one that still refuses is named in stats["missing"], so a run
    never reports a smaller number as if it were the whole answer.

    Returns (rows, source_label, state, detail, stats) where state is one of
    accounts / no_profile / ignored / refused / unknown / stopped, and stats
    counts what was asked and what came back.
    """
    emit = emit or (lambda *_a: None)
    stop = stop or (lambda: False)
    dead_sources = set() if dead_sources is None else dead_sources
    refusals = [] if refusals is None else refusals
    signatures = {} if signatures is None else signatures
    site = NAME_PLATFORMS[platform]["site"]
    spellings = name_query_names(name)
    rows, seen = [], set()
    answered, ignored = [], []
    source_used = []
    handles_seen, named_seen = set(), set()
    stats = {"queries": 0, "answers": 0, "refused": 0, "results": 0,
             "on_site": 0, "handles": 0, "matched": 0, "name_missed": 0,
             "direct": 0, "direct_missing": 0, "dropped": 0, "found": 0,
             "spellings": len(spellings)}
    last_query = [0.0]

    def stopping():
        return stop()

    def pause():
        """Space engine queries out; Stop interrupts the wait."""
        wait = NAME_SOURCE_DELAY - (time.time() - last_query[0])
        last_query[0] = time.time()
        while wait > 0:
            if stopping():
                return
            time.sleep(min(0.1, wait))
            wait -= 0.1

    # ---- Facebook's own name directory, before any engine
    # facebook.com/public/<First-Last> is Facebook's own list of accounts
    # carrying that name, and it answers without a login. It is asked first
    # because it is the only route that finds accounts whose handle has
    # nothing to do with their name, which is most real people. Each
    # listing is read on its own page, so a row says whether the page was
    # read or only listed.
    directory_rows, directory_note = [], ""
    if platform == "facebook":
        directory = name_facebook_public(name)
        directory_note = directory.get("detail") or ""
        stats["directory"] = len(directory.get("people") or [])
        for person in directory.get("people") or []:
            if stopping():
                return [], "", "stopped", "", stats
            if person.get("match") is False:
                stats["name_missed"] += 1
                continue
            key = name_dedupe_key(platform, {"handle": person["handle"],
                                             "url": person["url"]})
            if key in seen:
                continue
            if len(rows) >= limit:
                break
            seen.add(key)
            handles_seen.add(key)
            named_seen.add(key)
            if person.get("read") == "found":
                engine = "Facebook's own name directory, page read"
                check = "OK"
            else:
                engine = ("Facebook's own name directory (the page itself answers "
                          "with a login wall)")
                check = "reachable (login wall)"
            row = {"platform": platform,
                   "name": person.get("name") or person["handle"],
                   "handle": person["handle"], "url": person["url"],
                   "check": check, "engine": engine,
                   "name_match": person.get("match")}
            rows.append(row)
            directory_rows.append(row)
        stats["matched"] = len(named_seen)
        stats["handles"] = len(handles_seen)
        stats["name_missed"] = len(handles_seen - named_seen)

    # ---- every spelling, every query shape, every source, more than one page
    for spelling in spellings:
        for shape_index, query in enumerate(name_query_shapes(platform, spelling)):
            if stopping():
                return [], "", "stopped", "", stats
            if stats["queries"] >= NAME_PLATFORM_QUERY_BUDGET or len(rows) >= limit:
                break
            pages = NAME_PAGES_PER_SHAPE if shape_index < 3 else 1
            for source in NAME_SOURCES:
                if source in dead_sources:
                    continue                  # it refused earlier in this run
                label = NAME_SOURCE_LABEL[source]
                for page in range(pages):
                    if stopping():
                        return [], "", "stopped", "", stats
                    if stats["queries"] >= NAME_PLATFORM_QUERY_BUDGET or len(rows) >= limit:
                        break
                    pause()
                    stats["queries"] += 1
                    proxy = name_pool_proxy()
                    if proxy:
                        stats["proxy_queries"] = stats.get("proxy_queries", 0) + 1
                    items, refusal, tries = name_ask_source(
                        source, platform, name, query=query, page=page,
                        proxy=proxy, stop=stopping)
                    stats["tries"] = stats.get("tries", 0) + tries
                    if refusal is not None:
                        stats["refused"] += 1
                        if label in (stats.get("ok") or []):
                            # it answered earlier, so it is not a refusal:
                            # it stopped answering part way through
                            if label not in stats.setdefault("flaky", []):
                                stats["flaky"].append(label)
                        elif label not in stats.setdefault("dead", []):
                            stats["dead"].append(label)
                        # a source that used up its budget is named, so the
                        # number is never shown as if every source answered
                        if label not in stats.setdefault("missing", []):
                            stats["missing"].append(label)
                        if proxy:
                            name_drop_proxy(proxy)
                            stats["proxy_dead"] = stats.get("proxy_dead", 0) + 1
                            continue        # the engine may answer on another exit
                        dead_sources.add(source)
                        refusals.append(
                            "%s refused after %d attempt(s): %s" % (label, tries, refusal))
                        break
                    if not items:
                        if page == 0 and label not in answered:
                            answered.append(label)
                        break                     # nothing to page through
                    stats["answers"] += 1
                    stats["results"] += len(items)

                    # did this source honour the site: filter? a degraded answer
                    # repeats the same generic page and none of it is on the site
                    signature = tuple(sorted(item["url"] for item in items)[:5])
                    repeated = [other for other, seen_sig in signatures.get(source, {}).items()
                                if seen_sig == signature]
                    signatures.setdefault(source, {})[query] = signature
                    on_site = [item for item in items
                               if name_on_platform(item["url"], NAME_PLATFORMS[platform])]
                    if not on_site:
                        note = ("%s answered %d result(s), none from %s%s"
                                % (label, len(items), site,
                                   " (same page as %s)" % repeated[0] if repeated else ""))
                        if note not in ignored:
                            ignored.append(note)
                        continue
                    stats["on_site"] += len(on_site)
                    if label not in answered:
                        answered.append(label)
                    if label not in source_used:
                        source_used.append(label)
                    if label not in stats.setdefault("ok", []):
                        stats["ok"].append(label)

                    rejected = []
                    cands = []
                    for found in name_rows_for_platform(platform, items, limit, name,
                                                        rejected=rejected,
                                                        candidates=cands):
                        key = name_dedupe_key(platform, found)
                        handles_seen.add(key)
                        named_seen.add(key)
                        if key in seen:
                            continue
                        seen.add(key)
                        rows.append(found)
                        if len(rows) >= limit:
                            break
                    for missed in rejected:
                        handles_seen.add(name_dedupe_key(platform, missed))
                    # a handle already confirmed as a row is not a candidate,
                    # and one page naming it twice is still one candidate
                    fresh, cand_keys = [], set()
                    for cand in cands:
                        key = cand["handle"].lower()
                        if key in seen or key in cand_keys:
                            continue
                        cand_keys.add(key)
                        fresh.append(cand)
                    if fresh:
                        emit(("candidates", (platform, fresh)))
                    stats["candidates"] = stats.get("candidates", 0) + len(fresh)
                    stats["handles"] = len(handles_seen)
                    stats["matched"] = len(named_seen)
                    stats["name_missed"] = len(handles_seen - named_seen)
                    if len(rows) >= limit:
                        break
            if stats["queries"] >= NAME_PLATFORM_QUERY_BUDGET or len(rows) >= limit:
                break

    if rows and verify:
        kept = []
        ig_pages = {"blocked": False, "found": 0, "missed": 0}
        for position, row in enumerate(rows, start=1):
            if stopping():
                return [], "", "stopped", "", stats
            if row.get("check"):
                # already read on the platform itself: the directory stage
                # opened this page, so it is not fetched a second time
                kept.append(row)
                continue
            emit(("checking", (platform, position, len(rows))))
            if platform == "facebook":
                verdict = name_fb_check_row(name, row)
                check = verdict["check"]
                if verdict.get("name"):
                    row["name"] = verdict["name"]
                if verdict.get("canonical"):
                    row["canonical"] = verdict["canonical"]
                if verdict.get("detail"):
                    row["detail"] = verdict["detail"]
            elif platform == "instagram" and not ig_pages["blocked"]:
                # the page's own name is better evidence than the engine's
                # snippet, and it says which handle the account really uses
                page = name_ig_page(row["handle"])
                if page["state"] == "rate":
                    ig_pages["blocked"] = True
                    check = name_verify_link(row["url"], platform)
                elif page["state"] == "found":
                    check = "OK"
                    ig_pages["found"] += 1
                    shared = name_display_matches(name, page["name"], row.get("handle") or "")
                    row["name_match"] = shared
                    if shared is not False:
                        row["name"] = page["name"]
                    # a page whose display name is shorter than the searched
                    # name still keeps the row: the engine found the whole
                    # name on the page itself, which is what let it in
                elif page["state"] == "missing":
                    check = "dead (HTTP 404)"
                elif page["state"] == "nameless":
                    # an empty page is not proof the account is gone: the
                    # row keeps the engine's evidence and says what the page
                    # itself showed
                    ig_pages["missed"] += 1
                    check = "reachable (no name on the page)"
                    if ig_pages["missed"] >= 3 and not ig_pages["found"]:
                        ig_pages["blocked"] = True
                else:
                    check = name_verify_link(row["url"], platform)
            else:
                check = name_verify_link(row["url"], platform)
            emit(("check", (platform, row["handle"], check)))
            row["check"] = check
            if check.startswith("dead"):
                stats["dropped"] += 1
                emit(("drop", (platform, row["handle"], check)))
                continue
            kept.append(row)
        rows = kept
        # two spellings of one account must not be listed twice: the page's
        # own handle is the account, so it is the dedupe key when known
        deduped, used_keys = [], set()
        for row in rows:
            canonical = str(row.get("canonical") or "").strip().lower()
            key = ("canon:" + canonical) if canonical else name_dedupe_key(platform, row)
            if key in used_keys:
                continue
            used_keys.add(key)
            deduped.append(row)
        rows = deduped
    stats["found"] = len(rows)
    stats["checked"] = len(handles_seen)

    # ---- the platform's own pages, one handle at a time
    # This runs whenever the search left room, not only when every source
    # refused: these are the rows read from the platform itself, and an
    # engine that answered with two results has not finished the platform.
    direct_rows, direct_missing, direct_unknown = [], 0, []
    direct_keys = set()
    archive_checked, archive_note = 0, ""
    if len(rows) < limit:
        handles = name_candidates(name, candidates)[:NAME_DIRECT_MAX]

        def keep(entry, shown_name):
            """Keep a page only when its own name carries the searched name."""
            shared = name_display_matches(name, shown_name, entry.get("handle") or "")
            if shared is False:
                stats["name_missed"] += 1
                return False
            entry["name_match"] = shared
            direct_rows.append(entry)
            return True

        for position, handle in enumerate(handles, start=1):
            if stopping():
                return [], "", "stopped", "", stats
            if len(rows) + len(direct_rows) >= limit:
                break
            emit(("direct", (platform, handle, position, len(handles))))
            stats["direct"] += 1
            direct_keys.add(handle.lower())

            # a live read first, when the platform has a route that answers
            fb_page_state = ""
            if platform == "facebook":
                page = name_facebook_plugin(handle)
                if page["state"] == "found" and keep({
                        "platform": platform,
                        "name": page.get("name") or handle,
                        "handle": handle, "url": page["url"],
                        "check": "OK",
                        "engine": "live Facebook page via the public page plugin",
                        "name_match": None}, page.get("name")):
                    continue
                # the page itself, read the way a browser reads it: it often
                # shows the account's own name, and its landing URL says
                # which account an old vanity handle now points at
                own = name_fb_page(handle)
                fb_page_state = own["state"]
                if own["state"] == "found":
                    if keep({"platform": platform,
                             "name": own.get("name") or handle,
                             "handle": handle, "url": own["url"],
                             "check": "OK", "canonical": own.get("canonical"),
                             "engine": "live Facebook page",
                             "name_match": None}, own.get("name")):
                        continue
                    continue        # the page names someone else
                if own["state"] == "missing":
                    direct_missing += 1
                    continue

            if platform == "instagram":
                # the account's own page first: it answers with the name the
                # account shows, which is what decides a guessed handle
                own = name_ig_page(handle)
                if own["state"] == "found":
                    if keep({"platform": platform,
                             "name": own.get("name") or handle,
                             "handle": own.get("handle") or handle,
                             "url": own["url"], "check": "OK",
                             "canonical": own.get("handle"),
                             "engine": "live Instagram page, name read from the page",
                             "name_match": None}, own.get("name")):
                        continue
                    continue        # the page names someone else
                live = name_dumpor_profile(handle)
                if live["state"] == "found":
                    extra = ("  |  %s followers" % live["followers"]) if live.get("followers") else ""
                    if keep({"platform": platform,
                             "name": live.get("name") or handle,
                             "handle": handle, "url": live["url"],
                             "check": "OK",
                             "engine": "live Instagram profile via dumpor mirror%s" % extra,
                             "name_match": None}, live.get("name")):
                        continue
                # a second mirror, because dumpor misses some real accounts
                mirror = name_igview_profile(handle)
                if mirror["state"] == "found":
                    extra = ("  |  %s followers" % mirror["followers"]) \
                        if mirror.get("followers") else ""
                    # this route prints no display name, so there is no name
                    # to check; the row says so instead of implying a match
                    if keep({"platform": platform,
                             "name": handle,
                             "handle": handle, "url": mirror["url"],
                             "check": "OK",
                             "engine": "live Instagram via insta-stories-viewer, "
                                       "no name shown%s" % extra,
                             "name_match": None}, ""):
                        continue

            # archived copy next: it answers when the live routes do not, and
            # every row it produces says snapshot
            if platform in NAME_ARCHIVE and archive_checked < NAME_ARCHIVE_MAX:
                archive_checked += 1
                archived = name_archive_profile(platform, handle)
                if archived["state"] == "found":
                    extra = (" (%s)" % archived["followers"]) if archived.get("followers") else ""
                    if keep({"platform": platform,
                             "name": archived.get("name") or handle,
                             "handle": handle, "url": archived["url"],
                             "check": "OK",
                             "engine": "Wayback archive, captured %s%s - not a live check"
                                       % (archived.get("captured", "?"), extra),
                             "name_match": None}, archived.get("name")):
                        continue
                if archived["state"] in ("unknown", "archived") and archived.get("detail"):
                    archive_note = archived["detail"]

            if platform == "facebook" and fb_page_state:
                # the page was already read above: a login wall or a page with
                # no name on it is that same answer, not a second check
                detail = ("the page answers with a login wall"
                          if fb_page_state == "wall" else "the page shows no profile name")
                if detail not in direct_unknown:
                    direct_unknown.append(detail)
                stats.setdefault("direct_refused", []).append("%s: %s" % (handle, detail))
                continue

            verdict = name_direct_profile(platform, handle)
            if verdict["state"] == "found":
                keep({"platform": platform,
                      "name": verdict.get("name") or handle,
                      "handle": handle, "url": verdict["url"],
                      "check": "OK", "engine": "direct check",
                      "name_match": None}, verdict.get("name"))
            elif verdict["state"] == "missing":
                direct_missing += 1
            else:
                if verdict.get("detail") not in direct_unknown:
                    direct_unknown.append(verdict.get("detail") or "no readable page")
                stats.setdefault("direct_refused", []).append(
                    "%s: %s" % (handle, verdict.get("detail") or "no readable page"))
                if verdict.get("fatal") and platform not in NAME_LIVE_ROUTES:
                    break                    # the whole platform answers this way

    # every exit from here reports what was really looked at, including the
    # handles read on the platform itself when they found nothing
    stats["checked"] = len(handles_seen | direct_keys)
    rows = name_sort_rows(rows)

    if direct_rows:
        for entry in direct_rows:
            key = name_dedupe_key(platform, entry)
            if key in seen:
                continue
            seen.add(key)
            rows.append(entry)
        stats["found"] = len(rows)
        stats["checked"] = len(handles_seen | direct_keys)
        archived_rows = [r for r in direct_rows
                         if str(r.get("engine", "")).startswith("Wayback archive")]
        live_rows = [r for r in direct_rows
                     if str(r.get("engine", "")).startswith("live ")]
        if live_rows and len(live_rows) == len(direct_rows):
            label = "live profile check"
        elif live_rows and archived_rows:
            label = "live check + saved copy"
        elif archived_rows and len(archived_rows) == len(direct_rows):
            label = "saved copy"
        elif archived_rows:
            label = "archive + direct check"
        else:
            label = "direct check"
        if source_used:
            label = " + ".join(source_used + [label])
        if directory_rows:
            label = "Facebook name directory + " + label
        return rows, label, "accounts", "", stats

    if rows:
        # the search found them and nothing on the platform itself added to
        # them: report what the search gave, never drop it for a blind route
        if directory_rows:
            label = "Facebook name directory"
            if source_used:
                label += " + " + " + ".join(source_used)
            return name_sort_rows(rows), label, "accounts", "", stats
        return rows, " + ".join(source_used) or "search", "accounts", "", stats

    if direct_unknown:
        detail = direct_unknown[0]
        if archive_note:
            detail = "%s (archive: %s)" % (direct_unknown[0], archive_note)
        if directory_note:
            detail = "%s (%s)" % (detail, directory_note)
        if answered:
            detail = ("searched with %s, then read %d handle(s) on the platform itself: %s"
                      % (", ".join(answered), stats["direct"], detail))
        return [], "", "unknown", detail, stats
    if direct_missing:
        detail = "%d username(s) checked directly had no profile" % direct_missing
        if answered:
            detail = "searched with %s: no profile page for this name; " % ", ".join(answered) + detail
        return [], "", "no_profile", detail, stats
    if answered:
        return [], "", "no_profile", \
            "searched with %s: no profile page for this name" % ", ".join(answered), stats
    if ignored:
        return [], "", "ignored", "; ".join(ignored + refusals[-2:]), stats
    return [], "", "refused", \
        "; ".join(refusals[-3:]) or "every search source refused", stats


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("dark")
        self.title(APP_NAME)
        self.geometry("1260x720")
        self.minsize(1000, 600)
        self.configure(fg_color=BG)

        cfg = tools.load_json(tools.CONFIG_FILE, {})
        self.cfg = cfg if isinstance(cfg, dict) else {}
        apply_scale(self.cfg.get("ui_scale", UI_SCALE_DEFAULT))
        self.proxy = str(self.cfg.get("proxy", "") or "")
        self.sound_on = bool(self.cfg.get("sound", True))

        self._icon_path = None
        self._set_icon()

        self.sites = self._load_sites()
        # the count goes in the window title, so the list that actually loaded
        # is visible without opening anything
        self.title("%s  |  %d sites" % (APP_NAME, SITE_COUNT))
        self.q = queue.Queue()
        self.stop_evt = threading.Event()
        self.running = False
        self.username = ""
        self.scan_time = ""
        self.variants = []
        self.total = self.done = 0
        self.results = {}          # key -> {"status", "url"}
        self.other_rows = []
        self.var_rows = []
        self.pinned_rows = {}
        self._set_win = None
        self.hist_page = None

        # ---- name-search mode (separate queue and rows; username scan untouched)
        self.mode = "username"
        self.name_q = queue.Queue()
        self.name_stop = threading.Event()
        self.name_running = False
        self.name_results = []
        self.name_account_rows = []
        self.name_platform_rows = {}
        self.name_handle_rows = {}
        self.name_notes = {}
        self.name_ignored = []
        self.name_site_results = []
        self.name_site_rows = []
        self.name_cand_stats = []
        self.name_candidates = []
        self.name_cand_rows = []
        self.name_cand_box = None
        self.name_cand_seen = set()

        lower = {n.lower(): n for n in self.sites}
        self.site_to_pinned = {}   # data.json site name -> pinned key
        self.pinned_site = {}      # pinned key -> data.json site name
        for p in ALL_PINNED:
            for a in p["aliases"]:
                if a in lower:
                    self.site_to_pinned[lower[a]] = p["key"]
                    self.pinned_site[p["key"]] = lower[a]
                    break
        self.pinned_in_data = set(self.pinned_site)

        self.icons, self.icon_uri = {}, {}
        for p in ALL_PINNED:
            pil = load_icon_pil(p)
            self.icons[p["key"]] = ctk.CTkImage(light_image=pil, dark_image=pil, size=(36, 36))
            self.icon_uri[p["key"]] = pil_to_uri(pil.resize((72, 72), Image.LANCZOS))
        # the name-search platforms read the same icons/ folder, keyed by label
        for _key, _label in NAME_ORDER:
            if _label in self.icons:
                continue
            _pil = load_icon_pil(dict(key=_label, aliases=[_key], color="#2a2f3d",
                                      glyph=_label[:2]))
            self.icons[_label] = ctk.CTkImage(light_image=_pil, dark_image=_pil, size=(36, 36))
        badge = make_badge("#1b2030", "#", 96)
        self.other_icon = ctk.CTkImage(light_image=badge, dark_image=badge, size=(36, 36))
        web = make_badge(ACCENT, "TW", 96)
        self.web_icon = ctk.CTkImage(light_image=web, dark_image=web, size=(36, 36))

        self._build_ui()
        self._fit_header()
        saved_mode = str(self.cfg.get("mode", "") or "")
        if saved_mode in MODE_LABELS and saved_mode != "username":
            self._set_mode(MODE_LABELS[saved_mode])

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        for seq in ("<Control-e>", "<Control-E>"):
            self.bind(seq, lambda e: self.export_name() if self.mode == "name"
                      else (None if self.mode in tool_tabs.MODES else self.export()))
        for seq in ("<Control-h>", "<Control-H>"):
            self.bind(seq, lambda e: self.open_history())
        self.bind("<Escape>", self._on_escape)
        for seq in ("<Control-plus>", "<Control-equal>", "<Control-KP_Add>"):
            self.bind_all(seq, lambda e: (self._zoom(1), "break")[1])
        for seq in ("<Control-minus>", "<Control-KP_Subtract>"):
            self.bind_all(seq, lambda e: (self._zoom(-1), "break")[1])
        self.bind_all("<Control-Key-0>", lambda e: (self._zoom_reset(), "break")[1])
        self.bind_all("<Control-MouseWheel>",
                      lambda e: (self._zoom(1 if getattr(e, "delta", 0) > 0 else -1), "break")[1])
        self.bind_all("<Control-Button-4>", lambda e: (self._zoom(1), "break")[1])
        self.bind_all("<Control-Button-5>", lambda e: (self._zoom(-1), "break")[1])
        self.after(80, self._poll)

    # ---- setup helpers
    def _set_icon(self):
        for name in ("icon.ico", "icon.icon"):
            path = resource_path(name)
            if os.path.exists(path):
                self._icon_path = path
                # customtkinter resets the icon shortly after start-up, so set it again later
                self.after(250, lambda p=path: self._apply_icon(self, p))
                break

    @staticmethod
    def _apply_icon(win, path):
        try:
            win.iconbitmap(path)
        except Exception:
            pass

    def _load_sites(self):
        try:
            with open(resource_path("data.json"), encoding="utf-8") as f:
                sites = json.load(f)
            sites.pop("$schema", None)
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Could not load data.json:\n{e}")
            sys.exit(1)
        # the count in the labels comes from the file, never from a typed number
        global SITE_COUNT, SITE_HDR_IDLE
        SITE_COUNT = len(sites)
        SITE_HDR_IDLE = ("USERNAME CHECK  |  the same name as usernames, "
                         "on the tool's %d sites" % SITE_COUNT)
        # sites imported from Maigret and never checked by hand: their "not
        # found" is turned into "unknown" in _worker before it reaches a row
        self.unverified = {n for n, i in sites.items()
                           if isinstance(i, dict) and i.get("unverified")}
        return sites

    def _zoom_text(self):
        return "%d%%" % int(round(UI_SCALE * 100))

    def _zoom(self, step):
        apply_scale(UI_SCALE + step * UI_SCALE_STEP)
        self._zoom_changed()

    def _zoom_reset(self):
        apply_scale(UI_SCALE_DEFAULT)
        self._zoom_changed()

    def _zoom_changed(self):
        try:
            self.zoom_lbl.configure(text=self._zoom_text())
        except Exception:
            pass
        self._fit_header()
        self._save_config()

    def _fit_header(self):
        """At the largest sizes the subtitle goes, so a whole row still fits."""
        try:
            if UI_SCALE >= 1.60:
                self.subtitle.pack_forget()
            elif not self.subtitle.winfo_ismapped():
                self.subtitle.pack(anchor="w", before=self.mode_switch)
        except Exception:
            pass

    def _save_config(self):
        tools.save_json(tools.CONFIG_FILE, {
            "mode": self.mode,
            "threads": int(self.threads.get()),
            "variations": bool(self.var_sw.get()),
            "proxy": self.proxy,
            "sound": self.sound_on,
            # the box is empty when he closes it, so the last name searched is
            # kept for the hint instead of being wiped
            "last_user": (self.entry.get().strip().lstrip("@")
                          or getattr(self, "_last_user", "")),
            "ui_scale": UI_SCALE,
        })

    def _on_close(self):
        self._save_config()
        self.destroy()

    @staticmethod
    def _alive(win):
        try:
            return win is not None and bool(win.winfo_exists())
        except Exception:
            return False

    def _top(self, title, w, h):
        """A normal child window: title bar, working close button, Esc, and it
        always lands on screen.

        The window used to be positioned from the main window without any bound
        on where that put it, was fixed-size, and had no close handler of its
        own - so a window that landed off the visible area showed a black body
        with its title bar out of reach and nothing to click.
        """
        win = ctk.CTkToplevel(self)
        win.title(title)
        win.configure(fg_color=BG)
        win.overrideredirect(False)                  # decorations stay on, always
        win.protocol("WM_DELETE_WINDOW", win.destroy)   # the X button closes it
        win.bind("<Escape>", lambda e: win.destroy())
        screen_w = win.winfo_screenwidth()
        screen_h = win.winfo_screenheight()
        w = min(w, max(screen_w - 60, 360))
        h = min(h, max(screen_h - 120, 260))
        x = self.winfo_x() + max((self.winfo_width() - w) // 2, 0)
        y = self.winfo_y() + max((self.winfo_height() - h) // 3, 0)
        x = max(0, min(x, screen_w - w - 20))
        y = max(0, min(y, screen_h - h - 80))        # room for the title bar
        win.geometry(f"{w}x{h}+{x}+{y}")
        win.minsize(360, 260)
        win.resizable(True, True)
        win.transient(self)
        if self._icon_path:
            win.after(250, lambda: self._apply_icon(win, self._icon_path))
        win.after(60, win.lift)
        win.after(160, win.focus_force)
        return win

    # ---- main UI (every widget gets an explicit background so no "boxes" show behind text)
    def _section(self, text, top=14):
        label = ctk.CTkLabel(self.scroll, text=text, text_color=MUTED, fg_color=BG,
                             font=ctk_font(15, "bold"))
        label.pack(anchor="w", pady=(top, 2))
        return label

    def _small_btn(self, parent, text, cmd, width=84):
        return sized(ctk.CTkButton(parent, text=text, width=width, height=32, fg_color=CARD_HI,
                             hover_color="#202638", border_width=1, border_color=BORDER,
                             text_color=TEXT, command=cmd), width, 32, 13)

    def _on_escape(self, event=None):
        page = getattr(self, "hist_page", None)
        if page is not None:
            try:
                if page.winfo_ismapped():
                    self._close_history_page()
                    return "break"
            except Exception:
                pass
        if self.running or self.name_running:
            self.stop()

    def _build_ui(self):
        wrap = ctk.CTkFrame(self, fg_color=BG)
        self.wrap = wrap
        wrap.pack(fill="both", expand=True, padx=20, pady=(8, 4))

        # header
        head = ctk.CTkFrame(wrap, fg_color=BG)
        head.pack(fill="x")
        left = ctk.CTkFrame(head, fg_color=BG)
        left.pack(side="left")
        ctk.CTkLabel(left, text=APP_NAME, font=ctk_font(28, "bold"),
                     text_color=TEXT, fg_color=BG).pack(anchor="w")
        self.subtitle = ctk.CTkLabel(left, text=f"Username lookup  |  {len(self.sites)} platforms",
                                     font=ctk_font(16), text_color=MUTED, fg_color=BG,
                                     wraplength=540, justify="left")
        self.subtitle.pack(anchor="w")
        try:                                    # newer customtkinter has this widget
            self.mode_switch = sized(ctk.CTkSegmentedButton(
                left, values=["Username lookup", "Name search",
                              "IP", "Domain", "Email", "Phone"], height=28,
                font=ctk_font(16), selected_color=ACCENT, selected_hover_color="#1f6fe0",
                unselected_color=CARD_HI, unselected_hover_color="#202638", text_color=TEXT,
                command=self._set_mode), None, 28, 16)
            self.mode_switch.set("Username lookup")
            self.mode_switch.pack(anchor="w", pady=(2, 6))
        except Exception:                       # older customtkinter: two plain buttons
            self.mode_switch = None
            mode_row = ctk.CTkFrame(left, fg_color=BG)
            mode_row.pack(anchor="w", pady=(6, 12))
            self._small_btn(mode_row, "Username lookup",
                            lambda: self._set_mode("Username lookup")).pack(side="left")
            self._small_btn(mode_row, "Name search",
                            lambda: self._set_mode("Name search")).pack(side="left", padx=(6, 0))
            for _lbl in ("IP", "Domain", "Email", "Phone"):
                self._small_btn(mode_row, _lbl,
                                lambda v=_lbl: self._set_mode(v)).pack(side="left", padx=(6, 0))
        right = ctk.CTkFrame(head, fg_color=BG)
        right.pack(side="right", anchor="n")
        zoom = ctk.CTkFrame(right, fg_color=BG)
        zoom.pack(side="left", padx=(0, 14))
        self.zoom_minus = sized(ctk.CTkButton(
            zoom, text="\u2212", width=34, height=32, fg_color=CARD_HI, hover_color="#202638",
            border_width=1, border_color=BORDER, text_color=TEXT, font=ctk_font(18, "bold"),
            command=lambda: self._zoom(-1)), 34, 32, 18)
        self.zoom_minus.pack(side="left")
        self.zoom_lbl = ctk.CTkLabel(zoom, text=self._zoom_text(), font=ctk_font(13, "bold"),
                                     text_color=MUTED, fg_color=BG, width=58)
        self.zoom_lbl.pack(side="left", padx=2)
        self.zoom_plus = sized(ctk.CTkButton(
            zoom, text="+", width=34, height=32, fg_color=CARD_HI, hover_color="#202638",
            border_width=1, border_color=BORDER, text_color=TEXT, font=ctk_font(18, "bold"),
            command=lambda: self._zoom(1)), 34, 32, 18)
        self.zoom_plus.pack(side="left")
        for text, cmd in (("Report", self.export_report), ("History", self.open_history),
                          ("Settings", self.open_settings)):
            self._small_btn(right, text, cmd).pack(side="left", padx=(8, 0))


        # search card
        card = ctk.CTkFrame(wrap, fg_color=CARD, corner_radius=12, border_width=1, border_color=BORDER)
        card.pack(fill="x")
        row = ctk.CTkFrame(card, fg_color=CARD)
        row.pack(fill="x", padx=16, pady=(8, 4))
        self.entry = sized(ctk.CTkEntry(row, placeholder_text="Enter a username (without @)",
                                  height=42, fg_color="#0c0e14", border_color=BORDER,
                                  text_color=TEXT, font=ctk_font(16)), None, 42, 16)
        self.entry.pack(side="left", fill="x", expand=True)
        # The box starts empty. It used to be pre-filled with the last username,
        # and that is what doubled the text: he typed the same name into a box
        # that already held it, the scan then ran on "eyad700eyad700", and the
        # doubled value was saved and pre-filled next time, so it grew every run.
        # The last name is shown as a hint in the status line instead.
        self._last_user = str(self.cfg.get("last_user", "") or "")
        self.entry.bind("<Return>", lambda e: self.start())
        self.search_btn = sized(ctk.CTkButton(row, text="Search", width=110, height=42, fg_color=ACCENT,
                                        hover_color="#1f6fe0", font=ctk_font(16, "bold"),
                                        command=self.start), 110, 42, 16)
        self.search_btn.pack(side="left", padx=(10, 0))
        self.stop_btn = sized(ctk.CTkButton(row, text="Stop", width=80, height=42, fg_color=CARD_HI,
                                      hover_color="#2a1618", text_color=RED, state="disabled",
                                      border_width=1, border_color=BORDER, command=self.stop,
                                      font=ctk_font(16)), 80, 42, 16)
        self.stop_btn.pack(side="left", padx=(8, 0))

        opts = ctk.CTkFrame(card, fg_color=CARD)
        self.opts = opts
        opts.pack(fill="x", padx=16, pady=(0, 14))

        # row 1: the switches and the thread count
        controls = ctk.CTkFrame(opts, fg_color=CARD)
        controls.pack(fill="x")
        self.var_sw = sized(ctk.CTkSwitch(controls, text="Try variations", text_color=MUTED,
                                    progress_color=ACCENT, font=ctk_font(16), bg_color=CARD),
                            None, None, 16)
        self.var_sw.pack(side="left")
        if self.cfg.get("variations"):
            self.var_sw.select()
        self.rec_sw = sized(ctk.CTkSwitch(controls, text="Recursive (depth 2)", text_color=MUTED,
                                   progress_color=ACCENT, font=ctk_font(16), bg_color=CARD),
                            None, None, 16)
        self.rec_sw.pack(side="left", padx=(20, 0))
        ctk.CTkLabel(controls, text="Threads", text_color=MUTED, fg_color=CARD,
                     font=ctk_font(16)).pack(side="left", padx=(24, 6))
        thr = self.cfg.get("threads", DEFAULT_THREADS)
        thr = thr if isinstance(thr, int) and THREADS_MIN <= thr <= THREADS_MAX else DEFAULT_THREADS
        self.threads = ctk.CTkSlider(controls, from_=THREADS_MIN, to=THREADS_MAX,
                                     number_of_steps=THREADS_MAX - THREADS_MIN, width=130,
                                     progress_color=ACCENT, button_color=ACCENT, bg_color=CARD,
                                     command=lambda v: self.thr_lbl.configure(text=str(int(v))))
        self.threads.set(thr)
        self.threads.pack(side="left")
        self.thr_lbl = ctk.CTkLabel(controls, text=str(thr), width=34, text_color=TEXT,
                                    fg_color=CARD, font=ctk_font(16))
        self.thr_lbl.pack(side="left", padx=(6, 0))

        # row 2: the actions. On their own row they never run into the thread
        # count, and every one of the six tabs keeps the same card height.
        self.opts_btns = ctk.CTkFrame(opts, fg_color=CARD)
        self.opts_btns.pack(fill="x", pady=(8, 0))
        self.export_btn = sized(ctk.CTkButton(
            self.opts_btns, text="Export", width=90, height=30, fg_color=CARD_HI,
            hover_color="#202638", border_width=1, border_color=BORDER,
            command=self.export, font=ctk_font(13)), 90, 30, 13)
        self.export_btn.pack(side="right")
        self.verify_btn = sized(ctk.CTkButton(
            self.opts_btns, text="Verify links", width=112, height=30, fg_color=CARD_HI,
            hover_color="#202638", border_width=1, border_color=BORDER,
            command=self.verify_links, font=ctk_font(13)), 112, 30, 13)
        self.verify_btn.pack(side="right", padx=(0, 8))
        if (os.environ.get("GEMINI_API_KEY") or "").strip():
            # no key, no button: a feature that cannot answer is not shown at all
            self.summary_btn = sized(ctk.CTkButton(
                self.opts_btns, text="AI summary", width=110, height=30, fg_color=CARD_HI,
                hover_color="#202638", border_width=1, border_color=BORDER,
                command=self.ai_summary, font=ctk_font(13)), 110, 30, 13)
            self.summary_btn.pack(side="right", padx=(0, 8))

        # the four tool tabs keep an options row of the same height, so the
        # search card does not jump when the tab changes
        self.tool_opts = ctk.CTkFrame(card, fg_color=CARD)
        ctk.CTkLabel(self.tool_opts, text="Public data only  |  the check runs on Enter",
                     text_color=MUTED, fg_color=CARD, font=ctk_font(15)).pack(anchor="w")
        ctk.CTkLabel(self.tool_opts, text=" ", text_color=MUTED, fg_color=CARD,
                     font=ctk_font(13)).pack(anchor="w", pady=(14, 0))

        # name-search options: shown instead of the username options
        self.name_opts = ctk.CTkFrame(card, fg_color=CARD)
        # the sliders live in their own row: packed straight into name_opts they
        # shared the row with the buttons frame, which then squeezed Export and
        # Generate usernames into the strip left over and clipped the button
        self.name_opts_row = ctk.CTkFrame(self.name_opts, fg_color=CARD)
        self.name_opts_row.pack(fill="x")
        self.name_chk = sized(ctk.CTkSwitch(self.name_opts_row, text="Check links", text_color=MUTED,
                                     progress_color=ACCENT, font=ctk_font(16), bg_color=CARD), None, None, 16)
        self.name_chk.select()
        self.name_chk.pack(side="left")
        ctk.CTkLabel(self.name_opts_row, text="Max per platform", text_color=MUTED, fg_color=CARD,
                     font=ctk_font(16)).pack(side="left", padx=(24, 6))
        self.name_limit = ctk.CTkSlider(self.name_opts_row, from_=1, to=NAME_MAX_LIMIT,
                                        number_of_steps=NAME_MAX_LIMIT - 1, width=110,
                                        progress_color=ACCENT, button_color=ACCENT, bg_color=CARD,
                                        command=lambda v: self.name_limit_lbl.configure(text=str(int(v))))
        self.name_limit.set(NAME_LIMIT_DEFAULT)
        self.name_limit.pack(side="left")
        self.name_limit_lbl = ctk.CTkLabel(self.name_opts_row, text=str(NAME_LIMIT_DEFAULT), width=30,
                                           text_color=TEXT, fg_color=CARD, font=ctk_font(16))
        self.name_limit_lbl.pack(side="left", padx=(6, 0))
        ctk.CTkLabel(self.name_opts_row, text="Usernames", text_color=MUTED, fg_color=CARD,
                     font=ctk_font(16)).pack(side="left", padx=(24, 6))
        self.name_cands = ctk.CTkSlider(self.name_opts_row, from_=NAME_CAND_MIN, to=NAME_CAND_MAX,
                                        number_of_steps=NAME_CAND_MAX - NAME_CAND_MIN, width=95,
                                        progress_color=ACCENT, button_color=ACCENT, bg_color=CARD,
                                        command=lambda v: self.name_cands_lbl.configure(text=str(int(v))))
        self.name_cands.set(NAME_CAND_DEFAULT)
        self.name_cands.pack(side="left")
        self.name_cands_lbl = ctk.CTkLabel(self.name_opts_row, text=str(NAME_CAND_DEFAULT), width=28,
                                           text_color=TEXT, fg_color=CARD, font=ctk_font(16))
        self.name_cands_lbl.pack(side="left", padx=(6, 0))
        self.name_opts_btns = ctk.CTkFrame(self.name_opts, fg_color=CARD)
        self.name_opts_btns.pack(fill="x", pady=(8, 0))
        sized(ctk.CTkButton(self.name_opts_btns, text="Export", width=90, height=30,
                      fg_color=CARD_HI, hover_color="#202638", border_width=1,
                      border_color=BORDER, command=self.export_name,
                      font=ctk_font(13)), 90, 30, 13).pack(side="right")
        sized(ctk.CTkButton(self.name_opts_btns, text="Generate usernames", width=170,
                      height=30, fg_color=ACCENT, hover_color="#1f6fe0",
                      font=ctk_font(13, "bold"), command=self.open_generator),
                      170, 30, 13).pack(side="right", padx=(0, 8))

        # progress
        prog = ctk.CTkFrame(wrap, fg_color=BG)
        prog.pack(fill="x", pady=(12, 6))
        self.bar = ctk.CTkProgressBar(prog, height=6, progress_color=ACCENT, fg_color=CARD_HI, bg_color=BG)
        self.bar.set(0)
        self.bar.pack(fill="x")
        ready = "Ready  |  Ctrl+E export  |  Ctrl+H history  |  Esc stop"
        if getattr(self, "_last_user", ""):
            ready = "Ready  |  last: %s  |  Ctrl+H history  |  Esc stop" % self._last_user[:24]
        self.status_lbl = ctk.CTkLabel(prog, text=ready,
                                       text_color=MUTED, fg_color=BG, font=ctk_font(16))
        self.status_lbl.pack(anchor="w", pady=(6, 0))

        # results
        self.scroll = ctk.CTkScrollableFrame(wrap, fg_color=BG, scrollbar_button_color=BORDER,
                                             scrollbar_button_hover_color=MUTED)
        self.scroll.pack(fill="both", expand=True)

        # GITHUB  |  the exact username, from GitHub's own API. It sits above
        # the site rows and stays hidden until a search fills it.
        self.gh_url = ""
        self.gh_box = ctk.CTkFrame(self.scroll, fg_color=CARD, corner_radius=10,
                                   border_width=1, border_color=BORDER)
        gh_head = ctk.CTkFrame(self.gh_box, fg_color=CARD)
        gh_head.pack(fill="x", padx=12, pady=(8, 0))
        ctk.CTkLabel(gh_head, text="GITHUB  |  the exact username", text_color=MUTED,
                     fg_color=CARD, font=ctk_font(15, "bold")).pack(side="left")
        self.gh_open_btn = sized(ctk.CTkButton(
            gh_head, text="Open profile", width=124, height=28, fg_color=CARD_HI,
            hover_color="#202638", border_width=1, border_color=BORDER, text_color=TEXT,
            font=ctk_font(13), command=lambda: self._open(self.gh_url)), 124, 28, 13)
        self.gh_open_btn.pack(side="right")
        self.gh_out = ctk.CTkTextbox(self.gh_box, fg_color=CARD, border_width=0, height=140,
                                     text_color=TEXT, font=mono_font(13), wrap="word")
        self.gh_out.pack(fill="x", padx=12, pady=(2, 10))
        self.gh_out.bind("<Key>", lambda e: None if (e.state & 0x4) else "break")

        self.social_hdr = self._section("SOCIAL MEDIA", top=4)
        for p in SOCIAL:
            self._add_pinned(p)
        self._section("WORK", top=16)
        for p in WORK:
            self._add_pinned(p)

        # variations section (hidden until a scan with "Try variations")
        self.var_hdr = ctk.CTkLabel(self.scroll, text="VARIATIONS", text_color=MUTED, fg_color=BG,
                                    font=ctk_font(15, "bold"))
        self.var_box = ctk.CTkFrame(self.scroll, fg_color=BG)
        self.var_info = ctk.CTkLabel(self.var_box, text="", text_color=MUTED, fg_color=BG, anchor="w",
                                     justify="left", wraplength=960, font=ctk_font(15))
        self.var_info.pack(anchor="w", pady=(0, 2))

        self.other_hdr = ctk.CTkLabel(self.scroll, text="OTHER PLATFORMS", text_color=MUTED, fg_color=BG,
                                      font=ctk_font(15, "bold"))
        self.other_hdr.pack(anchor="w", pady=(16, 2))
        self.other_box = ctk.CTkFrame(self.scroll, fg_color=BG)
        self.other_box.pack(fill="x")

        # name-search results: a second scroll area, shown instead of this one
        self.name_scroll = ctk.CTkScrollableFrame(wrap, fg_color=BG, scrollbar_button_color=BORDER,
                                                  scrollbar_button_hover_color=MUTED)
        # GITHUB  |  the name searched as a GitHub profile name, at the top of
        # the name results, hidden until a search fills it
        self.gh_name_box = ctk.CTkFrame(self.name_scroll, fg_color=CARD, corner_radius=10,
                                        border_width=1, border_color=BORDER)
        self.gh_name_head = ctk.CTkLabel(self.gh_name_box, text="GITHUB  |  name search",
                                         text_color=MUTED, fg_color=CARD, anchor="w",
                                         justify="left", wraplength=900, font=ctk_font(15, "bold"))
        self.gh_name_head.pack(anchor="w", padx=12, pady=(8, 2))
        self.gh_name_rows = ctk.CTkFrame(self.gh_name_box, fg_color=CARD)
        self.gh_name_rows.pack(fill="x", padx=12, pady=(0, 10))
        self.name_social_hdr = ctk.CTkLabel(self.name_scroll, text="SOCIAL MEDIA", text_color=MUTED,
                                            fg_color=BG, font=ctk_font(15, "bold"))
        self.name_social_hdr.pack(anchor="w", pady=(4, 2))
        self.name_box = ctk.CTkFrame(self.name_scroll, fg_color=BG)
        self.name_box.pack(fill="x")

        # merged pass: every username the name was turned into, checked on every site
        self.name_site_hdr = ctk.CTkLabel(
            self.name_scroll, text=SITE_HDR_IDLE,
            text_color=MUTED, fg_color=BG, font=ctk_font(15, "bold"))
        self.name_site_hdr.pack(anchor="w", pady=(14, 2))
        self.name_site_info = ctk.CTkLabel(
            self.name_scroll, text="", text_color=MUTED, fg_color=BG, font=ctk_font(15),
            wraplength=960, justify="left")
        self.name_site_info.pack(anchor="w", pady=(0, 4))
        self.name_site_box = ctk.CTkFrame(self.name_scroll, fg_color=BG)
        self.name_site_box.pack(fill="x")
        self._build_name_rows()

        # the four extra lookups share one panel; _set_mode shows it
        self.tool_panel = tool_tabs.build(wrap, ctk, BG, CARD, BORDER, TEXT, mono_font(13),
                                          on_open=self._open_from_text)

        ctk.CTkLabel(self, text="Public data only  |  zeroxslam OSINT", text_color="#4a5163", fg_color=BG,
                     font=ctk_font(15)).pack(pady=(0, 8))

    @staticmethod
    def _site_root(url):
        """https://www.facebook.com/{} -> https://www.facebook.com/"""
        url = str(url or "")
        parts = urllib.parse.urlsplit(url.split("{}")[0])
        if not parts.scheme or not parts.netloc:
            return ""
        return "%s://%s/" % (parts.scheme, parts.netloc)

    def _platform_url(self, name):
        """The platform's own page for a data.json site name or a pinned key."""
        info = self.sites.get(name)
        if isinstance(info, dict):
            return info.get("urlMain") or self._site_root(info.get("url"))
        site_name = self.pinned_site.get(name)
        if site_name:
            info = self.sites.get(site_name) or {}
            return info.get("urlMain") or self._site_root(info.get("url"))
        for p in ALL_PINNED:
            if p["key"] == name:
                return self._site_root(p.get("fallback"))
        return ""

    def _add_pinned(self, p):
        w = self._make_row(self.scroll, p["key"], self.icons[p["key"]],
                           site_url=self._platform_url(p["key"]))
        self.pinned_rows[p["key"]] = w
        self._set_row(w, "waiting")

    def _make_row(self, parent, name, icon, site_url=""):
        frame = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=10, border_width=1, border_color=BORDER)
        frame.pack(fill="x", pady=3)
        frame.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(frame, image=icon, text="", fg_color=CARD).grid(row=0, column=0, padx=(14, 12), pady=8)

        # plain tk widgets here: flat background, no canvas "boxes" behind the text
        mid = tk.Frame(frame, bg=CARD, bd=0, highlightthickness=0)
        mid.grid(row=0, column=1, sticky="w")
        tk.Label(mid, text=name, fg=TEXT, bg=CARD, font=tk_font(13, "bold"),
                 anchor="w", bd=0).pack(anchor="w")
        link = tk.Label(mid, text="", fg=ACCENT, bg=CARD, cursor="hand2",
                        font=tk_font(12), anchor="w", bd=0)
        link.pack(anchor="w")

        status = tk.Label(frame, text="", bg=CARD, font=tk_font(12, "bold"), bd=0)
        status.grid(row=0, column=2, padx=10)
        btns = tk.Frame(frame, bg=CARD, bd=0, highlightthickness=0)
        btns.grid(row=0, column=3, padx=(0, 12))
        w = dict(frame=frame, link=link, status=status, btns=btns, url="", site_url=site_url)
        # the platform's own page, always there: a row with nothing found still
        # has a place to go, and it is labelled as the site, not the profile
        if site_url:
            w["site"] = sized(ctk.CTkButton(btns, text="Open site", width=96, height=32,
                                      fg_color=CARD_HI, hover_color="#202638",
                                      command=lambda: self._open(w["site_url"])), 96, 32, 13)
            w["site"].pack(side="left", padx=(0, 6))
        w["open"] = sized(ctk.CTkButton(btns, text="Open", width=66, height=32, fg_color=CARD_HI,
                                  hover_color="#202638", command=lambda: self._open(w["url"])), 66, 32, 13)
        w["copy"] = sized(ctk.CTkButton(btns, text="Copy", width=66, height=32, fg_color=CARD_HI,
                                  hover_color="#202638", command=lambda: self._copy(w["url"])), 66, 32, 13)
        w["open"].pack(side="left", padx=(0, 6))
        w["copy"].pack(side="left")
        link.bind("<Button-1>", lambda e: self._open(w["url"]))
        return w

    def _set_row(self, w, status, url=None):
        text, color = STATUS[status]
        w["status"].configure(text=text, fg=color)
        if url is not None:
            w["url"] = url
            w["link"].configure(text=url if len(url) < 80 else url[:77] + "...")
        has_link = is_web_link(w["url"]) and status in ("found", "error", "manual")
        if has_link:
            w["open"].pack(side="left", padx=(0, 6))
            w["copy"].pack(side="left")
        else:
            w["open"].pack_forget()
            w["copy"].pack_forget()
        if status in ("waiting", "checking", "not found", "invalid") and url is None:
            w["link"].configure(text="")
            w["url"] = ""

    def _open(self, url):
        """Open one result in the default browser, and say so."""
        if not is_web_link(url):
            self.status_lbl.configure(text="No link on this row to open")
            return
        if open_link(url):
            self.status_lbl.configure(text="Opened in your browser:  %s" % url[:70])
        else:
            self.status_lbl.configure(text="The browser did not open  |  the link is %s" % url[:60])

    def _open_from_text(self, text):
        """Open the first link in a block of result text (the four lookup tabs)."""
        url = first_link(text)
        if not url:
            self.status_lbl.configure(text="No link in this result to open")
            return
        self._open(url)

    def _copy(self, url):
        self.clipboard_clear()
        self.clipboard_append(url)
        self.status_lbl.configure(text="Link copied")

    # ---- scan control
    def start(self):
        if self.mode in tool_tabs.MODES:
            self.start_tool()
            return
        if self.mode == "name":
            self.start_name()
            return
        if self.running:
            return
        user = self.entry.get().strip().lstrip("@")
        if not user:
            return
        self.username = user
        self.scan_time = datetime.now().strftime("%Y-%m-%d %H:%M")
        self._github_user_begin(user)
        self.results = {}
        self.unknown_n = 0
        for r in self.other_rows + self.var_rows:
            r["frame"].destroy()
        self.other_rows, self.var_rows = [], []
        self.other_hdr.configure(text="OTHER PLATFORMS  |  0 found")

        for p in ALL_PINNED:
            w = self.pinned_rows[p["key"]]
            if p["key"] in self.pinned_in_data:
                self._set_row(w, "checking")
            else:
                url = p["fallback"].format(user)
                self.results[p["key"]] = {"status": "manual", "url": url}
                self._set_row(w, "manual", url)

        jobs = [("main", n, i, user, None) for n, i in self.sites.items()]

        # username variations: checked on the pinned platforms only (fast)
        self.variants = tools.make_variations(user) if self.var_sw.get() else []
        if self.variants:
            for p in ALL_PINNED:
                sn = self.pinned_site.get(p["key"])
                if sn:
                    for v in self.variants:
                        jobs.append(("var", sn, self.sites[sn], v, p["key"]))
            self.var_hdr.configure(text="VARIATIONS  |  0 found")
            self.var_info.configure(text="Tried: " + ",  ".join(self.variants))
            self.var_hdr.pack(anchor="w", pady=(16, 2), before=self.other_hdr)
            self.var_box.pack(fill="x", before=self.other_hdr)
        else:
            self.var_hdr.pack_forget()
            self.var_box.pack_forget()

        self.total, self.done = len(jobs), 0
        self.stop_evt.clear()
        self.scan_t0 = time.time()
        self.running = True
        self.search_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.bar.set(0)
        self.status_lbl.configure(text=f"Scanning 0 / {self.total}")
        self._save_config()
        threading.Thread(target=self._worker,
                         args=(jobs, int(self.threads.get()), self.proxy.strip() or None),
                         daemon=True).start()

    def stop(self):
        if self.mode in tool_tabs.MODES:
            return
        if self.mode == "name":
            self.stop_name()
            return
        if not self.running:
            return
        self.stop_evt.set()
        self.status_lbl.configure(text="Stopping...")

    def _worker(self, jobs, n, proxy):
        def task(job):
            kind, name, info, uname, pkey = job
            if self.stop_evt.is_set():
                return None
            try:
                res = check_site(name, info, uname, proxy=proxy)
                if res[2] == "found":
                    # control test: a random username must NOT be found on a healthy site
                    ctrl = check_site(name, info, random_username(), proxy=proxy)
                    if ctrl[2] == "found":
                        res = (res[0], res[1], "error")      # site answers "found" to anything
                if info.get("blocked_is_unverified") and res[2] == "not found":
                    # the site walls a plain read, so absence cannot be proven
                    res = (res[0], res[1], "error")
                if info.get("unverified") and res[2] == "not found":
                    # a site imported from Maigret and never checked by hand: a
                    # clean "no account" from it is not evidence, so it reads unknown
                    res = (res[0], res[1], "unknown")
                return (kind, pkey, uname, res)
            except Exception:
                return (kind, pkey, uname, (name, info.get("url", "").format(uname), "error"))

        # Jobs go in batches, not all at once: submitting four thousand
        # futures to a hundred and twenty workers starves the submitting
        # thread of the GIL, and the scan sits at 0 for half a minute before
        # the first result arrives. A batch keeps every worker busy and the
        # results flowing from the first second.
        pool = ThreadPoolExecutor(max_workers=n)
        batch = max(n * 4, 50)
        for start in range(0, len(jobs), batch):
            chunk = jobs[start:start + batch]
            futs = [pool.submit(task, j) for j in chunk]
            for f in as_completed(futs):
                try:
                    self.q.put(("result", f.result()))
                except Exception:
                    self.q.put(("result", None))
        pool.shutdown(wait=False)
        self.q.put(("done", None))

    # ---- UI thread: consume results
    def _poll(self):
        try:
            for _ in range(200):
                kind, data = self.q.get_nowait()
                if kind == "result":
                    self._on_result(data)
                elif kind == "github_user":
                    self._on_github_user(data)
                elif kind == "summary":
                    self._on_summary(data)
                elif kind == "links":
                    self._on_links(data)
                elif kind == "recursive_info":
                    self.status_lbl.configure(
                        text="Depth 2: %d handle(s) found in the pages, checking them..." % data)
                elif kind == "recursive_progress":
                    self.status_lbl.configure(text="Depth 2: checking %d / %d" % data)
                elif kind == "recursive":
                    self._on_recursive(data)
                else:
                    self._on_done()
        except queue.Empty:
            pass
        self._poll_name()
        self.after(80, self._poll)

    def _on_result(self, item):
        self.done += 1
        if item:
            kind, pkey, uname, (name, url, status) = item
            if kind == "main":
                if status == "unknown":
                    self.unknown_n += 1
                pin = self.site_to_pinned.get(name)
                if pin:
                    self.results[pin] = {"status": status, "url": url}
                    self._set_row(self.pinned_rows[pin], status, url if status in ("found", "error") else None)
                elif status == "found":
                    self.results[name] = {"status": status, "url": url}
                    w = self._make_row(self.other_box, name, self.other_icon,
                                       site_url=self._platform_url(name))
                    self._set_row(w, "found", url)
                    self.other_rows.append(w)
                    self.other_hdr.configure(text=f"OTHER PLATFORMS  |  {len(self.other_rows)} found")
            elif status == "found":                     # a username variation was found
                self.results[f"{pkey} [{uname}]"] = {"status": status, "url": url}
                w = self._make_row(self.var_box, f"{uname}   on   {pkey}", self.icons[pkey],
                                   site_url=self._platform_url(pkey))
                self._set_row(w, "found", url)
                self.var_rows.append(w)
                self.var_hdr.configure(text=f"VARIATIONS  |  {len(self.var_rows)} found")
        if self.done % 5 == 0 or self.done == self.total:
            self.bar.set(self.done / max(self.total, 1))
            self.status_lbl.configure(text=f"Scanning {self.done} / {self.total}")

    def _on_done(self):
        self.running = False
        self.search_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        n_found = sum(1 for r in self.results.values() if r["status"] == "found")
        stopped = self.stop_evt.is_set()
        for k, w in self.pinned_rows.items():          # pinned rows still "checking" after a stop
            if self.results.get(k) is None and k in self.pinned_in_data:
                self._set_row(w, "waiting")
        self.bar.set(1 if not stopped else self.done / max(self.total, 1))
        elapsed = ""
        if getattr(self, "scan_t0", None):
            elapsed = "  |  %.0fs" % (time.time() - self.scan_t0)
        tail = ""
        if self.unknown_n:
            # sites imported from Maigret that could not confirm a "no": the
            # count is said out loud instead of passing as a clean negative
            tail = "  |  %d unverified sites (unknown)" % self.unknown_n
        self.status_lbl.configure(
            text=("Stopped  |  " if stopped else "Done  |  ") + f"{n_found} accounts found"
                 + elapsed + tail)
        rows = self._rows()
        if rows:
            tools.add_history(self.username, rows)
        if not stopped:
            self._notify_done()
            if getattr(self, "rec_sw", None) is not None and self.rec_sw.get():
                self._recursive_begin()

    def _notify_done(self):
        if not self.sound_on:
            return
        try:
            import winsound
            winsound.MessageBeep(winsound.MB_ICONASTERISK)
        except Exception:
            pass
        flash_taskbar(self)

    # ---- results -> rows / export
    @staticmethod
    def _group(key):
        if key in SOCIAL_KEYS:
            return "Social Media"
        if key in WORK_KEYS:
            return "Work"
        if key.endswith("]") and " [" in key:
            return "Variations"
        return "Other"

    def _rows(self):
        return [{"platform": k, "status": v["status"], "url": v["url"], "group": self._group(k)}
                for k, v in self.results.items() if v["status"] in ("found", "error", "manual")]

    def export(self):
        rows = self._rows()
        if not rows:
            messagebox.showinfo(APP_NAME, "Nothing to export yet.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".html", initialfile=f"{self.username}_report",
            filetypes=[("HTML report", "*.html"), ("CSV", "*.csv"), ("JSON", "*.json"), ("Text", "*.txt")])
        if not path:
            return
        ext = os.path.splitext(path)[1].lower()
        with open(path, "w", encoding="utf-8", newline="") as f:
            if ext in (".html", ".htm"):
                f.write(tools.build_html(self.username, rows, self.scan_time, self.icon_uri, VERSION))
            elif ext == ".json":
                json.dump({"username": self.username, "results": rows}, f, indent=2, ensure_ascii=False)
            elif ext == ".txt":
                f.write("\n".join(f"{r['platform']}: {r['url']}  [{r['status']}]" for r in rows))
            else:
                w = csv.DictWriter(f, fieldnames=["platform", "status", "url", "group"])
                w.writeheader()
                w.writerows(rows)
        self.status_lbl.configure(text=f"Saved: {path}")
        if ext in (".html", ".htm"):
            try:
                webbrowser.open(Path(path).resolve().as_uri())
            except Exception:
                pass

    # ---- History window
    def open_history(self):
        """Show the history as a page inside the main window.

        It used to be a second window. On his machine that window came up black
        with a close button that did nothing, and it took the main window with
        it. There is no second window any more: the main window is the only
        window, and a page cannot be orphaned or trap the app.
        """
        self._show_history_page()

    def _show_history_page(self):
        # the query is put back verbatim when the page closes: nothing that
        # happens while the search view is hidden can leave it doubled
        try:
            self._entry_snapshot = self.entry.get()
        except Exception:
            self._entry_snapshot = None
        for widget in (getattr(self, "scroll", None), getattr(self, "name_scroll", None),
                       getattr(self, "tool_panel", None), getattr(self, "opts", None),
                       getattr(self, "name_opts", None)):
            try:
                widget.pack_forget()
            except Exception:
                pass
        page = getattr(self, "hist_page", None)
        if page is None:
            page = ctk.CTkFrame(self.wrap, fg_color=BG)
            self.hist_page = page
            try:
                self._build_history_page(page)
            except Exception as exc:
                # the error is shown inside the page, never in a dialog that
                # could itself end up behind something
                for child in list(page.winfo_children()):
                    try:
                        child.destroy()
                    except Exception:
                        pass
                ctk.CTkLabel(page, text="The history page could not be built:\n%s" % exc,
                             text_color=RED, fg_color=BG, font=ctk_font(16),
                             justify="left", wraplength=900).pack(anchor="w", padx=24, pady=(24, 8))
                ctk.CTkButton(page, text="Back", width=92, height=32, fg_color=CARD_HI,
                              hover_color="#202638", text_color=TEXT,
                              command=self._close_history_page).pack(anchor="w", padx=24)
                self._restore_entry()
        page.pack(fill="both", expand=True)
        try:
            self._history_refresh()
        except Exception as exc:
            try:
                self.hist_out.configure(state="normal")
                self.hist_out.delete("1.0", "end")
                self.hist_out.insert("1.0", "The history file could not be read:\n%s" % exc)
                self.hist_out.configure(state="disabled")
            except Exception:
                pass
        self.status_lbl.configure(text="History  |  Esc or Back returns to the search")

    def _close_history_page(self):
        page = getattr(self, "hist_page", None)
        if page is not None:
            try:
                page.pack_forget()
            except Exception:
                pass
        self._show_mode_content()
        self._restore_entry()

    def _restore_entry(self):
        """Put the query back exactly once, never appended to what is there."""
        text = getattr(self, "_entry_snapshot", None)
        if text is None:
            return
        try:
            if self.entry.get() != text:
                self.entry.delete(0, "end")
                if text:
                    self.entry.insert(0, text)
        except Exception:
            pass

    def _show_mode_content(self):
        """Pack the view that belongs to the current mode, and nothing else."""
        for widget in (getattr(self, "tool_panel", None), getattr(self, "scroll", None),
                       getattr(self, "name_scroll", None), getattr(self, "opts", None),
                       getattr(self, "name_opts", None)):
            try:
                widget.pack_forget()
            except Exception:
                pass
        try:
            if self.mode in tool_tabs.MODES:
                self.tool_panel.pack(fill="both", expand=True)
            elif self.mode == "name":
                self.name_opts.pack(fill="x", padx=16, pady=(0, 8))
                self.name_scroll.pack(fill="both", expand=True)
            else:
                self.opts.pack(fill="x", padx=16, pady=(0, 14))
                self.scroll.pack(fill="both", expand=True)
        except Exception:
            pass

    def _build_history_page(self, page):
        head = ctk.CTkFrame(page, fg_color=BG)
        head.pack(fill="x", padx=22, pady=(18, 0))
        ctk.CTkLabel(head, text="Search history", font=ctk_font(22, "bold"),
                     text_color=TEXT, fg_color=BG).pack(side="left")
        ctk.CTkButton(head, text="Back", width=92, height=32, fg_color=CARD_HI,
                      hover_color="#202638", border_width=1, border_color=BORDER,
                      text_color=TEXT, command=self._close_history_page).pack(side="right")
        ctk.CTkLabel(page, text="Tick one search to view or re-run it, or two to compare them.",
                     font=ctk_font(16), text_color=MUTED, fg_color=BG).pack(anchor="w", padx=22, pady=(2, 8))

        self.hist_list = ctk.CTkScrollableFrame(page, fg_color=CARD, height=220, border_width=1,
                                                border_color=BORDER, corner_radius=10)
        self.hist_list.pack(fill="x", padx=22)
        btns = ctk.CTkFrame(page, fg_color=BG)
        btns.pack(fill="x", padx=22, pady=10)
        # a CTk widget takes a CTkFont or a tuple, never a tkinter.font.Font:
        # tk_mono() returns the Tk object and customtkinter rejects it, which is
        # what left the page showing "Wrong font type" instead of the history
        self.hist_out = ctk.CTkTextbox(page, fg_color=CARD, text_color=TEXT, border_width=1,
                                       border_color=BORDER, font=mono_font(14), wrap="none")
        self.hist_out.pack(fill="both", expand=True, padx=22, pady=(0, 18))
        self.hist_out.configure(state="disabled")
        self.hist_rows = []

        for text, cmd in (("View", self._history_view), ("Open", self._history_open),
                          ("Re-run", self._history_rerun),
                          ("Compare", self._history_compare), ("Delete", self._history_delete),
                          ("Clear all", self._history_clear)):
            self._small_btn(btns, text, cmd, width=92).pack(side="left", padx=(0, 8))

    def _history_say(self, text):
        self.hist_out.configure(state="normal")
        self.hist_out.delete("1.0", "end")
        self.hist_out.insert("1.0", text)
        self.hist_out.configure(state="disabled")

    def _history_refresh(self):
        for child in list(self.hist_list.winfo_children()):
            child.destroy()
        self.hist_rows = []
        hist = tools.load_history()
        if not hist:
            ctk.CTkLabel(self.hist_list, text="No searches yet.", text_color=MUTED,
                         fg_color=CARD).pack(pady=24)
            return
        for entry in hist:
            if not isinstance(entry, dict) or not entry.get("username"):
                continue                      # a damaged entry is skipped, not fatal
            var = tk.BooleanVar(value=False)
            label = "%s  %s    %s found" % (str(entry.get("username", ""))[:22].ljust(22),
                                            tools.pretty_time(entry.get("time", "")),
                                            entry.get("found", 0))
            ctk.CTkCheckBox(self.hist_list, text=label, variable=var, fg_color=ACCENT,
                            hover_color="#1f6fe0", border_color=MUTED, text_color=TEXT,
                            bg_color=CARD, font=mono_font(14)).pack(anchor="w", padx=12, pady=4)
            self.hist_rows.append((var, entry))

    def _history_selected(self):
        return [entry for var, entry in self.hist_rows if var.get()]

    def _history_view(self):
        chosen = self._history_selected()
        self._history_say(tools.describe_entry(chosen[0]) if len(chosen) == 1
                          else "Tick exactly one search to view it.")

    def _history_open(self):
        """Open the first link of the search that is being viewed."""
        self._open_from_text(self.hist_out.get("1.0", "end"))

    def _history_rerun(self):
        chosen = self._history_selected()
        if len(chosen) != 1:
            self._history_say("Tick exactly one search to re-run it.")
            return
        if self.running or self.name_running:
            self._history_say("A scan is running. Stop it first.")
            return
        self.entry.delete(0, "end")
        self.entry.insert(0, chosen[0]["username"])
        self._close_history_page()
        self.start()

    def _history_compare(self):
        chosen = self._history_selected()
        self._history_say(tools.compare_runs(chosen[0], chosen[1]) if len(chosen) == 2
                          else "Tick exactly two searches to compare them.")

    def _history_delete(self):
        chosen = self._history_selected()
        if not chosen:
            self._history_say("Tick the searches you want to delete.")
            return
        tools.delete_history([entry["id"] for entry in chosen])
        self._history_refresh()
        self._history_say("Deleted %d search(es)." % len(chosen))

    def _history_clear(self):
        if messagebox.askyesno(APP_NAME, "Delete the whole history?", parent=self):
            tools.clear_history()
            self._history_refresh()
            self._history_say("History cleared.")

    # ---- Settings window
    def open_settings(self):
        if self._alive(self._set_win):
            self._set_win.lift()
            return
        win = self._top(f"Settings - {APP_NAME}", 580, 400)
        self._set_win = win
        box = ctk.CTkFrame(win, fg_color=BG)
        box.pack(fill="both", expand=True, padx=24, pady=20)
        ctk.CTkLabel(box, text="Settings", font=ctk_font(22, "bold"),
                     text_color=TEXT, fg_color=BG).pack(anchor="w")

        ctk.CTkLabel(box, text="PROXY", text_color=MUTED, fg_color=BG,
                     font=ctk_font(15, "bold")).pack(anchor="w", pady=(18, 4))
        pe = ctk.CTkEntry(box, height=38, fg_color="#0c0e14", border_color=BORDER, text_color=TEXT,
                          placeholder_text="http://127.0.0.1:8080   or   socks5://127.0.0.1:9050")
        pe.pack(fill="x")
        if self.proxy:
            pe.insert(0, self.proxy)
        ctk.CTkLabel(box, text="Leave empty for a direct connection. SOCKS needs:  pip install requests[socks]",
                     text_color=MUTED, fg_color=BG, font=ctk_font(15),
                     wraplength=520, justify="left").pack(anchor="w", pady=(6, 8))
        trow = ctk.CTkFrame(box, fg_color=BG)
        trow.pack(fill="x")
        msg = ctk.CTkLabel(trow, text="", text_color=MUTED, fg_color=BG, font=ctk_font(16))

        def valid_proxy(p):
            return (not p) or bool(re.match(r"^(https?|socks4|socks5h?)://\S+$", p))

        def test():
            p = pe.get().strip()
            if not valid_proxy(p):
                msg.configure(text="Invalid format. Example: http://127.0.0.1:8080", text_color=RED)
                return
            msg.configure(text="Testing...", text_color=MUTED)

            def run():
                try:
                    proxies = {"http": p, "https": p} if p else None
                    ip = requests.get("https://api.ipify.org", proxies=proxies, timeout=10).text.strip()
                    text, color = f"OK - sites will see IP: {ip}", GREEN
                except Exception as ex:
                    text, color = f"Failed ({type(ex).__name__})", RED
                self.after(0, lambda: self._alive(win) and msg.configure(text=text, text_color=color))

            threading.Thread(target=run, daemon=True).start()

        self._small_btn(trow, "Test", test, width=80).pack(side="left")
        msg.pack(side="left", padx=12)

        ctk.CTkLabel(box, text="NOTIFICATIONS", text_color=MUTED, fg_color=BG,
                     font=ctk_font(15, "bold")).pack(anchor="w", pady=(22, 4))
        sound = ctk.CTkSwitch(box, text="Sound and taskbar flash when a scan finishes", text_color=TEXT,
                              progress_color=ACCENT, font=ctk_font(16), bg_color=BG)
        sound.pack(anchor="w")
        if self.sound_on:
            sound.select()

        def save():
            p = pe.get().strip()
            if not valid_proxy(p):
                msg.configure(text="Invalid proxy format. Example: http://127.0.0.1:8080", text_color=RED)
                return
            self.proxy = p
            self.sound_on = bool(sound.get())
            self._save_config()
            win.destroy()

        ctk.CTkButton(box, text="Save", width=110, height=38, fg_color=ACCENT, hover_color="#1f6fe0",
                      font=ctk_font(15, "bold"), command=save).pack(anchor="e", side="bottom")

    def _link_row(self, parent, title, url, icon):
        frame = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=10, border_width=1, border_color=BORDER)
        frame.pack(fill="x", pady=4)
        frame.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(frame, image=icon, text="", fg_color=CARD).grid(row=0, column=0, padx=(14, 12), pady=8)
        mid = tk.Frame(frame, bg=CARD, bd=0, highlightthickness=0)
        mid.grid(row=0, column=1, sticky="w")
        tk.Label(mid, text=title, fg=TEXT, bg=CARD, font=tk_font(13, "bold"), anchor="w", bd=0).pack(anchor="w")
        link = tk.Label(mid, text=short_url(url), fg=ACCENT, bg=CARD, cursor="hand2",
                        font=tk_font(12), anchor="w", bd=0)
        link.pack(anchor="w")
        link.bind("<Button-1>", lambda e: webbrowser.open(url))
        ctk.CTkButton(frame, text="Open", width=72, height=32, fg_color=CARD_HI, hover_color="#202638",
                      command=lambda: webbrowser.open(url)).grid(row=0, column=2, padx=12)

    # =====================================================================
    # NAME SEARCH  |  display name -> accounts per platform
    # The username mode above is untouched: this mode has its own queue,
    # its own rows and its own export, and only shares the entry box,
    # the Search / Stop buttons, the progress bar and the status line.
    # =====================================================================

    def start_tool(self):
        """One of the four extra lookups: read the box, run it, show the result."""
        value = self.entry.get().strip()
        if not value:
            return
        self.tool_panel.out.delete("1.0", "end")
        self.search_btn.configure(state="disabled")
        self.status_lbl.configure(text="Checking...")
        tool_tabs.run_in_thread(
            self.mode, value,
            on_text=lambda text: self.after(0, lambda: self._tool_show(text)),
            on_done=lambda: self.after(0, self._tool_done))

    def _tool_show(self, text):
        try:
            insert_rtl(self.tool_panel.out, text)
        except Exception:
            pass

    def _tool_done(self):
        try:
            self.search_btn.configure(state="normal")
            self.status_lbl.configure(text="Done  |  Enter to check again")
        except Exception:
            pass

    # =====================================================================
    # GITHUB  |  the same value, looked up on GitHub's own API
    # ---------------------------------------------------------------------
    # The username tab gets the exact username: login, name, company,
    # location, bio, repos, followers, created. The name tab gets the name
    # searched as a GitHub profile name. Both are public reads; without a
    # GITHUB_TOKEN the limit is 60 an hour, and a rate limit is shown as a
    # rate limit instead of "no account".
    # =====================================================================
    def _github_user_begin(self, user):
        try:
            self.gh_box.pack_forget()
            self.gh_out.delete("1.0", "end")
            self.gh_url = ""
        except Exception:
            pass
        threading.Thread(target=self._github_user_worker, args=(user,), daemon=True).start()

    def _github_user_worker(self, user):
        """Background thread: ask GitHub, hand the text to the UI thread."""
        try:
            import github_intel
        except Exception as e:
            self.q.put(("github_user", ("github_intel.py is not next to app.py (%s)\n"
                                        "copy it there and search again" % e, None)))
            return
        try:
            res = github_intel.lookup_user(user)
            text = github_intel.format_user(res)
        except Exception as e:
            res, text = None, "=== github: %s ===\nfailed: %s: %s" % (user, type(e).__name__, e)
        self.q.put(("github_user", (text, res)))

    def _on_github_user(self, data):
        text, res = data if isinstance(data, tuple) else (str(data), None)
        try:
            self.gh_out.delete("1.0", "end")
            insert_rtl(self.gh_out, text or "")
            url = ""
            if isinstance(res, dict) and isinstance(res.get("user"), dict):
                url = res["user"].get("html_url") or ""
            self.gh_url = url
            self.gh_open_btn.configure(state="normal" if is_web_link(url) else "disabled")
            # GitHub keeps its place in the list: the card opens under the
            # GitHub row itself, not above the social platforms
            anchor = None
            for key, row in self.pinned_rows.items():
                if key.lower() == "github":
                    anchor = row["frame"]
            if anchor is not None:
                self.gh_box.pack(fill="x", pady=(2, 6), after=anchor)
            else:
                self.gh_box.pack(fill="x", pady=(6, 2), before=self.social_hdr)
        except Exception:
            pass

    def _github_name_begin(self, name):
        try:
            self.gh_name_box.pack_forget()
            for w in list(self.gh_name_rows.winfo_children()):
                w.destroy()
            self.gh_name_head.configure(text="GITHUB  |  name search")
        except Exception:
            pass
        threading.Thread(target=self._github_name_worker, args=(name,), daemon=True).start()

    def _github_name_worker(self, name):
        try:
            import github_intel
        except Exception as e:
            self.name_q.put(("github_name", ({"ok": False,
                            "error": "github_intel.py is not next to app.py (%s)" % e}, name)))
            return
        try:
            res = github_intel.search_users(name)
        except Exception as e:
            res = {"ok": False, "error": "failed: %s: %s" % (type(e).__name__, e)}
        self.name_q.put(("github_name", (res, name)))

    def _on_github_name(self, data):
        res, name = data if isinstance(data, tuple) else (data, "")
        try:
            for w in list(self.gh_name_rows.winfo_children()):
                w.destroy()
            if not res.get("ok"):
                self.gh_name_head.configure(
                    text="GITHUB  |  name search: %s" % (res.get("error") or "no answer"))
                self._pack_gh_name()
                return
            items = res.get("items") or []
            total = res.get("total") or len(items)
            self.gh_name_head.configure(
                text="GITHUB  |  name search for \"%s\": %d of %d user(s) whose profile name matches"
                     % (name, len(items), total))
            for item in items:
                self._link_row(self.gh_name_rows,
                               "%s   (%s)" % (item.get("login"), item.get("type") or "User"),
                               item.get("html_url") or "", self.web_icon)
            self._pack_gh_name()
        except Exception:
            pass

    def _pack_gh_name(self):
        """GitHub keeps its place in the name list: the card opens under its row."""
        row = self.name_platform_rows.get("github")
        if row is not None:
            self.gh_name_box.pack(fill="x", pady=(2, 6), after=row["frame"])
        else:
            self.gh_name_box.pack(fill="x", pady=(6, 2), before=self.name_social_hdr)

    # =====================================================================
    # USERNAME GENERATOR  |  one name -> the handles worth trying
    # =====================================================================
    def open_generator(self):
        name = self.entry.get().strip()
        if not name:
            self.status_lbl.configure(text="Type a display name first")
            return
        candidates = name_generate(name)
        if not candidates:
            self.status_lbl.configure(text="Nothing could be built from that name")
            return
        win = ctk.CTkToplevel(self)
        win.title("Username generator")
        win.geometry("540x600")
        win.configure(fg_color=BG)
        win.transient(self)
        ctk.CTkLabel(win, text='Usernames from "%s"' % name, text_color=TEXT, fg_color=BG,
                     font=ctk_font(19, "bold")).pack(anchor="w", padx=16, pady=(14, 2))
        ctk.CTkLabel(win, text="%d built. Untick anything you do not want, then check the rest."
                     % len(candidates), text_color=MUTED, fg_color=BG,
                     font=ctk_font(14)).pack(anchor="w", padx=16)
        box = ctk.CTkScrollableFrame(win, fg_color=CARD, border_width=1, border_color=BORDER)
        box.pack(fill="both", expand=True, padx=16, pady=10)
        checks = []
        for value in candidates:
            var = tk.BooleanVar(value=True)
            ctk.CTkCheckBox(box, text=value, variable=var, font=ctk_font(15),
                            text_color=TEXT, fg_color=ACCENT, border_color=BORDER,
                            hover_color=CARD_HI).pack(anchor="w", pady=2)
            checks.append((value, var))
        bar = ctk.CTkFrame(win, fg_color=BG)
        bar.pack(fill="x", padx=16, pady=(0, 12))

        def start():
            chosen = [v for v, var in checks if var.get()]
            win.destroy()
            if chosen:
                self._start_generated(chosen)
            else:
                self.status_lbl.configure(text="Nothing ticked")

        sized(ctk.CTkButton(bar, text="Check selected", width=150, height=34, fg_color=ACCENT,
                      hover_color="#1f6fe0", font=ctk_font(15, "bold"),
                      command=start), 150, 34, 15).pack(side="right")
        self._small_btn(bar, "Cancel", win.destroy, width=90).pack(side="right", padx=(0, 8))
        win.after(120, win.lift)

    def _start_generated(self, chosen):
        """Run the ticked handles through the same checker, grouped per handle."""
        if self.name_running:
            self.status_lbl.configure(text="Stop the running search first")
            return
        self._build_name_rows()
        self.name_stop.clear()
        self.name_running = True
        self.search_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.bar.set(0)
        self.status_lbl.configure(text="Checking %d generated usernames..." % len(chosen))
        threading.Thread(target=self._generated_worker, args=(chosen,), daemon=True).start()

    def _generated_worker(self, chosen):
        self.name_q.put(("cand_plan", chosen))
        sites = dict(self.sites.items())
        threads = int(self.threads.get())
        proxy = self.proxy.strip() or None
        for index, candidate in enumerate(chosen, start=1):
            if self.name_stop.is_set():
                break
            self.name_q.put(("cand_start", (candidate, index, len(chosen))))

            def found(site, url, uname):
                self.name_q.put(("cand_found", (site, url, uname)))

            def progress(done, total, i=index):
                self.name_q.put(("cand_progress", (i, len(chosen), done, total)))

            summary = name_check_candidate(
                candidate, sites, stop_event=self.name_stop, threads=threads, proxy=proxy,
                on_found=found, on_progress=progress)
            self.name_q.put(("cand_summary", summary))
        self.name_q.put(("stopped" if self.name_stop.is_set() else "done", None))

    # =====================================================================
    # REPORT  |  one HTML file for the whole run, Arabic RTL
    # =====================================================================
    def export_report(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".html", initialfile="zeroxslam-report.html",
            filetypes=[("HTML", "*.html")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self._report_html())
            self.status_lbl.configure(text="Report saved  |  %s" % path)
        except Exception as e:
            messagebox.showerror(APP_NAME, "Could not save the report:\n%s" % e)

    def _tool_text(self):
        try:
            return self.tool_panel.out.get("1.0", "end").strip()
        except Exception:
            return ""

    def _report_html(self):
        """Every tab's result in one RTL page: what was checked, what came back, when."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M")
        esc = html.escape

        def table(rows, head):
            if not rows:
                return '<p class="none">لا يوجد شيء في هذا القسم.</p>'
            out = ['<table><tr>' + "".join("<th>%s</th>" % esc(h) for h in head) + "</tr>"]
            for row in rows:
                out.append("<tr>" + "".join("<td>%s</td>" % esc(str(c)) for c in row) + "</tr>")
            out.append("</table>")
            return "".join(out)

        user_rows = [(k, v.get("status", ""), v.get("url", ""))
                     for k, v in sorted(self.results.items())]
        name_rows = [(r.get("platform", ""), r.get("name", ""), r.get("handle", ""),
                      r.get("url", ""), r.get("check", "")) for r in self.name_results]
        site_rows = [(r.get("site", ""), r.get("username", ""), r.get("url", ""))
                     for r in self.name_site_results]
        tool_text = self._tool_text()
        unknown = getattr(self, "unknown_n", 0)

        parts = [
            "<!DOCTYPE html><html lang=\"ar\" dir=\"rtl\"><head><meta charset=\"utf-8\">",
            "<title>تقرير zeroxslam OSINT</title><style>",
            "body{background:#0c0e14;color:#e6e9f0;font-family:'Segoe UI',Tahoma,Arial,sans-serif;",
            "margin:0;padding:28px 32px;line-height:1.7}h1{font-size:26px;margin:0 0 4px}",
            "h2{font-size:19px;margin:26px 0 8px;color:#4a9bff;border-bottom:1px solid #232838;padding-bottom:6px}",
            ".meta{color:#9aa3b5;font-size:14px}table{width:100%;border-collapse:collapse;font-size:14px}",
            "th,td{text-align:right;padding:7px 10px;border-bottom:1px solid #1b2030;vertical-align:top}",
            "th{color:#9aa3b5;font-weight:600}td{color:#e6e9f0;direction:ltr;text-align:right}",
            ".none{color:#9aa3b5;font-size:14px}pre{background:#12151f;border:1px solid #232838;",
            "border-radius:8px;padding:12px;white-space:pre-wrap;direction:ltr;text-align:left;font-size:13px}",
            "</style></head><body>",
            "<h1>تقرير zeroxslam OSINT</h1>",
            '<div class="meta">التاريخ: %s &nbsp;|&nbsp; عدد المواقع: %d &nbsp;|&nbsp; '
            'مواقع غير متحقق منها: %d</div>' % (esc(now), SITE_COUNT,
                                                 len(getattr(self, "unverified", ()))),
            "<h2>بحث اليوزر</h2>",
            '<div class="meta">اليوزر: %s &nbsp;|&nbsp; النتائج: %d &nbsp;|&nbsp; '
            'غير معروف: %d</div>' % (esc(self.username or "-"), len(user_rows), unknown),
            table(user_rows, ["الموقع", "الحالة", "الرابط"]),
            "<h2>بحث الاسم</h2>",
            table(name_rows, ["المنصة", "الاسم", "اليوزر", "الرابط", "الفحص"]),
            table(site_rows, ["الموقع", "اليوزر", "الرابط"]),
            "<h2>جيت هاب</h2>",
        ]
        gh = ""
        try:
            gh = self.gh_out.get("1.0", "end").strip()
        except Exception:
            pass
        parts.append("<pre>%s</pre>" % esc(gh) if gh else '<p class="none">لا يوجد بحث جيت هاب.</p>')
        link_res = getattr(self, "link_result", None)
        if link_res:
            c = link_res.get("counts", {})
            parts.append("<h2>فحص اللينكات</h2>")
            parts.append('<div class="meta">%d لينك &nbsp;|&nbsp; شغال %d &nbsp;|&nbsp; '
                         '404 %d &nbsp;|&nbsp; محجوب %d &nbsp;|&nbsp; غير ذلك %d</div>'
                         % (link_res.get("checked", 0), c.get("works", 0), c.get("gone", 0),
                            c.get("blocked", 0), c.get("other", 0)))
            parts.append(table([(r["url"], r["state"], r["http"], r["note"])
                                for r in link_res.get("rows", [])],
                               ["الرابط", "الحالة", "HTTP", "ملاحظة"]))
        parts.append("<h2>تاب الأدوات (IP / دومين / إيميل / تليفون)</h2>")
        parts.append("<pre>%s</pre>" % esc(tool_text) if tool_text
                     else '<p class="none">لا يوجد نتيجة من تاب الأدوات.</p>')
        parts.append("</body></html>")
        return "\n".join(parts)

    # =====================================================================
    # RECURSIVE  |  the links inside a found page, checked one level deeper
    # ---------------------------------------------------------------------
    # A found profile often links to the same person elsewhere. Those links
    # are read off the page, the handle is taken from the link, and the same
    # checker runs it on that site. One level only, a hard cap on how many
    # handles are tried, and a handle that was already checked is skipped, so
    # it cannot loop.
    # =====================================================================
    REC_DEPTH = 2
    REC_MAX_SEEDS = 8
    REC_MAX_JOBS = 30

    def _recursive_begin(self):
        seeds = [v.get("url", "") for v in self.results.values()
                 if v.get("status") == "found" and v.get("url")]
        seeds = [u for u in dict.fromkeys(seeds) if u][:self.REC_MAX_SEEDS]
        if not seeds:
            self.status_lbl.configure(text="Depth 2: nothing found to read")
            return
        self.status_lbl.configure(text="Depth 2: reading %d found page(s)..." % len(seeds))
        threading.Thread(target=self._recursive_worker, args=(seeds,), daemon=True).start()

    def _recursive_worker(self, seeds):
        # every host in data.json, so a link can be tied back to a site
        hosts = {}
        for name, info in self.sites.items():
            if not isinstance(info, dict):
                continue
            main = str(info.get("urlMain") or info.get("url") or "")
            host = urllib.parse.urlsplit(main).netloc.lower()
            if host.startswith("www."):
                host = host[4:]
            if host:
                hosts.setdefault(host, name)
        proxy = self.proxy.strip() or None
        seen = {(n.lower(), str(self.username).lower()) for n in self.sites}
        jobs = []
        for url in seeds:
            if self.stop_evt.is_set():
                break
            try:
                page = requests.get(url, headers={"User-Agent": "Mozilla/5.0"},
                                    timeout=10).text[:400000]
            except Exception:
                continue
            for m in re.finditer(r'https?://([^/"\'\s<>]+)(/[^\s"\'<>]*)', page):
                host = m.group(1).lower()
                if host.startswith("www."):
                    host = host[4:]
                site = hosts.get(host)
                if not site:
                    continue
                handle = m.group(2).strip("/").split("/")[0].split("?")[0].split("#")[0]
                if not re.fullmatch(r"[A-Za-z0-9._-]{3,30}", handle or ""):
                    continue
                key = (site.lower(), handle.lower())
                if key in seen:
                    continue
                seen.add(key)
                jobs.append((site, handle))
                if len(jobs) >= self.REC_MAX_JOBS:
                    break
            if len(jobs) >= self.REC_MAX_JOBS:
                break
        self.q.put(("recursive_info", len(jobs)))
        for index, (site, handle) in enumerate(jobs, start=1):
            if self.stop_evt.is_set():
                break
            self.q.put(("recursive_progress", (index, len(jobs))))
            try:
                res = check_site(site, self.sites[site], handle, proxy=proxy)
            except Exception:
                continue
            self.q.put(("recursive", (site, handle, res)))

    def _on_recursive(self, data):
        site, handle, res = data
        if res[2] != "found":
            return
        key = "%s [%s] depth 2" % (site, handle)
        if key in self.results:
            return
        self.results[key] = {"status": "found", "url": res[1]}
        w = self._make_row(self.other_box, "%s   @%s   (depth 2)" % (site, handle), self.other_icon)
        self._set_row(w, "found", res[1])
        self.other_rows.append(w)
        self.other_hdr.configure(text="OTHER PLATFORMS  |  %d found" % len(self.other_rows))

    # =====================================================================
    # LINK CHECK  |  open every URL the run produced and record what came back
    # ---------------------------------------------------------------------
    # A row saying "found" is the checker's opinion. This step opens the page
    # itself: 200 with a page counts as working, a 404 counts as gone, and a
    # 403, a captcha or a login wall counts as blocked, never as working.
    # =====================================================================
    def _found_urls(self):
        urls = [v.get("url", "") for v in self.results.values()
                if v.get("status") == "found" and v.get("url")]
        urls += [r.get("url", "") for r in self.name_site_results if r.get("url")]
        return [u for u in dict.fromkeys(urls) if u]

    def verify_links(self):
        urls = self._found_urls()
        if not urls:
            self.status_lbl.configure(text="No links to check yet  |  run a search first")
            return
        self.status_lbl.configure(text="Opening %d link(s)..." % len(urls))
        threading.Thread(target=self._links_worker, args=(urls,), daemon=True).start()

    def _links_worker(self, urls):
        try:
            import link_check
        except Exception as e:
            self.q.put(("links", ("link_check.py is not next to app.py (%s)" % e, None)))
            return
        try:
            res = link_check.check_links(urls, threads=int(self.threads.get()))
            self.q.put(("links", (link_check.format_report(res), res)))
        except Exception as e:
            self.q.put(("links", ("link check failed: %s: %s" % (type(e).__name__, e), None)))

    def _on_links(self, data):
        text, res = data if isinstance(data, tuple) else (str(data), None)
        self.link_result = res
        if res:
            c = res.get("counts", {})
            self.status_lbl.configure(
                text="Links: %d checked  |  works %d  |  404 %d  |  blocked %d  |  other %d"
                     % (res.get("checked", 0), c.get("works", 0), c.get("gone", 0),
                        c.get("blocked", 0), c.get("other", 0)))
        else:
            self.status_lbl.configure(text="Link check did not run")
        win = ctk.CTkToplevel(self)
        win.title("Link check")
        win.geometry("820x520")
        win.configure(fg_color=BG)
        win.transient(self)
        ctk.CTkLabel(win, text="Every link opened for real", text_color=TEXT, fg_color=BG,
                     font=ctk_font(18, "bold")).pack(anchor="w", padx=16, pady=(12, 4))
        out = ctk.CTkTextbox(win, fg_color=CARD, text_color=TEXT, border_width=1,
                             border_color=BORDER, font=mono_font(13), wrap="none")
        out.pack(fill="both", expand=True, padx=16, pady=(0, 12))
        insert_rtl(out, text or "")
        win.after(120, win.lift)

    # =====================================================================
    # AI SUMMARY  |  Gemini, and a clean answer when there is no key
    # =====================================================================
    def ai_summary(self):
        if not self.results and not self.name_results:
            self.status_lbl.configure(text="Run a search first")
            return
        key = (os.environ.get("GEMINI_API_KEY") or "").strip()
        if not key:
            self.status_lbl.configure(text="No GEMINI_API_KEY  |  the summary is off, everything else works")
            messagebox.showinfo(
                APP_NAME,
                "The AI summary needs a Gemini key in the environment variable "
                "GEMINI_API_KEY.\n\nNothing else depends on it: the search, the rows and "
                "the report work without it.")
            return
        self.status_lbl.configure(text="Asking Gemini for a summary...")
        threading.Thread(target=self._summary_worker, args=(key,), daemon=True).start()

    def _summary_lines(self):
        lines = ["username: %s" % (self.username or "-"),
                 "sites checked: %d" % SITE_COUNT]
        for k, v in sorted(self.results.items()):
            lines.append("%s\t%s\t%s" % (k, v.get("status", ""), v.get("url", "")))
        for row in self.name_results:
            lines.append("%s\t%s\t%s" % (row.get("platform", ""), row.get("handle", ""),
                                           row.get("url", "")))
        for row in self.name_site_results:
            lines.append("%s\t%s\t%s" % (row.get("site", ""), row.get("username", ""),
                                           row.get("url", "")))
        return "\n".join(lines)

    def _summary_worker(self, key):
        prompt = ("أنت محلل OSINT. لخص نتيجة البحث دي في 5 سطور عربي مصري بسيط: "
                  "أهم الحسابات اللي اتلقت، وإيه اللي مش متأكد منه، وخطوة واحدة يقترحها. "
                  "ماتخترعش أي حساب مش موجود في البيانات.\n\n" + self._summary_lines())
        body = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
        url = ("https://generativelanguage.googleapis.com/v1beta/models/"
               "gemini-2.0-flash:generateContent?key=" + urllib.parse.quote(key))
        text, error = "", ""
        try:
            req = urllib.request.Request(url, data=body,
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=45) as r:
                data = json.loads(r.read().decode("utf-8"))
            text = (data["candidates"][0]["content"]["parts"][0]["text"] or "").strip()
        except urllib.error.HTTPError as e:
            error = "Gemini said %d: %s" % (e.code, e.reason)
        except Exception as e:
            error = "Could not reach Gemini: %s: %s" % (type(e).__name__, e)
        self.q.put(("summary", (text, error)))

    def _on_summary(self, data):
        text, error = data
        self.status_lbl.configure(text="Summary ready" if text else (error or "No summary"))
        win = ctk.CTkToplevel(self)
        win.title("AI summary")
        win.geometry("720x420")
        win.configure(fg_color=BG)
        win.transient(self)
        ctk.CTkLabel(win, text="AI summary  |  Gemini", text_color=TEXT, fg_color=BG,
                     font=ctk_font(18, "bold")).pack(anchor="w", padx=16, pady=(12, 4))
        out = ctk.CTkTextbox(win, fg_color=CARD, text_color=TEXT, border_width=1,
                             border_color=BORDER, font=mono_font(14), wrap="word")
        out.pack(fill="both", expand=True, padx=16, pady=(0, 12))
        insert_rtl(out, text or error or "")
        win.after(120, win.lift)

    def _set_mode(self, value):
        mode = "username"
        for key, label in MODE_LABELS.items():
            if label == value:
                mode = key
                break
        if mode == self.mode:
            return
        stopped_note = False
        if self.running or self.name_running:
            # A tab always switches. If a scan is still going it is stopped
            # where it stands and what it already found stays on its own tab,
            # so no tab can ever look frozen.
            self.stop_evt.set()
            self.name_stop.set()
            self.running = False
            self.name_running = False
            stopped_note = True
        self.mode = mode
        if getattr(self, "mode_switch", None) is not None:
            self.mode_switch.set(MODE_LABELS.get(mode, "Username lookup"))
        self.entry.delete(0, "end")
        self.bar.set(0)
        if mode in tool_tabs.MODES:
            self.opts.pack_forget()
            self.name_opts.pack_forget()
            self.tool_opts.pack(fill="x", padx=16, pady=(0, 14))
            self.scroll.pack_forget()
            self.name_scroll.pack_forget()
            self.subtitle.configure(text=tool_tabs.MODE_STATUS[mode])
            self.entry.configure(placeholder_text=tool_tabs.MODE_HINT[mode])
            self.tool_panel.out.delete("1.0", "end")
            self.tool_panel.pack(fill="both", expand=True)
            self.status_lbl.configure(
                text=("Scan stopped when you switched tabs  |  " if stopped_note else "")
                     + "Ready  |  Enter to check")
            return
        self.tool_panel.pack_forget()
        self.tool_opts.pack_forget()
        if mode == "name":
            self.subtitle.configure(
                text="Name search  |  the same name as usernames on %d sites" % SITE_COUNT)
            self.entry.configure(placeholder_text="Enter a display name")
            self.opts.pack_forget()
            self.name_opts.pack(fill="x", padx=16, pady=(0, 8))
            self.scroll.pack_forget()
            self.name_scroll.pack(fill="both", expand=True)
            self.status_lbl.configure(
                text=("Scan stopped when you switched tabs  |  " if stopped_note else "")
                     + "Ready  |  Enter to search  |  Esc stop")
        else:
            self.subtitle.configure(
                text=f"Username lookup  |  {len(self.sites)} platforms")
            self.entry.configure(placeholder_text="Enter a username (without @)")
            self.name_opts.pack_forget()
            self.opts.pack(fill="x", padx=16, pady=(0, 14))
            self.name_scroll.pack_forget()
            self.scroll.pack(fill="both", expand=True)
            self.status_lbl.configure(
                text=("Scan stopped when you switched tabs  |  " if stopped_note else "")
                     + "Ready  |  Ctrl+E export  |  Ctrl+H history  |  Esc stop")

    # ---- rows
    def _build_name_rows(self):
        for w in list(self.name_account_rows):
            w["frame"].destroy()
        for w in list(self.name_platform_rows.values()):
            w["frame"].destroy()
        self.name_account_rows = []
        self.name_platform_rows = {}
        self.name_handle_rows = {}
        self.name_results = []
        self.name_candidates = []
        self.name_cand_seen = set()
        for w in list(self.name_cand_rows):
            try:
                w["frame"].destroy()
            except Exception:
                pass
        self.name_cand_rows = []
        if self.name_cand_box is not None:
            try:
                self.name_cand_box.destroy()
            except Exception:
                pass
            self.name_cand_box = None
        self.name_platform_stats = {}
        self.name_notes = {}
        self.name_ignored = []
        self._build_name_site_rows()
        for key, pinned in NAME_ORDER:
            w = self._make_row(self.name_box, pinned, self.icons.get(pinned, self.other_icon))
            self._set_row(w, "waiting")
            w["last"] = w["frame"]
            self.name_platform_rows[key] = w

    def _name_state(self, key, text, color, note=""):
        if len(note) > 68:                      # one line per row; the export keeps it all
            note = note[:65] + "..."
        w = self.name_platform_rows.get(key)
        if w:
            w["status"].configure(text=text, fg=color)
            w["link"].configure(text=note, fg=color if note else ACCENT)

    @staticmethod
    def _name_stage_text(stats):
        """What each stage did, in full: the engines first, then the platform's own pages."""
        if not stats:
            return ""
        ok = stats.get("ok") or []
        dead = stats.get("dead") or []
        left = "engines: "
        if stats.get("results"):
            left += "%d result(s) from %s" % (stats["results"], ", ".join(ok) or "?")
        else:
            left += "no results"
        if dead:
            left += "  |  refused: " + ", ".join(dead)
        if stats.get("flaky"):
            left += "  |  stopped answering: " + ", ".join(stats["flaky"])
        if stats.get("missing"):
            left += "  |  NO ANSWER from " + ", ".join(stats["missing"])
        right = "direct: %d handle(s) read" % stats.get("direct", 0)
        if stats.get("direct_refused"):
            right += "  |  could not read: " + "; ".join(stats["direct_refused"][:3])
        return left + "  ||  " + right

    @staticmethod
    def _name_stage_short(stats):
        """The same, squeezed into the one line a platform row has room for."""
        if not stats:
            return ""
        dead = stats.get("dead") or []
        refused = stats.get("direct_refused") or []
        return "engines %d%s  |  direct %d%s" % (
            stats.get("results", 0), (" (%d refused)" % len(dead)) if dead else "",
            stats.get("direct", 0), (" (%d refused)" % len(refused)) if refused else "")

    @staticmethod
    def _name_counts_text(stats):
        """What one platform's row stands on: asked, checked, matched, dropped."""
        if not stats:
            return ""
        parts = []
        if stats.get("queries"):
            parts.append("%d quer%s" % (stats["queries"],
                                        "y" if stats["queries"] == 1 else "ies"))
        if stats.get("results"):
            parts.append("%d result(s)" % stats["results"])
        if stats.get("checked"):
            parts.append("%d handle(s) checked" % stats["checked"])
        if stats.get("directory"):
            parts.append("%d listed in Facebook's name directory" % stats["directory"])
        if stats.get("matched"):
            parts.append("%d carried the name" % stats["matched"])
        if stats.get("name_missed"):
            parts.append("%d rejected on the name" % stats["name_missed"])
        if stats.get("direct"):
            parts.append("%d read on the site" % stats["direct"])
        if stats.get("dropped"):
            parts.append("%d dead link(s) dropped" % stats["dropped"])
        if stats.get("proxy_queries"):
            parts.append("%d quer%s via proxy, %d proxy(ies) dropped"
                         % (stats["proxy_queries"],
                            "y" if stats["proxy_queries"] == 1 else "ies",
                            stats.get("proxy_dead", 0)))
        return ", ".join(parts)

    @staticmethod
    def _name_check_word(text):
        if text.startswith("dead"):
            return "Dead link", RED
        if text == "OK":
            return "Link OK", GREEN
        if text.startswith("reachable"):
            return "Login wall", AMBER
        if text.startswith("rate limited"):
            return "Rate limited", AMBER
        return "Unchecked", MUTED

    def _name_add_account(self, key, account):
        entry = self.name_platform_rows.get(key)
        if not entry:
            return
        pinned = dict(NAME_ORDER)[key]
        title = account["name"] or account["handle"]
        w = self._make_row(self.name_box, "%s   @%s" % (title, account["handle"]), self.icons[pinned])
        w["frame"].pack_configure(after=entry["last"])      # keep it under its own platform
        entry["last"] = w["frame"]
        self._set_row(w, "found", account["url"])
        if not self.name_chk.get():
            w["status"].configure(text="Found", fg=GREEN)
        self.name_account_rows.append(w)
        self._name_badge(w, "found via %s" % account.get("engine", "search"))
        self.name_handle_rows[(key, account["handle"])] = w
        account["source"] = "platform"
        self.name_results.append(account)

    def _name_add_candidates(self, key, cands):
        """Handles an engine named but never showed a profile page for.

        These are not accounts and they are never given a profile URL: each row
        shows the handle, the page that named it, and says it is unconfirmed.
        """
        if not cands:
            return
        if self.name_cand_box is None:
            self.name_cand_box = ctk.CTkFrame(self.name_box, fg_color=BG)
            self.name_cand_box.pack(fill="x", pady=(10, 2))
            ctk.CTkLabel(self.name_cand_box,
                         text="CANDIDATES  |  named by an engine, no profile page seen",
                         text_color=AMBER, font=ctk_font(12, "bold"),
                         anchor="w").pack(anchor="w", padx=2, pady=(0, 2))
        pinned = dict(NAME_ORDER).get(key, key)
        added = 0
        for cand in cands:
            handle = cand["handle"]
            dedupe = (key, handle.lower())
            if dedupe in self.name_cand_seen or (key, handle) in self.name_handle_rows:
                continue
            self.name_cand_seen.add(dedupe)
            w = self._make_row(self.name_cand_box,
                               "%s   @%s" % (cand.get("name") or handle, handle),
                               self.icons.get(pinned, self.other_icon))
            w["status"].configure(text="Unconfirmed", fg=AMBER)
            w["url"] = cand.get("source_url") or ""
            domain = urllib.parse.urlsplit(w["url"]).netloc
            w["link"].configure(text="named on %s" % (domain or "an engine page"))
            w["open"].configure(text="Source")
            w["copy"].pack_forget()
            self._name_badge(w, "the engines named @%s on that page; no profile page was read"
                             % handle, AMBER)
            self.name_cand_rows.append(w)
            self.name_candidates.append(cand)
            added += 1
        if added:
            note = self.name_notes.get(key) or ""
            self.name_notes[key] = (note + "  ||  " if note else "") + \
                "%d unconfirmed candidate(s) named by an engine" % len(
                    [c for c in self.name_candidates if c["platform"] == key])

    # ---- run
    def start_name(self):
        if self.name_running:
            return
        name = self.entry.get().strip()
        if not name:
            self.status_lbl.configure(text="Type a display name first")
            return
        limit = int(round(self.name_limit.get()))
        global NAME_PROXY
        NAME_PROXY = (self.proxy or "").strip() or None      # Settings -> proxy
        self._build_name_rows()
        self._github_name_begin(name)
        self.name_stop.clear()
        self.name_running = True
        self.search_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.bar.set(0)
        self.status_lbl.configure(text=f"Searching {name} ...")
        threading.Thread(target=self._name_worker,
                         args=(name, limit, bool(self.name_chk.get()),
                               int(round(self.name_cands.get()))),
                         daemon=True).start()

    def stop_name(self):
        if not self.name_running:
            return
        self.name_stop.set()
        self.status_lbl.configure(text="Stopping...")

    def _name_worker(self, name, limit, verify, candidates):
        """Background thread: never touches widgets, only puts events on name_q."""
        total = len(NAME_ORDER)
        self.name_signatures = {}
        self.name_dead_sources = set()          # a source that refuses is not asked again
        self.name_refusals = []
        self.name_last_source = ""
        self.name_last_answered = False
        for index, (platform, _pinned) in enumerate(NAME_ORDER):
            if self.name_stop.is_set():
                self.name_q.put(("stopped", None))
                return
            if index and NAME_SEARCH_DELAY > 0:
                waited = 0.0
                while waited < NAME_SEARCH_DELAY:
                    if self.name_stop.is_set():
                        self.name_q.put(("stopped", None))
                        return
                    time.sleep(0.2)
                    waited += 0.2

            self.name_q.put(("searching", (platform, index, total)))
            rows, source, state, detail, stats = self._name_platform_search(
                platform, name, limit, verify, candidates)
            if state == "stopped":
                self.name_q.put(("stopped", None))
                return
            if state == "accounts":
                self.name_q.put(("accounts", (platform, rows, source, stats)))
            elif state == "no_profile":
                self.name_q.put(("no_profile", (platform, detail, stats)))
            elif state == "ignored":
                self.name_q.put(("ignored", (platform, detail, stats)))
            elif state == "unknown":
                self.name_q.put(("unknown", (platform, detail, stats)))
            else:
                self.name_q.put(("blocked", (platform, detail, stats)))

        # merged pass: the display name, run as usernames on every site
        if self.name_stop.is_set():
            self.name_q.put(("stopped", None))
            return
        self._name_site_pass(name, candidates)

        self.name_q.put(("stopped" if self.name_stop.is_set() else "done", None))

    # ---- UI thread
    def _poll_name(self):
        try:
            for _ in range(200):
                kind, data = self.name_q.get_nowait()
                self._on_name_event(kind, data)
        except queue.Empty:
            pass

    def _on_name_event(self, kind, data):
        if kind.startswith("cand_"):
            self._on_cand_event(kind, data)
            return
        if kind == "github_name":
            self._on_github_name(data)
            return
        if kind == "searching":
            platform, index, total = data
            self._name_state(platform, "Checking...", MUTED)
            self.bar.set(index / max(total, 1))
            self.status_lbl.configure(text=f"Searching {NAME_PLATFORMS[platform]['site']} "
                                           f"({index + 1}/{total})")
        elif kind == "checking":
            platform, position, count = data
            self.status_lbl.configure(text=f"Checking links: {platform} {position}/{count}")
        elif kind == "accounts":
            platform, rows, source, stats = data
            self.name_platform_stats[platform] = stats
            for account in rows:
                account["engine"] = account.get("engine") or source
                self._name_add_account(platform, account)
            missing = stats.get("missing") or []
            self._name_state(platform,
                             ("Found %d - incomplete" % len(rows)) if missing
                             else ("Found %d" % len(rows)),
                             AMBER if missing else GREEN,
                             "via %s  |  %s%s" % (
                                 source, self._name_stage_short(stats),
                                 ("  |  no answer from " + ", ".join(missing))
                                 if missing else ""))
            self.name_notes[platform] = self._name_stage_text(stats)
        elif kind == "candidates":
            platform, cands = data
            self._name_add_candidates(platform, cands)
        elif kind == "check":
            platform, handle, text = data
            word, color = self._name_check_word(text)
            w = self.name_handle_rows.get((platform, handle))
            if w:
                w["status"].configure(text=word, fg=color)
            for row in self.name_results:
                if row["platform"] == platform and row["handle"] == handle:
                    row["check"] = text
                    break
        elif kind == "direct":
            platform, handle, position, total = data
            self.status_lbl.configure(
                text="Direct check: %s @%s (%d/%d)" % (platform, handle, position, total))
        elif kind == "unknown":
            platform, detail, stats = data
            self.name_platform_stats[platform] = stats
            self.name_notes[platform] = "%s  ||  %s" % (detail, self._name_stage_text(stats))
            self._name_state(platform, "Could not ask", AMBER,
                             "%s  |  %s" % (self._name_stage_short(stats), detail))
        elif kind == "drop":
            platform, handle, check = data
            self.name_notes[platform] = "dropped a link that does not resolve (%s)" % check
            w = self.name_handle_rows.pop((platform, handle), None)
            if w is not None:
                try:
                    w["frame"].destroy()
                except Exception:
                    pass
                if w in self.name_account_rows:
                    self.name_account_rows.remove(w)
            self.name_results = [r for r in self.name_results
                                 if not (r["platform"] == platform and r["handle"] == handle)]
        elif kind == "no_profile":
            platform, detail, stats = data
            self.name_platform_stats[platform] = stats
            self.name_notes[platform] = "%s  ||  %s" % (detail, self._name_stage_text(stats))
            self._name_state(platform, "Not found", MUTED,
                             "%s  |  %s" % (self._name_stage_short(stats), detail))
        elif kind == "no_answer":
            self.name_notes[data] = "the engine returned nothing for this query"
            self._name_state(data, "No answer", MUTED, "the engine returned nothing for this query")
        elif kind == "ignored":
            platform, detail, stats = data
            self.name_platform_stats[platform] = stats
            self.name_ignored.append(platform)
            self.name_notes[platform] = "%s  ||  %s" % (detail, self._name_stage_text(stats))
            self._name_state(platform, "Not searched", AMBER,
                             "%s  |  no source honoured the site: filter" % self._name_stage_short(stats))
        elif kind == "blocked":
            platform, detail, stats = data
            self.name_platform_stats[platform] = stats
            self.name_ignored.append(platform)
            self.name_notes[platform] = "%s  ||  %s" % (detail, self._name_stage_text(stats))
            self._name_state(platform, "Not searched", AMBER,
                             "%s  |  every search source refused" % self._name_stage_short(stats))
        elif kind == "stopped":
            for platform, _pinned in NAME_ORDER:
                if self.name_platform_rows.get(platform) and \
                        self.name_platform_rows[platform]["status"].cget("text") == "Waiting":
                    self.name_notes[platform] = "stopped before this platform was searched"
                    self._name_state(platform, "Stopped", MUTED,
                                     "stopped before this platform was searched")
            self._on_name_done(stopped=True)
        elif kind == "done":
            self._on_name_done()

    def _on_name_done(self, stopped=False):
        self.name_running = False
        self.search_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.bar.set(1)
        found = len(self.name_results)
        if getattr(self, "name_cand_none", False) and found == 0 and not self.name_site_results:
            self.status_lbl.configure(
                text="Nothing to check  |  no username could be built from that name")
            return
        dead = sum(1 for row in self.name_results if row["check"].startswith("dead"))
        if not stopped and found == 0 and not self.name_site_results and self.name_cand_stats:
            checked = sum(int(s.get("checked") or 0) for s in self.name_cand_stats)
            if checked:
                self.status_lbl.configure(
                    text="0 accounts found  |  %d username(s) checked on %d site(s), %d blocked  |  "
                         "add more usernames or check the links" %
                         (len(self.name_cand_stats), checked, self.name_cand_errors))
                return
        if found == 0 and not self.name_site_results and self.name_ignored and not stopped:
            self.status_lbl.configure(
                text="0 accounts found  |  none of the four platforms could be searched "
                     "(see the rows)")
            return
        parts = ["Stopped" if stopped else "Done", f"{found} accounts found"]
        checked = sum(int(st.get("checked") or 0)
                      for st in getattr(self, "name_platform_stats", {}).values())
        if checked:
            parts.append("%d handles checked" % checked)
        if self.name_site_results:
            parts.append("%d on the %d sites" % (len(self.name_site_results), SITE_COUNT))
        if self.name_cand_stats:
            parts.append("%d usernames" % len(self.name_cand_stats))
        if getattr(self, "name_cand_errors", 0):
            parts.append("%d sites blocked" % self.name_cand_errors)
        if getattr(self, "name_cand_dropped", 0):
            parts.append("%d dead links dropped" % self.name_cand_dropped)
        if dead:
            parts.append(f"{dead} dead links")
        if self.name_ignored:
            if self.name_site_results:
                parts.append("%d not searched" % len(self.name_ignored))
            else:
                parts.append("not searched: " + ", ".join(self.name_ignored))
        self.status_lbl.configure(text="  |  ".join(parts))

    # ---- export
    def _name_text(self):
        lines = ["PLATFORM\tACCOUNT NAME\tUSERNAME\tLINK\tCHECK\tSOURCE"]
        for row in self.name_results:
            lines.append("\t".join([dict(NAME_ORDER).get(row["platform"], row["platform"]),
                                    row["name"], row["handle"], row["url"], row["check"],
                                    ("%s + %d sites" % (row.get("engine", ""), SITE_COUNT))
                                    if row.get("source") == "both"
                                    else row.get("engine", "")]))
        for row in self.name_site_results:
            lines.append("\t".join([row["site"], "", row["username"], row["url"],
                                    "found by the %d-site check" % SITE_COUNT, row["source"]]))
        if self.name_candidates:
            lines.append("")
            lines.append("CANDIDATES\tACCOUNT NAME\tUSERNAME\tPAGE THAT NAMED IT\tCHECK\tWHAT THE PAGE SAID")
            for cand in self.name_candidates:
                lines.append("\t".join([dict(NAME_ORDER).get(cand["platform"], cand["platform"]),
                                        cand.get("name") or "", cand["handle"],
                                        cand.get("source_url", ""),
                                        "unconfirmed: no profile page seen",
                                        (cand.get("source_title") or "")[:140]]))
        for platform, stats in getattr(self, "name_platform_stats", {}).items():
            counts = self._name_counts_text(stats)
            if counts:
                lines.append("%s\t--\t--\t--\tCOUNTS: %s"
                             % (dict(NAME_ORDER).get(platform, platform), counts))
            stage = self._name_stage_text(stats)
            if stage:
                lines.append("%s\t--\t--\t--\tSTAGES: %s"
                             % (dict(NAME_ORDER).get(platform, platform), stage))
        for platform, note in self.name_notes.items():
            lines.append("%s\t--\t--\t--\t%s" % (dict(NAME_ORDER).get(platform, platform), note))
        return "\n".join(lines)

    def export_name(self):
        if not self.name_results and not self.name_notes and not self.name_site_results \
                and not self.name_candidates:
            messagebox.showinfo(APP_NAME, "Nothing to export yet.")
            return
        name = self.entry.get().strip() or "name_search"
        path = filedialog.asksaveasfilename(
            defaultextension=".txt", initialfile=f"{name}_name_search",
            filetypes=[("Text", "*.txt"), ("CSV", "*.csv")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                # the name search had no date anywhere: a run could not be told
                # apart from the one before it once it was saved
                fh.write("# searched %s\n" % datetime.now().strftime("%Y-%m-%d %H:%M"))
                fh.write(self._name_text() + "\n")
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Could not save:\n{exc}")
            return
        self.status_lbl.configure(text=f"Saved to {path}")

    # =====================================================================
    # MERGED PASS  |  the same display name, run as usernames on every site
    # Runs after the Bing pass, on the worker thread, and reports through the
    # same name_q queue so the window never blocks and Stop / Esc still work.
    # =====================================================================

    def _name_badge(self, w, text, color=MUTED):
        """A small source tag under the link: Bing search, the site list, or both."""
        mid = w["frame"].grid_slaves(row=0, column=1)
        if not mid:
            return
        label = tk.Label(mid[0], text=text, fg=color, bg=CARD, font=tk_font(12, "bold"),
                         bd=0, wraplength=620, justify="left")
        label.pack(anchor="w")
        w["source_lbl"] = label

        def _fit(event=None, lbl=label, row=w):
            # wrap to the width the middle column actually got, so the line
            # never runs under the icon or the buttons
            def settle():
                try:
                    mid = row["frame"].grid_slaves(row=0, column=1)[0]
                    room = mid.winfo_width() - 8
                    if room > 200 and abs(int(lbl.cget("wraplength")) - room) > 12:
                        lbl.configure(wraplength=room)
                except Exception:
                    pass
            lbl.after_idle(settle)
        w["frame"].bind("<Configure>", _fit, add="+")

    def _build_name_site_rows(self):
        for w in list(self.name_site_rows):
            w["frame"].destroy()
        self.name_site_rows = []
        self.name_site_results = []
        self.name_cand_seen = set()
        self.name_cand_stats = []
        self.name_cand_errors = 0
        self.name_cand_dropped = 0
        self.name_cand_plan = []
        self.name_cand_none = False
        self.name_cand_lines = []
        if getattr(self, "name_site_hdr", None) is not None:
            self.name_site_hdr.configure(text=SITE_HDR_IDLE)
            self.name_site_info.configure(text="")

    def _name_site_pass(self, display_name, count):
        candidates = name_candidates(display_name, count)
        if not candidates:
            self.name_q.put(("cand_none", None))
            return
        self.name_q.put(("cand_plan", candidates))
        sites = dict(self.sites.items())
        threads = int(self.threads.get())
        proxy = self.proxy.strip() or None
        for index, candidate in enumerate(candidates, start=1):
            if self.name_stop.is_set():
                return
            self.name_q.put(("cand_start", (candidate, index, len(candidates))))

            def found(site, url, uname):
                self.name_q.put(("cand_found", (site, url, uname)))

            def progress(done, total, i=index):
                self.name_q.put(("cand_progress", (i, len(candidates), done, total)))

            summary = name_check_candidate(
                candidate, sites, stop_event=self.name_stop, threads=threads, proxy=proxy,
                on_found=found, on_progress=progress)
            self.name_q.put(("cand_summary", summary))

    @staticmethod
    def _name_bing_key(site_name):
        low = (site_name or "").lower()
        for key, aliases in (("instagram", ("instagram",)),
                             ("facebook", ("facebook",)),
                             ("snapchat", ("snapchat",)),
                             ("x", ("twitter", "x"))):
            if low in aliases:
                return key
        return None

    def _on_cand_event(self, kind, data):
        if kind == "cand_plan":
            self.name_cand_plan = list(data)
            self.name_site_hdr.configure(
                text="USERNAME CHECK  |  %d username(s) on the %d sites"
                     % (len(data), SITE_COUNT))
            self._name_site_info_text()
        elif kind == "cand_none":
            self.name_cand_none = True
            self.name_site_hdr.configure(text="USERNAME CHECK  |  no username could be built from that name")
            self.name_site_info.configure(
                text="nothing to check: the name has no letters that make a username")
        elif kind == "cand_start":
            candidate, index, total = data
            self.name_site_hdr.configure(
                text="USERNAME CHECK  |  %d found  |  checking %d/%d: %s"
                     % (len(self.name_site_results), index, total, candidate))
        elif kind == "cand_progress":
            index, total, done, sites = data
            self.status_lbl.configure(
                text="%d-site check: %d/%d usernames  |  %d / %d sites"
                     % (SITE_COUNT, index, total, done, sites))
            self.bar.set(((index - 1) + done / max(sites, 1)) / max(total, 1))
        elif kind == "cand_found":
            site, url, username = data
            key = (site.lower(), url.lower())
            if key in self.name_cand_seen:
                return
            self.name_cand_seen.add(key)
            self._name_add_site_hit(site, url, username)
        elif kind == "cand_summary":
            self.name_cand_stats.append(data)
            self.name_cand_errors += int(data.get("errors") or 0)
            self.name_cand_dropped += len(data.get("dropped") or [])
            self.name_cand_lines.append("%s: %d found, %d site(s) blocked"
                                        % (data["username"], len(data.get("found") or []),
                                           int(data.get("errors") or 0)))
            if data["found"]:
                self.name_site_hdr.configure(
                    text="USERNAME CHECK  |  %d found" % len(self.name_site_results))
            else:
                self.name_site_hdr.configure(
                    text="USERNAME CHECK  |  0 found on %d site(s) so far"
                         % int(data.get("checked") or 0))
            self._name_site_info_text()

    def _name_site_info_text(self):
        text = ""
        if self.name_cand_plan:
            text = "Trying: " + ",  ".join(self.name_cand_plan)
        if self.name_cand_lines:
            text += "\n" + "   ".join(self.name_cand_lines)
        if self.name_cand_errors:
            text += ("   |   %d site(s) answered with a block, a rate limit or a timeout; "
                     "they are not counted as missing" % self.name_cand_errors)
        if self.name_cand_dropped:
            text += ("   |   %d link(s) opened on a \"we could not find this account\" page "
                     "and were left out" % self.name_cand_dropped)
        self.name_site_info.configure(text=text)

    def _name_platform_search(self, platform, name, limit, verify, candidates):
        """The platform search, then the accounts earlier searches confirmed.

        A name searched before keeps what the tool already read: a page that
        answered once stays read, and an account found in an earlier search is
        not lost because an engine refused this time. The count is then the
        accounts that carry the searched name, so a login wall cannot put
        somebody else's account in it.
        """
        rows, label, kind, detail, stats = self._name_platform_search_raw(
            platform, name, limit, verify, candidates)
        if stats:
            # a result set missing a source is not a smaller answer: it is an
            # incomplete one, and the row says so
            stats["incomplete"] = bool(stats.get("missing"))
        if kind == "accounts" and rows:
            try:
                rows = name_cache_merge(platform, name, rows)
            except Exception as exc:
                self.name_refusals.append("cache: %s" % type(exc).__name__)
            stats["found"] = len(rows)
        return rows, label, kind, detail, stats

    def _name_platform_search_raw(self, platform, name, limit, verify, candidates):
        """The search itself lives in name_stable_platform, which name_run.py
        calls too: one path, so the card and a headless run cannot drift."""
        return name_stable_platform(
            platform, name, limit, verify, candidates,
            emit=self.name_q.put, stop=self.name_stop.is_set,
            dead_sources=self.name_dead_sources, refusals=self.name_refusals,
            signatures=self.name_signatures)


    def _name_add_site_hit(self, site, url, username):
        bing_key = self._name_bing_key(site)
        if bing_key:
            for row in self.name_results:
                if row.get("source") == "platform" and \
                        row["platform"] == bing_key and \
                        str(row["handle"]).lower() == username.lower():
                    row["source"] = "both"
                    w = self.name_handle_rows.get((bing_key, row["handle"]))
                    if w is not None and "source_lbl" in w:
                        w["source_lbl"].configure(
                            text="%s + %d sites" % (row.get("engine", "search"), SITE_COUNT),
                            fg=GREEN)
                    return
        w = self._make_row(self.name_site_box, "%s   @%s" % (site, username), self.web_icon)
        self._set_row(w, "found", url)
        self._name_badge(w, "%d sites  |  found as @%s" % (SITE_COUNT, username))
        self.name_site_rows.append(w)
        self.name_site_results.append({"site": site, "username": username, "url": url,
                                       "source": "%d sites" % SITE_COUNT})

if __name__ == "__main__":
    App().mainloop()

