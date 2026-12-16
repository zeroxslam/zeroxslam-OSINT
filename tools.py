"""
Twm3 - Users | helper logic (no UI): username variations, history, compare, config, HTML report.
"""
import html
import json
import os
import re
from datetime import datetime

_HOME = os.environ.get("APPDATA") or os.path.expanduser("~")
APP_DIR = os.path.join(_HOME, "zeroxslam-OSINT")
_OLD_APP_DIR = os.path.join(_HOME, "Twm3-Users")      # where earlier versions kept them
CONFIG_FILE = os.path.join(APP_DIR, "config.json")
HISTORY_FILE = os.path.join(APP_DIR, "history.json")
MAX_HISTORY = 200


def _migrate_old_folder():
    """Move the settings and history from the old Twm3-Users folder, once."""
    if os.path.isdir(APP_DIR) or not os.path.isdir(_OLD_APP_DIR):
        return
    try:
        os.makedirs(APP_DIR, exist_ok=True)
        for name in ("config.json", "history.json"):
            src = os.path.join(_OLD_APP_DIR, name)
            if os.path.isfile(src):
                with open(src, "rb") as f:
                    data = f.read()
                with open(os.path.join(APP_DIR, name), "wb") as f:
                    f.write(data)
    except OSError:
        pass


_migrate_old_folder()


# ---------------------------------------------------------------- json storage
def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, data):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.replace(tmp, path)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------- username variations
def make_variations(username, limit=10):
    """mo_hussien_20 -> mohussien20, mo.hussien20, mo_hussien, mo.hussien.20 ..."""
    base = username.strip().lstrip("@")
    if not base:
        return []
    no_sep_digits = re.sub(r"[_.\-](\d+)$", r"\1", base)        # mo_hussien_20 -> mo_hussien20
    found = []

    def add(v):
        v = v.strip("._-")
        if len(v) >= 3 and v.lower() != base.lower() and v not in found:
            found.append(v)

    for b in (base, no_sep_digits):
        add(b)
        add(b.replace("_", ""))
        add(b.replace("_", "."))
        add(b.replace(".", "_"))
        add(b.replace(".", ""))
        add(b.replace("-", ""))
        add(re.sub(r"\d+$", "", b))                              # drop trailing digits
        add(re.sub(r"\d+", "", b))                               # drop all digits
        add(re.sub(r"[_.\-]", "", re.sub(r"\d+$", "", b)))       # drop digits and separators
    return found[:limit]


# ---------------------------------------------------------------- history
def load_history():
    data = load_json(HISTORY_FILE, [])
    return data if isinstance(data, list) else []


def add_history(username, rows):
    """rows: list of {"platform","status","url","group"}"""
    now = datetime.now()
    entry = {
        "id": now.strftime("%Y%m%d%H%M%S%f"),
        "time": now.isoformat(timespec="seconds"),
        "username": username,
        "found": sum(1 for r in rows if r["status"] == "found"),
        "results": rows,
    }
    hist = load_history()
    hist.insert(0, entry)
    save_json(HISTORY_FILE, hist[:MAX_HISTORY])
    return entry


def delete_history(ids):
    ids = set(ids)
    save_json(HISTORY_FILE, [e for e in load_history() if e.get("id") not in ids])


def clear_history():
    save_json(HISTORY_FILE, [])


def pretty_time(iso):
    """A stored time, shown in this machine's own clock.

    History is written in local time with no offset, so it prints as it was
    written. A stamp that does carry an offset (written by another machine, or
    by a newer version) is converted to local time instead of being shown as
    somebody else's wall clock.
    """
    try:
        moment = datetime.fromisoformat(iso)
    except Exception:
        return iso
    try:
        if moment.tzinfo is not None:
            moment = moment.astimezone()
    except Exception:
        pass
    return moment.strftime("%Y-%m-%d  %H:%M")


def found_map(entry):
    return {r["platform"]: r["url"] for r in entry.get("results", []) if r.get("status") == "found"}


def compare_runs(a, b):
    """Returns report text comparing two history entries (older -> newer)."""
    old, new = sorted([a, b], key=lambda e: e.get("time", ""))
    fo, fn = found_map(old), found_map(new)
    added = sorted(set(fn) - set(fo))
    gone = sorted(set(fo) - set(fn))
    same = len(set(fo) & set(fn))
    lines = [
        f"OLDER : {old['username']}   ({pretty_time(old['time'])})   {len(fo)} found",
        f"NEWER : {new['username']}   ({pretty_time(new['time'])})   {len(fn)} found",
    ]
    if old["username"].lower() != new["username"].lower():
        lines.append("Note  : the two searches used different usernames.")
    lines += ["", f"NEW accounts ({len(added)})"]
    lines += [f"  + {p}   {fn[p]}" for p in added] or ["  (none)"]
    lines += ["", f"NO LONGER found ({len(gone)})"]
    lines += [f"  - {p}   {fo[p]}" for p in gone] or ["  (none)"]
    lines += ["", f"Unchanged: {same}"]
    return "\n".join(lines)


def describe_entry(entry):
    found = [r for r in entry.get("results", []) if r.get("status") == "found"]
    lines = [f"{entry['username']}   ({pretty_time(entry['time'])})   {len(found)} found", ""]
    lines += [f"  {r['platform']}   {r['url']}" for r in found] or ["  (no confirmed accounts)"]
    return "\n".join(lines)


# ---------------------------------------------------------------- HTML report
GROUP_ORDER = ["Social Media", "Work", "Variations", "Other"]

_CSS = """
:root{--bg:#08090c;--card:#10121a;--hi:#171b27;--border:#232838;--text:#e6e8ee;--muted:#7d8599;
--accent:#2f81f7;--green:#2ecc71;--amber:#f59e0b}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:"Segoe UI",system-ui,sans-serif}
.wrap{max-width:880px;margin:0 auto;padding:36px 20px 56px}
h1{margin:0;font-size:28px;letter-spacing:.2px}
.sub{color:var(--muted);font-size:13px;margin:6px 0 24px}
.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:10px}
.stat{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:12px 20px;min-width:120px}
.stat b{display:block;font-size:24px}.stat span{color:var(--muted);font-size:12px}
h2{font-size:12px;letter-spacing:.1em;color:var(--muted);margin:30px 0 6px;font-weight:700}
.row{display:flex;align-items:center;gap:14px;background:var(--card);border:1px solid var(--border);
border-radius:10px;padding:10px 14px;margin:8px 0}
.ico{width:36px;height:36px;flex:none;border-radius:9px;display:grid;place-items:center;
background:var(--hi);font-weight:700;font-size:14px;color:var(--muted)}
.ico img{width:36px;height:36px;display:block}
.mid{flex:1;min-width:0}.name{font-weight:700;font-size:14px}
.url{font-size:12px;color:var(--accent);text-decoration:none;display:block;overflow:hidden;
text-overflow:ellipsis;white-space:nowrap}.url:hover{text-decoration:underline}
.badge{font-size:12px;font-weight:700;white-space:nowrap}.found{color:var(--green)}.warn{color:var(--amber)}
.empty{color:var(--muted);font-size:13px;padding:8px 2px}
footer{margin-top:40px;color:#4a5163;font-size:12px;text-align:center}
@media (max-width:520px){.row{flex-wrap:wrap}.badge{width:100%}}
"""


def _e(s):
    return html.escape(str(s), quote=True)


def build_html(username, rows, when, icons=None, version="1.0"):
    """rows: [{"platform","status","url","group"}]; icons: {platform: data-uri}"""
    icons = icons or {}
    found = [r for r in rows if r["status"] == "found"]
    unverified = [r for r in rows if r["status"] != "found"]
    out = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<title>Twm3 - Users | {_e(username)}</title><style>{_CSS}</style></head><body><div class='wrap'>",
        "<h1>Twm3 - Users</h1>",
        f"<div class='sub'>Report for <b>{_e(username)}</b> &middot; {_e(when)}</div>",
        "<div class='stats'>",
        f"<div class='stat'><b>{len(found)}</b><span>Accounts found</span></div>",
        f"<div class='stat'><b>{len(unverified)}</b><span>Need manual check</span></div>",
        "</div>",
    ]
    for group in GROUP_ORDER:
        items = [r for r in rows if r.get("group") == group]
        if not items:
            continue
        items.sort(key=lambda r: (r["status"] != "found", r["platform"].lower()))
        out.append(f"<h2>{_e(group.upper())}</h2>")
        for r in items:
            name = r["platform"]
            icon_key = name.split(" [")[0]
            if icon_key in icons:
                ico = f"<div class='ico'><img alt='' src='{icons[icon_key]}'></div>"
            else:
                ico = f"<div class='ico'>{_e(name[:1].upper())}</div>"
            if r["status"] == "found":
                badge = "<span class='badge found'>Found</span>"
            else:
                badge = "<span class='badge warn'>Verify manually</span>"
            url = _e(r["url"])
            out.append(
                f"<div class='row'>{ico}<div class='mid'><div class='name'>{_e(name)}</div>"
                f"<a class='url' href='{url}' target='_blank' rel='noopener noreferrer'>{url}</a></div>{badge}</div>"
            )
    if not rows:
        out.append("<div class='empty'>No accounts were found.</div>")
    out.append(f"<footer>Generated by Twm3 - Users v{_e(version)} &middot; public data only</footer>")
    out.append("</div></body></html>")
    return "".join(out)
