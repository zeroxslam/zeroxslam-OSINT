# zeroxslam OSINT

A modified version of **Twm3 - Users**, originally by **mo-hussien-20**:
<https://github.com/mo-hussien-20/Twm3-User-Osint>

The original is MIT licensed and this fork stays MIT. The LICENSE file carries
both copyright notices and must travel with the code. Everything listed under
"What is different from the original" is the work of **zeroxslam**;
everything else is the original author's.

## Download and run (Linux, including Kali)

The repository is private, so `git clone` will keep asking for a token. Open
the repository page, press **Code**, then **Download ZIP**, and unpack it.

Then, from inside the unpacked folder:

```
sudo apt install -y python3-tk
pip install --break-system-packages -r requirements.txt
python3 app.py
```

`--break-system-packages` is needed because Kali marks its system Python as
externally managed and refuses a plain `pip install`. These steps install into
the system Python on purpose, with no virtual environment, so the app starts
with a plain `python3 app.py`.

That is the whole thing: download, install, run. The Windows commands are
further down.

## Reverse image search (Kali / Linux)

`reverse-image/` is a second tool in this repo: it takes an image, asks seven free
reverse-image engines where that image appears, and reads the account behind each
hit. It runs locally only: the image goes to the engines themselves, and nothing
is stored on any server of ours.

Requirements:

- **Node.js 20 or newer** and **npm**
- **Chromium** (the tool drives it in the background)

```bash
sudo apt update
sudo apt install -y nodejs npm chromium
node -v      # must be v20 or newer
```

Chromium installs **alongside** Firefox. It does not replace it, does not change
it, and does not touch its profile, settings or data. Firefox stays your default
browser; to confirm that:

```bash
xdg-settings set default-web-browser firefox.desktop
xdg-settings get default-web-browser   # should print firefox.desktop
```

Install and run:

```bash
cd reverse-image
npm install
npm start
```

Then open <http://127.0.0.1:8765> in Firefox, upload an image, and press the
search button.

If Google Lens or TinEye show a verification page instead of results, run it with
a visible browser:

```bash
HEADLESS=0 npm start
```

Full install notes in Arabic: [`reverse-image/README.md`](reverse-image/README.md).

## What it is

A desktop app for finding where a person or a handle appears online.

- **Username lookup** - type a username and it is checked against 2,270 sites,
  with the social platforms checked first.
- **Name search** - type a display name. It searches the web for that name,
  runs the same name as candidate usernames against the 2,270 sites, and reads
  each platform's own profile page. Instagram and Facebook are read live
  through public routes, with a dated archive copy as the fallback.

## What is different from the original

- **Name search** (new mode): a display name becomes candidate usernames, which
  are then checked like any other username.
- **Search chain**: DuckDuckGo, then Brave, Mojeek and Bing, each with a
  fallback when one refuses, instead of a single engine.
- **Live Instagram reads** through a public profile mirror, with a second
  mirror behind it when the first has no data for a handle.
- **Live Facebook reads** through Facebook's own public page plugin, which
  needs no login.
- **Archived copies** from the Wayback Machine when both live routes miss.
  Every row produced this way says it is a snapshot, with its capture date.
- **Honest misses**: a platform that could not be checked says so; it never
  reports "not found" for a platform it did not actually search.
- **Arabic input**: Arabic names are transliterated, with a common-name table,
  so محمد صلاح becomes mohamed, mohamedsalah, mosalah and so on.
- **Nickname-shaped candidates**: the short form people actually use
  (mosalah for Mohamed Salah) and the joined name with a trailing underscore
  (sadiesink_ for Sadie Sink) are tried early.
- **A 100-follower floor** on the archive and second-mirror routes, so a
  near-empty account is not reported as a hit for a famous name.
- **Text zoom**: minus / plus in the top bar, Ctrl+plus, Ctrl+minus, Ctrl+0 and
  Ctrl+scroll, 85% to 200%, remembered between runs. The app opens at 170%.
- **Rebranded UI** and the original About panel removed.

## Requirements

- Python 3.10 or newer.
- Third-party packages, installed with `pip install -r requirements.txt`:
  customtkinter, pillow, requests, pysocks.

## Files that must sit next to app.py

`app.py`, `engine.py`, `tools.py`, `data.json` - all four are required.
`icon.ico` and the `icons/` folder are optional; without them the app draws its
own badges.

## How to run it

It is launched from a terminal. There is no installer.

**Linux / macOS:**

```
sudo apt install -y python3-tk
pip install --break-system-packages -r requirements.txt
python3 app.py
```

**Windows (PowerShell or cmd), from the folder that holds the files:**

```
pip install -r requirements.txt
python app.py
```

If `python` is not on PATH on Windows, use `py app.py`.

## What has actually been run

- **Linux**: yes. Python 3.10.12, on a headless X server (Xvfb) inside a
  container - the window, the searches, the export, the history and settings
  windows were all exercised there, and the screenshots were taken from it.
- **Windows**: the code is plain Tkinter/customtkinter and should behave the
  same, but it has **not** been run on Windows by the person who made these
  changes. Treat Windows as untested rather than as supported.

## Known limitations

- Instagram and Facebook block direct reads from many networks, including the
  one this was built on. That is why both platforms go through public routes
  instead of their own pages. Those routes do not cover every account: a miss
  falls through to the archive and is never reported as "not found".
- archive.org rate-limits: more than a few runs in a couple of minutes will
  make the archive rows fail with a connection error.
- A name search with the full 2,270-site pass takes minutes, because every
  candidate username is checked against every site.

## Credits

- **Twm3 - Users**, the original application: mo-hussien-20,
  <https://github.com/mo-hussien-20/Twm3-User-Osint>
- Site list adapted from the Sherlock Project (MIT):
  <https://github.com/sherlock-project/sherlock>
- Modifications and additions: zeroxslam

## Blocked domains

`blocked_domains.txt` is the single list of domains that must never appear in
`data.json`: adult, dating, gambling and piracy, plus every domain this tool has
ever removed. It is matched on the registrable domain, so a rule for
`seoclerk.com` also catches `www.seoclerk.com`, and `laboutique.vip` catches
`foro.laboutique.vip`. Imports and merges must be checked against it, because a
domain that was removed once has a habit of coming back with the next import.

```
python check_blocklist.py          # report any match, exit code 1 if there is one
python check_blocklist.py --fix    # remove the matches and rewrite data.json
```

## First run: calibrate the site list

`data.json` carries sites that were imported from Maigret and have never been
checked from your own network. Run this once, from the folder, before using the
tool:

```
python calibrate_sites.py
```

It asks every unverified site about a username that cannot exist, and removes
any site that answers "found" for that impossible name (it lies), any that
refuses or times out, and any that answers with a script shell. What survives
loses the `unverified` mark, so a later "not found" from it means something.
It edits `data.json` in place. Expect roughly 3 to 6 minutes for the whole list
on a home connection, and run it again whenever the list changes.

## Third-party

The tool leans on other people's work, and each project keeps its own licence.
The full text of every licence, and exactly what we take from each project, is
in [CREDITS.md](CREDITS.md).

- **Sherlock** - the original site list in `data.json` (MIT)
- **Maigret** by Soxoj - the additional site entries merged into `data.json` (MIT)
- **Twm3 - Users** by mo-hussien-20 - the tool this fork started from (MIT)
- **holehe** by megadose - the Email tab runs it as an installed dependency (GPL-3.0)
- **customtkinter** (MIT), **pillow** (MIT-CMU), **requests** (Apache-2.0),
  **pysocks** (BSD-3-Clause), **python-bidi** (LGPL-3.0), **arabic-reshaper** (MIT)

## License

MIT. See [LICENSE](LICENSE), which carries the original copyright notice and
the Sherlock notice as well as this fork's.

The site entries in `data.json` that were imported from **Maigret** keep
Maigret's MIT terms: see [CREDITS.md](CREDITS.md) for what was taken, who wrote
it, and Maigret's full licence text with its copyright line.
