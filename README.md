# zeroxslam OSINT

A modified version of **Twm3 - Users**, originally by **mo-hussien-20**:
<https://github.com/mo-hussien-20/Twm3-User-Osint>

The original is MIT licensed and this fork stays MIT. The LICENSE file carries
both copyright notices and must travel with the code. Everything listed under
"What is different from the original" is the work of **zeroxslam**;
everything else is the original author's.

## Install and run (Linux, including Kali)

Two tools live in this repository: the Python OSINT app at the root, and the
reverse-image tool in `reverse-image/`. Everything they need is in the one box
below, in order. Copy the box whole into a terminal and run it.

```bash
git clone https://github.com/zeroxslam/zeroxslam-OSINT.git
cd zeroxslam-OSINT

# Python app: the window toolkit, then its packages
sudo apt install -y python3-tk
pip install --break-system-packages -r requirements.txt

# reverse-image: Node.js و Chromium
sudo apt update
sudo apt install -y nodejs npm chromium
node -v

# فحص بس: بيقولك المتصفح الافتراضي عندك إيه. مفيش حاجة هنا بتغيّره
xdg-settings get default-web-browser

# مكتبات أداة الصور، مرة واحدة بس
cd reverse-image
npm install
cd ..

# تشغيل كل حاجة بأمر واحد: التطبيق المكتبي وأداة الصور مع بعض
python3 app.py
```

لما تحب تشغل التطبيق بعد كده، المربع ده وبس.

```bash
cd zeroxslam-OSINT
python3 app.py
```

أمر واحد بيشغّل التطبيق المكتبي وأداة الصور مع بعض: `python3 app.py`. التطبيق بيفتح النافذة، وبيشغّل أداة الصور على http://127.0.0.1:8765 في الخلفية، ولما تقفل النافذة الاتنين بيقفلوا. وفي التطبيق زرار اسمه Image tool بيفتح صفحة الأداة في المتصفح الافتراضي.

ولو حبيت تشغل أداة الصور لوحدها من غير التطبيق: `cd reverse-image && npm start`.

What each part does:

- `git clone` fetches the repository. It is private, so if git asks for a
  password, open the repository page, press **Code**, then **Download ZIP**, and
  unpack it instead. Everything below works the same from the unpacked folder.
- `python3-tk` and the `pip install` line are the Python app's requirements.
  `--break-system-packages` is needed because Kali marks its system Python as
  externally managed and refuses a plain `pip install`. These install into the
  system Python on purpose, with no virtual environment. pip should finish with
  no `error:` line in the output.
- `nodejs`, `npm` and `chromium` are for the reverse-image tool only; the Python
  app does not use them. `node -v` must print `v20` or newer.
- `chromium` is installed for the reverse-image tool only. The tool drives it
  headless: no window, no taskbar entry. It closes itself after every search.
  Nothing else on the system is changed, and no browser setting is touched.
- `python3 app.py` starts the image tool with the app: it runs the bundled server
  on 127.0.0.1:8765, waits for it to answer, and stops it when the window closes.
  If node or the image tool's packages are missing it says so in Arabic and the
  desktop app still opens normally. If a server is already running on that port
  it reuses it instead of starting a second one.
- `xdg-settings get default-web-browser` only reads the current default; nothing
  in the box changes it.
- Result links open in your default browser, whatever browser has the tool page
  open.
- `npm install` should end with a line like `added 85 packages`.
- `npm start` should print:

```
zeroxslam OSINT reverse image search: http://127.0.0.1:8765
```

Then open <http://127.0.0.1:8765> in Firefox, drop an image on the page, and
press the search button. Leave that terminal open; closing it stops the tool.

`python3 app.py` is commented out in the box because it holds the terminal open,
the same way `npm start` does. Run it in its own terminal when you want the
desktop app:

```
python3 app.py
```

A window opens with the lookup tabs. Closing the window, or Ctrl+C in that
terminal, closes the app.

If Google Lens or TinEye show a "verify you are human" page instead of results,
stop the tool and start it with a visible browser:

```
HEADLESS=0 npm start
```

A Chromium window opens, and you can watch and click what it does. Results still
land on the page at <http://127.0.0.1:8765>.

### Where the two tools differ

|  | Python OSINT app | reverse-image tool |
| --- | --- | --- |
| Folder | repository root | `reverse-image/` |
| Installed with | `python3-tk` and `requirements.txt` | `npm install` |
| Needs | Python 3.10 or newer | Node.js 20 or newer, Chromium |
| Started with | `python3 app.py` | `npm start` |
| Used in | its own desktop window | Firefox at <http://127.0.0.1:8765> |
| Stops with | closing the window, or Ctrl+C | Ctrl+C in its terminal |

They share no ports and no files, so both can run at the same time in two
terminals.

Full install notes for the reverse-image tool in Arabic: [`reverse-image/README.md`](reverse-image/README.md).

Windows: only the Python app is covered there; its commands are in **How to run
it (Windows)** below.

## Screenshots

![The desktop app](docs/docs_app_window.png)

*The desktop app: the lookup tabs, the search box, and the Image tool button that opens the image search.*

![Reverse image search results](docs/docs_tool_results.png)

*The image tool after a real search: 24 results, 20 from Yandex and 4 from Baidu, each row with its link and, where it could be read, the account behind it.*

![Demo video still](docs/docs_demo_preview.png)

*A still from the demo video: a real photo searched for real, with the results table filling in.*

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

## How to run it (Windows)

On Linux and Kali, everything is in **Install and run** above. The Python app is
launched from a terminal; there is no installer.

**Windows (PowerShell or cmd), from the folder that holds the files:**

```
pip install -r requirements.txt
python app.py
```

If `python` is not on PATH on Windows, use `py app.py`.

The reverse-image tool is documented for Linux only.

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
