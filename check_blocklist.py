#!/usr/bin/env python3
"""
check_blocklist.py - prove that data.json holds no blocked domain.

Every site's URL is reduced to its host and then to its registrable domain
(example.co.uk, not www.example.co.uk), and matched against
blocked_domains.txt. That is the whole test: a domain we ever removed must not
come back through an import.

    python check_blocklist.py           report the matches, exit 1 if there are any
    python check_blocklist.py --fix     remove the matches and rewrite data.json
    python check_blocklist.py --list    print the blocked list and exit
"""
from __future__ import annotations

import json
import re
import sys

LIST_FILE = "blocked_domains.txt"
DATA_FILE = "data.json"

# suffixes that take three labels for a registrable domain
TWO_LABEL = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.nz", "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp", "com.br", "com.cn",
    "com.ru", "net.ru", "org.ru", "co.in", "co.za", "com.mx", "com.tr",
    "com.ar", "com.eg", "com.sa", "co.ae", "com.ng", "co.ke", "com.pk",
    "com.ua", "org.ua", "kiev.ua", "com.pl", "com.sg", "com.hk", "co.kr",
    "com.tw", "com.my", "com.ph", "com.vn", "co.il", "org.il", "com.es",
    "com.it", "co.id", "com.co", "com.pe", "com.ve", "com.uy", "com.py",
    "com.bo", "com.ec", "com.gt", "com.do", "com.cy", "com.gr", "com.pt",
    "com.ro", "com.hr", "msk.ru", "spb.ru", "com.kz", "com.by", "com.uz",
    "com.ge", "com.am", "com.az", "com.md", "co.th", "com.tn", "com.dz",
    "com.ma", "com.lb", "com.jo", "com.kw", "com.qa", "com.bh", "com.om",
    "co.ug", "co.tz", "com.gh", "com.et",
}


def registrable(host: str) -> str:
    host = host.lower().strip(".")
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_LABEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def host_of(entry) -> str:
    if not isinstance(entry, dict):
        return ""
    url = entry.get("url") or ""
    url = url.replace("{}", "x")
    m = re.match(r"^(?:[a-zA-Z]+://)?([^/?#]+)", url)
    if not m:
        return ""
    return m.group(1).split("@")[-1].split(":")[0].lower()


def load_blocked(path: str = LIST_FILE) -> set:
    out = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip().lower()
            if line:
                out.add(registrable(line))
    return out


def main() -> int:
    args = sys.argv[1:]
    blocked = load_blocked()
    if "--list" in args:
        for d in sorted(blocked):
            print(d)
        return 0

    with open(DATA_FILE, encoding="utf-8") as f:
        data = json.load(f)
    data.pop("$schema", None)

    hits = {}
    for name, entry in data.items():
        r = registrable(host_of(entry))
        if r and r in blocked:
            hits.setdefault(r, []).append(name)

    if not hits:
        print("clean: %d sites, 0 blocked domains, %d domains on the list"
              % (len(data), len(blocked)))
        return 0

    for r in sorted(hits):
        for name in hits[r]:
            print("blocked: %-28s %s" % (r, name))
    total = sum(len(v) for v in hits.values())
    print("%d site(s) on %d blocked domain(s)" % (total, len(hits)))

    if "--fix" in args:
        for names in hits.values():
            for name in names:
                data.pop(name, None)
        with open(DATA_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
        print("removed %d, data.json now holds %d sites" % (total, len(data)))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
