#!/usr/bin/env python3
"""watch_acronym_rule.py - a candidate rule, not wired into the pipeline.

A short brand acronym collides with real organisations that have nothing to do
with the brand: HDB is the Housing and Development Bank and also Singapore's
Housing and Development Board, whose domain is hdb.gov.sg. The ownership gate
cannot catch that, because the other organisation genuinely does not own the
brand's domains. This rule cuts the collision from the other side:

  * drop matches on a government, academic or military domain
    (.gov, .gov.xx, .edu, .edu.xx, .ac.xx, .mil), and
  * drop matches on a domain registered longer ago than a set number of days,
    because an old domain that has carried the brand word for years is far more
    likely to be the brand's own or an unrelated long-standing holder than a
    fresh impersonation.

It is deliberately NOT imported by the scan or the push: turning it on changes
what the page shows, so it is a decision for the site's owner, not a repair.

Dry run over a published dataset:

    python watch_acronym_rule.py --file dataset.json --max-age-days 730
"""

import argparse
import json
import sys

# a domain under any of these is a government, academic or military site
GOV_SUFFIXES = (
    "gov", "mil", "edu",
    "gov.uk", "gov.sg", "gov.eg", "gov.ae", "gov.sa", "gov.qa", "gov.kw",
    "gov.bh", "gov.om", "gov.jo", "gov.ly", "gov.sd", "gov.ma", "gov.tn",
    "gov.dz", "gov.iq", "gov.tr", "gov.cy", "gov.gr", "gov.fr", "gov.de",
    "gov.it", "gov.es", "gov.nl", "gov.be", "gov.in", "gov.pk", "gov.au",
    "gov.br", "gov.cn", "gov.hk", "gov.tw", "gov.jp", "gov.kr", "gov.my",
    "gov.id", "gov.ph", "gov.th", "gov.vn", "gov.ng", "gov.ke", "gov.za",
    "edu.au", "edu.sg", "edu.eg", "edu.sa", "edu.ae", "edu.pk", "edu.in",
    "edu.cn", "edu.hk", "edu.my", "edu.tr", "edu.ng", "edu.za", "edu.br",
    "ac.uk", "ac.ae", "ac.eg", "ac.jp", "ac.kr", "ac.in", "ac.za",
)

DEFAULT_MAX_AGE_DAYS = 730


def _tld_match(domain, suffix):
    return domain == suffix or domain.endswith("." + suffix)


def is_public_institution(domain):
    """True when the domain is a government, academic or military site."""
    d = (domain or "").lower()
    return any(_tld_match(d, s) for s in GOV_SUFFIXES)


def age_days(row):
    """How long ago the domain was registered, from the row, or None."""
    for key in ("age_days", "registered_age_days"):
        value = row.get(key)
        if isinstance(value, int):
            return value
        if isinstance(value, str) and value.isdigit():
            return int(value)
    return None


def would_drop(row, max_age_days=DEFAULT_MAX_AGE_DAYS):
    """(True, reason) when the acronym rule would keep this row off the page."""
    domain = (row.get("domain") or "").lower()
    if is_public_institution(domain):
        return True, "public institution domain (.gov/.edu/.mil/.ac)"
    age = age_days(row)
    if isinstance(age, int) and age > max_age_days:
        return True, "registered %d days ago (older than %d)" % (age, max_age_days)
    return False, ""


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True, help="dataset JSON with an entries list")
    ap.add_argument("--max-age-days", type=int, default=DEFAULT_MAX_AGE_DAYS)
    args = ap.parse_args(argv)

    dataset = json.load(open(args.file, encoding="utf-8"))
    rows = dataset.get("entries") or []
    dropped = []
    for row in rows:
        hit, why = would_drop(row, args.max_age_days)
        if hit:
            dropped.append((row.get("domain"), row.get("brand"), why))
    print("rows: %d | the rule would drop %d" % (len(rows), len(dropped)))
    for domain, brand, why in dropped:
        print("  drop %-40s %-32s %s" % (domain, brand or "-", why))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
