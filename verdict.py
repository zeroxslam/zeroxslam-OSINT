"""
verdict.py - turn the raw checks into one plain answer about a site.

The other modules report facts. This one reads them and says what they add up
to: looks safe / be careful / suspicious / dangerous.

Two rules it never breaks:

  1. Every point in the score comes from a check that actually answered. A
     check that failed adds nothing and is listed as missing.
  2. If the important checks are missing, it says "not enough information"
     instead of "looks safe". Silence is not a clean bill of health.

    python3 verdict.py example.com
"""

import domain_intel
import ip_lookup

# what each signal is worth, and how to describe it
DANGEROUS_AT = 70
SUSPICIOUS_AT = 40
CAUTION_AT = 12


def _pct(score):
    return max(0, min(100, int(round(score))))


def assess(target):
    base = domain_intel.check(target)
    domain = base["domain"]
    out = {"target": (target or "").strip(), "domain": domain, "score": 0,
           "verdict": "unknown", "reasons": [], "missing": [], "checked": []}

    if not domain:
        out["verdict"] = "invalid"
        return out

    score = 0
    reasons = out["reasons"]
    missing = out["missing"]
    checked = out["checked"]

    def add(points, text):
        nonlocal score
        score += points
        reasons.append({"points": points, "text": text})

    # ---- whois: the strongest single signal
    w = base["whois"]
    if w["ok"]:
        checked.append("whois")
        days = w["data"]["age_days"]
        if days is None:
            missing.append("domain age")
        elif days < 30:
            add(40, "the domain was registered %d days ago" % days)
        elif days < 90:
            add(25, "the domain is only %d days old" % days)
        elif days < 365:
            add(10, "the domain is less than a year old (%d days)" % days)
        else:
            add(0, "the domain is %.1f years old" % (days / 365.0))
    else:
        missing.append("whois")

    # ---- dns / dmarc
    d = base["dns"]
    if d["ok"]:
        checked.append("dns")
        dmarc = " ".join(d["data"].get("DMARC") or []).lower()
        if not dmarc:
            add(15, "the domain has no DMARC record, so anyone can send email as it")
        elif "p=none" in dmarc:
            add(8, "the domain has DMARC but only in monitor mode (p=none)")
        else:
            add(0, "email is protected by DMARC")
        if not (d["data"].get("MX") or []):
            add(5, "the domain cannot receive email at all")
    else:
        missing.append("dns")

    # ---- ssl
    s = base["ssl"]
    if s["ok"]:
        checked.append("ssl")
        if not s["data"]["valid"]:
            add(30, "the security certificate does not verify")
        else:
            add(0, "the certificate verifies")
    else:
        missing.append("ssl")

    # ---- virustotal
    v = base["vt"]
    if v["ok"]:
        checked.append("virustotal")
        bad = v["data"]["malicious"] + v["data"]["suspicious"]
        if bad:
            add(min(45, 12 + bad * 3),
                "%d engines flag this site as dangerous" % bad)
        else:
            add(0, "no engine flags this site")
    else:
        missing.append("virustotal")

    # ---- where the server actually is
    ipr = ip_lookup.lookup(domain)
    if ipr["ok"]:
        checked.append("ip")
        out["host"] = {"ip": ipr["ip"], "country": ipr["country"],
                       "org": ipr["org"], "city": ipr["city"]}
    else:
        missing.append("ip")

    # ---- decide, honestly
    score = _pct(score)
    out["score"] = score
    critical = {"whois", "dns", "ssl"}
    have = critical & set(checked)
    if len(have) == 0:
        out["verdict"] = "unknown"
    elif len(have) == 1 and not v["ok"]:
        out["verdict"] = "unknown"
    elif score >= DANGEROUS_AT:
        out["verdict"] = "dangerous"
    elif score >= SUSPICIOUS_AT:
        out["verdict"] = "suspicious"
    elif score >= CAUTION_AT:
        out["verdict"] = "caution"
    else:
        out["verdict"] = "looks safe"

    if out["verdict"] == "unknown":
        reasons.insert(0, {"points": 0,
                           "text": "not enough checks answered to judge this site"})
    return out


VERDICT_AR = {
    "dangerous": "خطر",
    "suspicious": "مشبوه",
    "caution": "خد بالك",
    "looks safe": "شكله سليم",
    "unknown": "مش قادر أحكم",
    "invalid": "مش دومين",
}


def as_text(result):
    lines = ["=== %s ===" % (result["domain"] or result["target"] or "?"), ""]
    lines.append("verdict : %s" % result["verdict"].upper())
    arabic_verdict = VERDICT_AR.get(result["verdict"], "")
    if arabic_verdict:
        # The Arabic goes on its own line. Tk draws left to right, so Arabic
        # put after Latin on the same line comes out unreadable however it is
        # reordered - the two directions have to be on separate lines.
        lines.append("          %s" % arabic_verdict)
    lines.append("score   : %d / 100" % result["score"])
    host = result.get("host")
    if host:
        lines.append("hosted  : %s, %s (%s)" % (host["ip"],
                                                host["org"] or "unknown network",
                                                host["country"] or "?"))
    lines.append("")
    for r in result["reasons"]:
        sign = "+" if r["points"] > 0 else " "
        lines.append("  %s%-3d %s" % (sign, r["points"], r["text"]))
    if result["missing"]:
        lines.append("")
        lines.append("  could not check: %s" % ", ".join(result["missing"]))
    return "\n".join(lines)


if __name__ == "__main__":
    import sys

    what = sys.argv[1] if len(sys.argv) > 1 else ""
    if not what:
        print("usage: python3 verdict.py example.com")
    else:
        print(as_text(assess(what)))
