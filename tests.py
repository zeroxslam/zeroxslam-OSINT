"""
tests.py - the checks that must pass before this tool is trusted.

Run it after any change:

    python3 tests.py

Two kinds of test:
  offline - fixed inputs, no network, always the same answer
  network - asks the real sources; these can fail on a bad connection

Exit code is 0 only when every test passes.
"""

import time

import domain_intel
import identity_intel
import osint_suite
import tool_tabs
import ip_lookup
import name_search
import username_check
import verdict

RESULTS = []


def record(group, name, ok, detail=""):
    RESULTS.append((group, name, ok, detail))
    print("  %s  %s%s" % ("PASS" if ok else "FAIL", name,
                          "" if ok or not detail else "   -> " + detail))


# ------------------------------------------------------------------ offline
def test_offline():
    print("offline")

    v = name_search.variants("Eyad Hassan")
    record("offline", "variants: first+last comes first",
           v[0] == "eyadhassan", str(v))
    record("offline", "variants: dotted form present", "eyad.hassan" in v, str(v))
    record("offline", "variants: no duplicates", len(v) == len(set(v)), str(v))
    record("offline", "variants: empty name gives nothing",
           name_search.variants("") == [])
    record("offline", "variants: one word still gives a guess",
           name_search.variants("blue")[0] == "blue")

    record("offline", "domain: strips scheme and path",
           domain_intel.clean_domain("https://example.com/a/b?c=1") == "example.com")
    record("offline", "domain: bare host stays as is",
           domain_intel.clean_domain("Example.COM") == "example.com")
    record("offline", "domain: empty input gives empty",
           domain_intel.clean_domain("") == "")

    record("offline", "email: rejects a bad address",
           identity_intel.email_check("not-an-email").find("not a valid email") >= 0)
    record("offline", "email: knows a disposable domain",
           "disposable" in identity_intel.email_check("x@mailinator.com"))
    record("offline", "email: does not call a normal domain disposable",
           "disposable / temporary" not in identity_intel.email_check("someone@gmail.com"))

    record("offline", "phone: reads the country",
           "Egypt" in identity_intel.phone_check("+201000000000"))
    record("offline", "phone: refuses a number with no country code",
           "no country code" in identity_intel.phone_check("0100000000"))

    record("offline", "suite: the window has all six tabs",
           [t[0] for t in osint_suite.TABS] ==
           ["USERNAME", "NAME", "IP", "DOMAIN", "EMAIL", "PHONE"],
           str([t[0] for t in osint_suite.TABS]))
    record("offline", "suite: every tab has a worker that can be called",
           all(callable(t[2]) for t in osint_suite.TABS))

    record("offline", "app tabs: the four extra tools are all wired",
           tool_tabs.MODES == ("ip", "domain", "email", "phone"),
           str(tool_tabs.MODES))
    record("offline", "app tabs: every tool has a hint and a status line",
           all(m in tool_tabs.MODE_HINT and m in tool_tabs.MODE_STATUS
               for m in tool_tabs.MODES))
    lines = []
    tool_tabs.describe("ip", "192.168.1.1", lines.append)
    record("offline", "app tabs: a private address is refused, not looked up",
           "not a public address" in "".join(lines))
    lines = []
    tool_tabs.describe("domain", "", lines.append)
    record("offline", "app tabs: an empty box says nothing typed",
           "nothing typed" in "".join(lines))

    record("offline", "ip: rejects a private address",
           ip_lookup.lookup("192.168.1.1")["status"] == "invalid")
    record("offline", "ip: rejects a loopback address",
           ip_lookup.lookup("127.0.0.1")["status"] == "invalid")

    # ---- the verdict rules, with fixed data so they never flake
    real_check, real_lookup = domain_intel.check, ip_lookup.lookup

    def fake(age_days=4000, dmarc="v=DMARC1; p=reject", mx="10 mail.x",
             ssl_ok=True, vt_bad=0, whois=True, dns=True, ssl=True, vt=True):
        def check(_target):
            return {
                "target": "x.com", "domain": "x.com",
                "whois": ({"status": "ok", "ok": True, "error": "",
                           "data": {"age_days": age_days}} if whois
                          else {"status": "unavailable", "ok": False, "error": "x", "data": {}}),
                "dns": ({"status": "ok", "ok": True, "error": "",
                         "data": {"MX": [mx] if mx else [], "DMARC": [dmarc] if dmarc else []}}
                        if dns else {"status": "unavailable", "ok": False, "error": "x", "data": {}}),
                "ssl": ({"status": "ok", "ok": True, "error": "",
                         "data": {"valid": ssl_ok, "issuer": "i", "from": "", "until": "", "sans": []}}
                        if ssl else {"status": "unavailable", "ok": False, "error": "x", "data": {}}),
                "vt": ({"status": "ok", "ok": True, "error": "",
                        "data": {"malicious": vt_bad, "suspicious": 0, "harmless": 0,
                                 "undetected": 0, "engines": 90}}
                       if vt else {"status": "no_key", "ok": False, "error": "no key", "data": {}}),
            }
        return check

    def with_fakes(**kw):
        domain_intel.check = fake(**kw)
        ip_lookup.lookup = lambda _t: {"ok": False, "status": "unavailable"}
        try:
            return verdict.assess("x.com")
        finally:
            domain_intel.check, ip_lookup.lookup = real_check, real_lookup

    record("offline", "verdict: an old, protected domain scores 0",
           with_fakes()["score"] == 0)
    record("offline", "verdict: a 3 day old domain with no DMARC is suspicious",
           with_fakes(age_days=3, dmarc="")["verdict"] == "suspicious",
           with_fakes(age_days=3, dmarc="")["verdict"])
    record("offline", "verdict: new + no DMARC + engines flagging it is dangerous",
           with_fakes(age_days=3, dmarc="", vt_bad=5)["verdict"] == "dangerous",
           with_fakes(age_days=3, dmarc="", vt_bad=5)["verdict"])
    record("offline", "verdict: no DMARC adds risk",
           with_fakes(dmarc="")["score"] > with_fakes()["score"])
    record("offline", "verdict: a broken certificate is caught",
           with_fakes(ssl_ok=False)["score"] >= 30)
    record("offline", "verdict: engines flagging it is caught",
           with_fakes(vt_bad=5)["score"] >= 25)
    record("offline", "verdict: nothing answered means unknown, not safe",
           with_fakes(whois=False, dns=False, ssl=False, vt=False)["verdict"] == "unknown")
    record("offline", "verdict: unknown never says looks safe",
           with_fakes(whois=False, dns=False, ssl=False, vt=False)["verdict"] != "looks safe")


# ------------------------------------------------------------------ network
def test_network():
    print("network")

    t = time.time()
    r = ip_lookup.lookup("8.8.8.8")
    record("network", "ip: 8.8.8.8 resolves with a country",
           r["ok"] and bool(r["country"]), r.get("error", ""))
    record("network", "ip: 8.8.8.8 has a network owner",
           r["ok"] and bool(r["org"]), r.get("error", ""))

    r = domain_intel.whois("example.com")
    record("network", "whois: example.com has a registration date",
           r["ok"] and bool(r["data"].get("registered")), r.get("error", ""))
    record("network", "whois: a nonexistent domain is not reported as ok",
           domain_intel.whois("thisdomaindoesnotexist12345.com")["status"] != "ok")

    r = domain_intel.dns("example.com")
    record("network", "dns: example.com has an A record",
           r["ok"] and bool(r["data"].get("A")), r.get("error", ""))

    r = domain_intel.ssl_cert("example.com")
    record("network", "ssl: example.com certificate verifies",
           r["ok"] and r["data"]["valid"], r.get("error", ""))

    r = verdict.assess("example.com")
    record("network", "verdict: example.com is not flagged",
           r["verdict"] == "looks safe", r["verdict"])
    r = verdict.assess("thisdomaindoesnotexist12345.com")
    record("network", "verdict: a dead domain is unknown, not safe",
           r["verdict"] == "unknown", r["verdict"])

    table = username_check.load_sites()
    record("network", "sites: data.json loaded with a full table",
           len(table) > 400, str(len(table)))
    small = {k: table[k] for k in ("GitHub",) if k in table}
    if small:
        r = username_check.check_username("torvalds", sites=small, threads=1)
        record("network", "username: a real account is found",
               len(r["found"]) == 1, str(r))
        r = username_check.check_username("zzzz-no-such-user-9f3a2b", sites=small, threads=1)
        record("network", "username: a made up account is not found",
               len(r["found"]) == 0, str(r))

    print("  (network tests took %.0fs)" % (time.time() - t))


def main():
    print("=== offline ===")
    test_offline()
    print()
    print("=== network ===")
    try:
        test_network()
    except Exception as e:
        record("network", "network tests ran", False, "%s: %s" % (type(e).__name__, e))

    passed = sum(1 for r in RESULTS if r[2])
    failed = [r for r in RESULTS if not r[2]]
    print()
    print("%d passed, %d failed" % (passed, len(failed)))
    if failed:
        print()
        for group, name, _ok, detail in failed:
            print("  FAILED [%s] %s %s" % (group, name, detail))
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
