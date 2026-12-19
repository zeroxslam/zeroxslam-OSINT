#!/usr/bin/env python3
"""watch_ownership.py - is the domain the brand's own, someone else's, or unknown?

A brand name inside a domain is not evidence that the domain is not the brand's.
Vodafone's own PKI domain carries the word "vodafone" and sits on Vodafone's own
nameservers; listing it under "domains that are not theirs" is a false statement.
So before a row is published we ask three questions whose answers come from
outside our own data:

  * who is the domain registered to (RDAP, from the registry that owns the TLD);
  * which nameservers answer for it, compared with the brand's own official
    domain's nameservers;
  * what organisation does the certificate issuer name (an OV/EV certificate
    names the organisation; a domain-validated one does not).

Any one of them pointing at the brand means the domain is the brand's own. If
none of them can be answered, the ownership is unknown, and an unknown domain is
never shown as "not theirs".

The answer is one of: "theirs", "not_theirs", "unknown", with the reasons kept
so the page can say why it left a row out.
"""

import json
import os
import socket
import ssl
import urllib.request

from watch_acronym_rule import is_public_institution

UA = {"User-Agent": "checklink-ownership/1.0"}
DOH = "https://cloudflare-dns.com/dns-query?name=%s&type=NS"
TIMEOUT = 6.0
BRANDS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "watch_brands.json")

# registry RDAP endpoints, by the end of the TLD
RDAP_BASES = (
    ("co.uk", "https://rdap.nominet.uk/uk/domain/"),
    ("com", "https://rdap.verisign.com/com/v1/domain/"),
    ("net", "https://rdap.verisign.com/net/v1/domain/"),
    ("dev", "https://pubapi.registry.google/rdap/domain/"),
    ("online", "https://rdap.donuts.co/rdap/domain/"),
    ("fr", "https://rdap.nic.fr/domain/"),
    ("cz", "https://rdap.nic.cz/domain/"),
    ("org", "https://rdap.publicinterestregistry.org/rdap/domain/"),
    ("app", "https://pubapi.registry.google/rdap/domain/"),
    ("shop", "https://rdap.gmoregistry.net/rdap/domain/"),
    ("cc", "https://ccrdap.verisign.com/cc/v1/domain/"),
    ("co", "https://rdap.nic.co/domain/"),
)

# Domains that pass the three checks but look like they could be the brand's own
# (a subsidiary, a product domain, a partner operator). They stay off the page
# until someone checks them by hand; each line says why it was held.
HOLD = {
    "careem-pay.com": "Careem's own payment brand is plausible; registrar GoDaddy like careem.com",
    "geidea.net": "Geidea's own .net is plausible; AWS nameservers like geidea.com",
    "geidea.services": "same as geidea.net",
    "technical-service-portal-test-vodafone.de": "reads like Vodafone's own test portal; AWS nameservers",
    "cytamobile-vodafone.com": "Cyta's Vodafone Cyprus joint venture, not an impersonation",
    "orange.co.th": "Orange Thailand is plausible; CSC corporate DNS like orange.eg",
    "hsbc-online-banking.co.uk": "seven-year-old domain serving a mail-server page; not the bank's, but not a live phish either",
    "hdb.gov.sg": "Singapore's Housing and Development Board; the acronym collides with the bank and the domain is a government site",
}

_ns_cache = {}
_brand_ns_cache = {}


def _get(url, headers=None, timeout=TIMEOUT):
    req = urllib.request.Request(url, headers={**UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as f:
        return f.read().decode("utf-8", "replace")


def _brand_config(brand_token):
    try:
        cfg = json.load(open(BRANDS_FILE, encoding="utf-8"))
    except Exception:
        return {}
    for brand in cfg.get("brands") or []:
        token = brand.get("token") or brand.get("brand_id") or ""
        if token and token.lower() == (brand_token or "").lower():
            return brand
    return {}


def brand_official(brand_token):
    """The brand's own official domains, from the scanner's brand list."""
    brand = _brand_config(brand_token)
    return [d for d in (brand.get("official") or []) if isinstance(d, str) and d]


def brand_own_domains(brand_token):
    """Domains the brand is known to own beyond its main official ones.

    Each entry here was checked by hand against the registry or the brand's own
    network; the list is evidence, not a guess. It exists because some of the
    brand's own domains sit on infrastructure the nameserver and issuer checks
    cannot tie back to the brand.
    """
    brand = _brand_config(brand_token)
    return [d.lower() for d in (brand.get("own_domains") or []) if isinstance(d, str) and d]


def nameservers(domain):
    """NS records for a domain, lowercased, without trailing dots. [] if none."""
    domain = (domain or "").lower()
    if domain in _ns_cache:
        return _ns_cache[domain]
    try:
        raw = _get(DOH % domain, {"accept": "application/dns-json"})
        data = json.loads(raw)
        out = sorted({a["data"].rstrip(".").lower() for a in (data.get("Answer") or [])
                      if a.get("type") in (1, 2)})
    except Exception:
        out = []
    _ns_cache[domain] = out
    return out


def brand_nameservers(brand_token):
    """Every nameserver the brand's own official domains answer on."""
    if brand_token in _brand_ns_cache:
        return _brand_ns_cache[brand_token]
    out = set()
    for official in brand_official(brand_token):
        out.update(nameservers(official))
    out = sorted(out)
    _brand_ns_cache[brand_token] = out
    return out


def _rdap_base(domain):
    for suffix, base in RDAP_BASES:
        if domain.endswith("." + suffix):
            return base
    return ""


def registrant_org(domain):
    """The registrant organisation from the registry's RDAP, or "" if not disclosed."""
    base = _rdap_base(domain)
    if not base:
        return ""
    try:
        raw = _get(base + domain, {"accept": "application/rdap+json"})
        data = json.loads(raw)
    except Exception:
        return ""
    for ent in data.get("entities") or []:
        if "registrant" not in (ent.get("roles") or []):
            continue
        vcard = ent.get("vcardArray") or []
        if len(vcard) > 1:
            for item in vcard[1]:
                if item[0] in ("fn", "org"):
                    value = item[3]
                    if isinstance(value, list):
                        value = value[0] if value else ""
                    if isinstance(value, str) and value.strip():
                        return value.strip()
    return ""


BRAND_REGISTRARS = (
    "csc corporate domains", "corporation service company", "com laude", "nom-iq",
    "markmonitor", "safenames", "ip twins", "team blue",
)


def registrar_org(domain):
    """The registrar's name from the registry's RDAP, or ""."""
    base = _rdap_base(domain)
    if not base:
        return ""
    try:
        raw = _get(base + domain, {"accept": "application/rdap+json"})
        data = json.loads(raw)
    except Exception:
        return ""
    for ent in data.get("entities") or []:
        if "registrar" not in (ent.get("roles") or []):
            continue
        vcard = ent.get("vcardArray") or []
        if len(vcard) > 1:
            for item in vcard[1]:
                if item[0] in ("fn", "org"):
                    value = item[3]
                    if isinstance(value, list):
                        value = value[0] if value else ""
                    if isinstance(value, str) and value.strip():
                        return value.strip()
    return ""


def brand_registrar(brand_token):
    """The registrar that holds the brand's own official domain, when it is a
    brand-protection registrar (the kind companies use for their own names)."""
    key = "reg:" + (brand_token or "")
    if key in _ns_cache:
        return _ns_cache[key]
    out = ""
    for official in brand_official(brand_token):
        reg = registrar_org(official)
        if reg and any(b in reg.lower() for b in BRAND_REGISTRARS):
            out = reg
            break
    _ns_cache[key] = out
    return out


def cert_issuer_org(domain, hint=None):
    """The organisation the certificate issuer names, from a live handshake.

    `hint` is the issuer string the scan already holds for the row; it is only
    used when it names an organisation (an OV/EV certificate). A handshake is
    tried first because it is the certificate the domain actually serves.
    """
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert() or {}
        for rdn in (cert.get("issuer") or ()):
            for key, value in rdn:
                if key in ("organizationName", "O") and value:
                    return value.strip()
        return ""
    except Exception:
        pass
    text = hint or ""
    marker = "O="
    if marker in text:
        start = text.index(marker) + len(marker)
        end = len(text)
        for sep in (",", ";"):
            pos = text.find(sep, start)
            if pos != -1:
                end = min(end, pos)
        value = text[start:end].strip().strip('"')
        if value and "Let's Encrypt" not in value and "DigiCert Inc" not in value:
            return value
    return ""


PROVIDER_MARKERS = ("awsdns", "cloudflare", "azure-dns", "domaincontrol", "dyna-ns",
                    "ui-dns", "forpsi", "atom.com", "namefind", "abovedomains",
                    "cscdns", "cscudns", "comlaude", "akam.net", "registrar-servers")


def _provider(ns_list):
    """The hosting/DNS provider a nameserver belongs to, as a rough family name."""
    for ns_name in ns_list:
        for marker in PROVIDER_MARKERS:
            if marker in ns_name:
                return marker
    parts = (ns_list[0].split(".") if ns_list else [])
    return ".".join(parts[-2:]) if len(parts) >= 2 else ""


def _brand_words(brand_token, official):
    """The words that, inside an organisation name, mean the brand itself."""
    words = set()
    token = (brand_token or "").lower().strip()
    if token and "." not in token and len(token) > 2:
        words.add(token)
    label = (official or "").split(".")[0].lower()
    if label and len(label) > 2:
        words.add(label)
    return words


def check(domain, brand_token, official=None, issuer_hint=None, deep=True):
    """Return {ownership, why} for one row.

    deep=False skips the live handshake, for rows already known to be dead.
    """
    domain = (domain or "").lower()
    official = official or (brand_official(brand_token) or [""])[0]
    words = _brand_words(brand_token, official)
    why = []

    # A brand TLD is the brand's own registry: anything under .amazon is Amazon's.
    tld = domain.rsplit(".", 1)[-1] if "." in domain else ""
    if tld and (tld in words or tld == (brand_token or "").lower()):
        return {"ownership": "theirs",
                "why": ["the domain sits under the brand's own top-level domain .%s" % tld]}

    # A government, academic or military domain is never an impersonation target:
    # hdb.gov.sg is Singapore's Housing and Development Board, not the bank whose
    # acronym is HDB. This is the repair, not a policy about domain age.
    if is_public_institution(domain):
        return {"ownership": "public_institution",
                "why": ["a government, academic or military domain is never an impersonation target"]}

    if domain in HOLD:
        return {"ownership": "unknown", "why": ["held for a hand check: %s" % HOLD[domain]]}

    if domain in brand_own_domains(brand_token):
        return {"ownership": "theirs",
                "why": ["the brand's own domain (checked by hand: %s)" % domain]}

    reg = registrant_org(domain)
    ns = nameservers(domain)
    bn = brand_nameservers(brand_token) if official else []
    iss = cert_issuer_org(domain, issuer_hint) if deep else (issuer_hint or "")

    theirs = False
    if reg and any(w in reg.lower() for w in words):
        theirs = True
        why.append("registrant %s" % reg)
    elif reg:
        why.append("registrant %s" % reg)

    if ns and bn:
        overlap = sorted(set(ns) & set(bn))
        if overlap:
            theirs = True
            why.append("nameservers %s are the brand's own" % ", ".join(overlap))
        else:
            why.append("nameservers %s" % ", ".join(ns[:3]))
    elif ns:
        why.append("nameservers %s (brand's own not known)" % ", ".join(ns[:3]))
    else:
        why.append("nameservers unknown")

    same_registrar = ""
    if not theirs:
        mine = registrar_org(domain)
        brand_reg = brand_registrar(brand_token)
        if mine and brand_reg and mine.lower() == brand_reg.lower():
            theirs = True
            why.append("registrar %s is the brand's own registrar" % mine)
        elif mine:
            same_registrar = mine

    if iss:
        if any(w in iss.lower() for w in words):
            theirs = True
            why.append("certificate issuer %s" % iss)
        else:
            why.append("certificate issuer %s" % iss)
    else:
        why.append("certificate issuer unknown")

    if theirs:
        return {"ownership": "theirs", "why": why}

    # The brand's own domain and a domain with the brand's name sitting on the same
    # hosting provider: it may be the brand's own (a subsidiary, a product domain).
    # That is not enough to call it theirs, and not enough to call it not theirs.
    label = domain.split(".")[0]
    brand_provider = _provider(bn) if bn else ""
    domain_provider = _provider(ns) if ns else ""
    if label and label in words and brand_provider and brand_provider == domain_provider:
        return {"ownership": "unknown",
                "why": why + ["the domain sits on the same DNS provider as the brand's own domain (%s)" % brand_provider]}

    # A domain whose own label is exactly the brand word and which answers on its
    # own nameservers cannot be called "not theirs": it may be the brand's own
    # domain in another country, or a different company that happens to share the
    # name. Both are reasons to leave it off the page, not to publish it.
    label = domain.split(".")[0]
    self_hosted = any(ns_name.endswith("." + domain) for ns_name in ns)
    if label and label in words and self_hosted:
        return {"ownership": "unknown",
                "why": why + ["the domain runs its own nameservers under the brand's name, "
                              "so it may be the brand's own or another company with the same name"]}
    known = bool(reg or ns or iss)
    if not known:
        return {"ownership": "unknown", "why": why}
    return {"ownership": "not_theirs", "why": why}
