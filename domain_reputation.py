import datetime as dt
import whois
import requests
import dns.resolver
from config import (
    GOOG_SAFE_BROWSING_API_KEY, URLSCAN_API_KEY, MIN_DOMAIN_AGE_DAYS
)

def _domain_age_days(domain: str):
    try:
        w = whois.whois(domain)
        created = w.creation_date
        if isinstance(created, list):
            created = created[0]
        if not created:
            return None
        return (dt.datetime.utcnow() - created.replace(tzinfo=None)).days
    except Exception:
        return None

def _dns_records(domain: str) -> dict:
    out = {"A": [], "AAAA": [], "CNAME": []}
    try:
        for rtype in ("A", "AAAA", "CNAME"):
            try:
                ans = dns.resolver.resolve(domain, rtype)
                out[rtype] = [str(r) for r in ans]
            except Exception:
                pass
    except Exception:
        pass
    return out

def _gsb_check(domain: str) -> dict:
    if not GOOG_SAFE_BROWSING_API_KEY:
        return {"enabled": False}
    url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOG_SAFE_BROWSING_API_KEY}"
    body = {
        "client": {"clientId": "dapp-scam-checker", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE","SOCIAL_ENGINEERING","POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": f"http://{domain}"}, {"url": f"https://{domain}"}]
        }
    }
    try:
        r = requests.post(url, json=body, timeout=20)
        r.raise_for_status()
        data = r.json()
        return {"enabled": True, "malicious": bool(data.get("matches")), "raw": data}
    except Exception:
        return {"enabled": True, "malicious": False, "raw": None}

def _urlscan_lookup(domain: str) -> dict:
    # Unauthenticated search allowed
    try:
        r = requests.get("https://urlscan.io/api/v1/search/", params={"q": f"domain:{domain}"}, timeout=20)
        if r.status_code == 200:
            js = r.json()
            total = js.get("total", 0)
            verdicts = []
            for item in js.get("results", [])[:10]:
                v = item.get("verdicts", {}).get("overall", {})
                if v:
                    verdicts.append(v.get("malicious", False))
            return {"enabled": True, "found": total > 0, "any_malicious": any(verdicts)}
    except Exception:
        pass
    return {"enabled": True, "found": False, "any_malicious": False}

def domain_checks(domain: str) -> dict:
    flags = []
    age = _domain_age_days(domain)
    if age is not None and age < MIN_DOMAIN_AGE_DAYS:
        flags.append("very_new_domain")
    dns = _dns_records(domain)
    gsb = _gsb_check(domain)
    if gsb.get("enabled") and gsb.get("malicious"):
        flags.append("gsb_malicious")
    urlscan = _urlscan_lookup(domain)
    if urlscan.get("any_malicious"):
        flags.append("urlscan_malicious")

    return {
        "flags": flags,
        "age_days": age,
        "dns": dns,
        "gsb": gsb,
        "urlscan": urlscan,
    }
