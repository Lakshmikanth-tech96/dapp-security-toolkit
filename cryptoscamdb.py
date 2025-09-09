import requests

CSDB_BASE = "https://api.cryptoscamdb.org/v1/"

def cryptoscamdb_lookup(domain: str = None, address: str = None) -> dict:
    try:
        if domain:
            r = requests.get(CSDB_BASE + "domains/" + domain, timeout=20)
            if r.status_code == 200:
                data = r.json()
                return {"listed": True, "data": data}
            return {"listed": False}
        if address:
            r = requests.get(CSDB_BASE + "addresses/" + address, timeout=20)
            if r.status_code == 200:
                data = r.json()
                return {"listed": True, "data": data}
            return {"listed": False}
    except Exception:
        return {"listed": False}
    return {"listed": False}
