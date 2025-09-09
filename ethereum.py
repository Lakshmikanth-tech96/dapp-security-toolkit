import requests
from eth_utils import to_checksum_address
from config import ETHERSCAN_API_KEY

ETHERSCAN_API = "https://api.etherscan.io/api"

def _etherscan(method, **params):
    q = {"module": "contract", "action": method, "apikey": ETHERSCAN_API_KEY}
    q.update(params)
    r = requests.get(ETHERSCAN_API, params=q, timeout=20)
    r.raise_for_status()
    return r.json()

def _get_source(address):
    return _etherscan("getsourcecode", address=address)

def _get_abi(address):
    res = _etherscan("getabi", address=address)
    if res.get("status") == "1":
        return res.get("result")
    return None

def analyze_contract(address: str) -> dict:
    result = {"flags": [], "source": None, "abi": None, "is_proxy": False, "impl_address": None}
    try:
        address = to_checksum_address(address)
    except Exception:
        result["flags"].append("invalid_address")
        return result

    # 1) Source verification
    src = _get_source(address)
    status = src.get("status")
    if status == "1" and src.get("result"):
        sd = src["result"][0]
        verified = sd.get("ABI", "").strip() not in ("", "Contract source code not verified")
        result["source"] = {
            "verified": verified,
            "contractName": sd.get("ContractName"),
            "implementation": sd.get("Implementation"),
            "proxy": sd.get("Proxy") == "1",
        }
    else:
        result["source"] = {"verified": False}

    if not result["source"]["verified"]:
        result["flags"].append("unverified_contract")

    # 2) Proxy detection
    if result["source"].get("proxy"):
        result["is_proxy"] = True
        impl = result["source"].get("implementation")
        result["impl_address"] = impl
        if impl:
            impl_src = _get_source(impl)
            impl_verified = False
            if impl_src.get("status") == "1" and impl_src.get("result"):
                impl_verified = impl_src["result"][0].get("ABI", "").strip() not in ("", "Contract source code not verified")
            if not impl_verified:
                result["flags"].append("proxy_unverified_impl")
        else:
            result["flags"].append("proxy_unverified_impl")

    # 3) ABI (optional light check; conservative)
    abi_json = _get_abi(address)
    if abi_json:
        result["abi"] = abi_json
    return result
