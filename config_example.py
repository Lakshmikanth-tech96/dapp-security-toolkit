# Rename to config.py after filling
ETHERSCAN_API_KEY = "YOUR_ETHERSCAN_API_KEY"  # free tier is fine
GOOG_SAFE_BROWSING_API_KEY = ""  # optional
URLSCAN_API_KEY = ""  # optional

# Heuristic thresholds (tweak to taste)
MIN_DOMAIN_AGE_DAYS = 30      # <30 days old => suspicious
RISK_WEIGHTS = {
    "unverified_contract": 35,
    "proxy_unverified_impl": 25,
    "unlimited_approval": 25,
    "setApprovalForAll_true": 20,
    "very_new_domain": 20,
    "gsb_malicious": 45,
    "urlscan_malicious": 35,
    "listed_in_cryptoscamdb": 60,
    "invalid_address": 40,
}

# Optional: maintain a local allowlist of official contracts per project
OFFICIAL_ALLOWLIST_PATH = "data/allowlists/official_contracts.example.json"
