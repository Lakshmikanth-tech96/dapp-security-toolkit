# DApp Scam Checker — No-UI, Script-Only Project

A practical, free, script-based toolkit to assess whether a third‑party DApp (domain + smart contract) is genuine or suspicious. No app/website needed — runs locally as Python scripts.

This project analyzes DApps by checking:
- Smart contract verification (via Etherscan API)
- Domain reputation (WHOIS, DNS, Google Safe Browsing, urlscan.io)
- Community-sourced scam intelligence (CryptoScamDB)
- Risk scoring system with heuristic flags

## Features
- Smart contract verification (Etherscan) + proxy implementation checks
- Domain reputation: WHOIS age, DNS, Google Safe Browsing (optional), urlscan.io (optional)
- Community intel: CryptoScamDB lookups (domain + address)
- Risk score with flags, CLI only

## Install
```
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
pip install -r requirements.txt
cp config_example.py config.py  # fill API keys
```

## Usage
```
python dapp_checker.py --domain app.example.org --address 0x0000000000000000000000000000000000000000
python dapp_checker.py --domain app.example.org
python dapp_checker.py --address 0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D
```

## Notes
- Free tiers are sufficient. Leave optional keys empty to skip those checks.
- This is a heuristic helper, not an oracle.
