#!/usr/bin/env python3
import argparse
from rules.scoring import compute_score, print_report
from intel.domain_reputation import domain_checks
from intel.cryptoscamdb import cryptoscamdb_lookup
from chains.ethereum import analyze_contract

def main():
    parser = argparse.ArgumentParser(description="DApp Scam Checker (no UI)")
    parser.add_argument("--domain", help="DApp domain, e.g. app.example.org", required=False)
    parser.add_argument("--address", help="Contract address (0x...) on Ethereum", required=False)
    args = parser.parse_args()

    report = {"flags": [], "details": {}, "score": 0}

    if args.domain:
        report["details"]["domain"] = args.domain
        domain_result = domain_checks(args.domain)
        report["details"]["domain_checks"] = domain_result
        report["flags"].extend(domain_result.get("flags", []))

        # CryptoScamDB by domain
        csdb_domain = cryptoscamdb_lookup(domain=args.domain)
        if csdb_domain.get("listed"):
            report["flags"].append("listed_in_cryptoscamdb")
            report.setdefault("intel", {})["cryptoscamdb_domain"] = csdb_domain

    if args.address:
        report["details"]["address"] = args.address
        contract_result = analyze_contract(args.address)
        report["details"]["contract_checks"] = contract_result
        report["flags"].extend(contract_result.get("flags", []))

        # CryptoScamDB by address
        csdb_addr = cryptoscamdb_lookup(address=args.address)
        if csdb_addr.get("listed"):
            report["flags"].append("listed_in_cryptoscamdb")
            report.setdefault("intel", {})["cryptoscamdb_address"] = csdb_addr

    score, breakdown = compute_score(report["flags"])
    report["score"] = score
    report["breakdown"] = breakdown

    print_report(report)

if __name__ == "__main__":
    main()
