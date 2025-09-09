from config import RISK_WEIGHTS

def compute_score(flags: list[str]):
    score = 0
    breakdown = {}
    for f in flags:
        w = RISK_WEIGHTS.get(f, 0)
        score += w
        breakdown[f] = w
    return min(score, 100), breakdown

def _emoji(score: int) -> str:
    if score >= 70:
        return "🔴"
    if score >= 40:
        return "🟠"
    return "🟢"

def print_report(report: dict):
    print("\n==== DApp Scam Checker Report ====")
    dom = report["details"].get("domain")
    addr = report["details"].get("address")
    if dom:
        print(f"Domain: {dom}")
    if addr:
        print(f"Address: {addr}")
    print("Flags:", ", ".join(sorted(set(report["flags"])) or ["none"]))
    print(f"Risk Score: {report['score']} / 100 {_emoji(report['score'])}")
    print("\n--- Details ---")
    for k, v in report["details"].items():
        print(f"{k}: {v}")
    if report.get("intel"):
        print("\n--- Intel ---")
        for k, v in report["intel"].items():
            vs = str(v)
            print(f"{k}: {vs[:500]}...")
    print("=================================\n")
