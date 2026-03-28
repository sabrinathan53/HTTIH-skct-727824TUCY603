# student_name: Sabari | roll_number: 727824TUCY603

"""
=====================================================================
  analyze_results.py — Stage 3: Analyze & Report Results
  Student  : Sabari
  Roll No  : 727824TUCY603
  Project  : SKCT_727824TUCY603_VPN_Tor_Detector
  Date     : 2026-03-28
=====================================================================
"""

import os
import json
import csv
import datetime

ROLL_NUMBER  = "727824TUCY603"
STUDENT_NAME = "Sabari"
RESULTS_DIR  = "outputs"

def timestamp():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def banner():
    print("=" * 60)
    print("  STAGE 3 — Analyze Results")
    print(f"  Roll No  : {ROLL_NUMBER}")
    print(f"  Student  : {STUDENT_NAME}")
    print(f"  Time     : {timestamp()}")
    print("=" * 60)

def load_results():
    combined = os.path.join(RESULTS_DIR, "results_combined.json")
    if os.path.exists(combined):
        with open(combined) as f:
            return json.load(f)

    # fallback: load individual test files
    all_results = []
    for fname in ["results_test1.json", "results_test2.json", "results_test3.json"]:
        path = os.path.join(RESULTS_DIR, fname)
        if os.path.exists(path):
            with open(path) as f:
                all_results.extend(json.load(f))
    return all_results

def print_table(results):
    print(f"\n  {'#':<4} {'IP':<22} {'PORT':<7} {'VERDICT':<26} {'CONF':<8} {'TOR':<5} {'VPN'}")
    print("  " + "─" * 80)
    for i, r in enumerate(results, 1):
        tor = "YES" if r.get("is_tor") else "no"
        vpn = "YES" if r.get("is_vpn") else "no"
        print(f"  {i:<4} {r['ip']:<22} {r['port']:<7} {r['verdict']:<26} {r['confidence']:<8} {tor:<5} {vpn}")

def print_statistics(results):
    total    = len(results)
    tor_det  = sum(1 for r in results if r.get("is_tor"))
    vpn_det  = sum(1 for r in results if r.get("is_vpn"))
    port_det = sum(1 for r in results if r.get("port_type"))
    clean    = sum(1 for r in results if r.get("verdict") == "CLEAN")
    high_conf= sum(1 for r in results if r.get("confidence") == "High")
    med_conf = sum(1 for r in results if r.get("confidence") == "Medium")

    print("\n  ── Statistics ────────────────────────────────")
    print(f"  Total Entries Analyzed   : {total}")
    print(f"  Tor Traffic Detected     : {tor_det}  ({tor_det*100//total if total else 0}%)")
    print(f"  VPN Traffic Detected     : {vpn_det}  ({vpn_det*100//total if total else 0}%)")
    print(f"  Port-based Detection     : {port_det}")
    print(f"  Clean (No Threat)        : {clean}  ({clean*100//total if total else 0}%)")
    print(f"  High Confidence Hits     : {high_conf}")
    print(f"  Medium Confidence Hits   : {med_conf}")

def print_test_case_breakdown(results):
    print("\n  ── Test Case Breakdown ───────────────────────")
    # Results are stored in order: TC1(3), TC2(3), TC3(5)
    test_cases = [
        ("Test Case 1 — Normal Traffic",    results[0:3]  if len(results) >= 3  else results),
        ("Test Case 2 — Tor Exit Nodes",    results[3:6]  if len(results) >= 6  else []),
        ("Test Case 3 — VPN Provider IPs",  results[6:11] if len(results) >= 11 else []),
    ]
    for name, subset in test_cases:
        if not subset:
            continue
        verdicts = [r["verdict"] for r in subset]
        print(f"\n  {name}")
        for r in subset:
            print(f"    {r['ip']:<22} → {r['verdict']}")

def save_csv_report(results):
    path = os.path.join(RESULTS_DIR, f"analysis_report_{ROLL_NUMBER}.csv")
    fields = ["roll_number","timestamp","ip","port","ip_class",
              "is_tor","is_vpn","verdict","confidence","port_service"]
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(results)
    print(f"\n[+] CSV report saved : {path}")
    return path

def save_text_report(results):
    path = os.path.join(RESULTS_DIR, "analysis_report.txt")
    with open(path, "w", encoding="utf-8") as f:
        f.write("=" * 60 + "\n")
        f.write("VPN & Tor Traffic Detector — Analysis Report\n")
        f.write(f"Student   : {STUDENT_NAME}\n")
        f.write(f"Roll No   : {ROLL_NUMBER}\n")
        f.write(f"Generated : {timestamp()}\n")
        f.write("=" * 60 + "\n\n")
        for i, r in enumerate(results, 1):
            f.write(f"Entry {i}:\n")
            f.write(f"  IP        : {r['ip']}\n")
            f.write(f"  Port      : {r['port']}\n")
            f.write(f"  Verdict   : {r['verdict']}\n")
            f.write(f"  Confidence: {r['confidence']}\n")
            f.write(f"  Tor       : {r.get('is_tor')}\n")
            f.write(f"  VPN       : {r.get('is_vpn')}\n")
            for d in r.get("details", []):
                f.write(f"  → {d}\n")
            f.write("\n")
    print(f"[+] Text report saved: {path}")
    return path

def main():
    banner()
    print(f"\n[*] Roll Number : {ROLL_NUMBER}")
    print(f"[*] Timestamp   : {timestamp()}")

    print("\n[*] Loading results...")
    results = load_results()

    if not results:
        print("[!] No results found. Run run_tool.py first.")
        return

    print(f"[+] Loaded {len(results)} entries.\n")

    print_table(results)
    print_statistics(results)
    print_test_case_breakdown(results)
    save_csv_report(results)
    save_text_report(results)

    print(f"\n[+] Roll No: {ROLL_NUMBER} — Stage 3 DONE")
    print(f"[+] Analysis complete. Timestamp: {timestamp()}\n")

if __name__ == "__main__":
    main()
