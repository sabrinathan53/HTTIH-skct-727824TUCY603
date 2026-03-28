# student_name: Sabari
# roll_number: 727824TUCY603
# project_name: SKCT_727824TUCY603_VPN_Tor_Detector
# date: 2026-03-28

"""
=====================================================================
  VPN & Tor Traffic Detector — tool_main.py
  Student  : Sabari
  Roll No  : 727824TUCY603
  Project  : SKCT_727824TUCY603_VPN_Tor_Detector
  Date     : 2026-03-28
=====================================================================
"""

import socket
import struct
import os
import json
import csv
import datetime
import ipaddress
import sys
import urllib.request

# ─────────────────────────────────────────────
#  KNOWN DATA SETS
# ─────────────────────────────────────────────

# Well-known VPN port signatures
VPN_PORTS = {
    1194: "OpenVPN (UDP/TCP)",
    1723: "PPTP VPN",
    500:  "IPSec/IKE VPN",
    4500: "IPSec NAT-T VPN",
    1701: "L2TP VPN",
    443:  "SSL VPN / OpenVPN over HTTPS",
    8388: "Shadowsocks Proxy",
    1080: "SOCKS5 Proxy",
    3128: "HTTP Proxy (Squid)",
    8080: "HTTP Proxy",
}

# Known VPN provider IP prefixes (sample — real-world tools use large DBs)
KNOWN_VPN_PREFIXES = [
    "185.220.",   # Mullvad VPN
    "146.70.",    # NordVPN
    "104.223.",   # ExpressVPN
    "45.83.",     # ProtonVPN
    "194.165.",   # Hide.me VPN
    "37.19.",     # PureVPN
    "198.54.",    # Surfshark
    "91.108.",    # Telegram Proxy / Various VPNs
    "176.103.",   # AdGuard / VPN
    "10.8.",      # Common OpenVPN internal range
]

# Tor-related ports
TOR_PORTS = {
    9001: "Tor OR Port (relay)",
    9030: "Tor Dir Port",
    9050: "Tor SOCKS Port",
    9051: "Tor Control Port",
    9150: "Tor Browser SOCKS",
}

# Tor exit node list URL (official)
TOR_EXIT_NODE_URL = "https://check.torproject.org/torbulkexitlist"
TOR_CACHE_FILE    = "tor_exit_nodes.txt"

RESULTS_DIR = "outputs"
os.makedirs(RESULTS_DIR, exist_ok=True)


# ─────────────────────────────────────────────
#  UTILITY FUNCTIONS
# ─────────────────────────────────────────────

def timestamp():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def banner():
    print("=" * 60)
    print("   VPN & Tor Traffic Detector")
    print("   Student  : Sabari")
    print("   Roll No  : 727824TUCY603")
    print(f"   Run Time : {timestamp()}")
    print("=" * 60)


def load_tor_exit_nodes():
    """Load Tor exit node IPs from cache or download fresh list."""
    nodes = set()
    if os.path.exists(TOR_CACHE_FILE):
        print(f"[*] Loading Tor exit nodes from cache: {TOR_CACHE_FILE}")
        with open(TOR_CACHE_FILE, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    nodes.add(line)
    else:
        print("[*] Downloading Tor exit node list...")
        try:
            with urllib.request.urlopen(TOR_EXIT_NODE_URL, timeout=10) as resp:
                data = resp.read().decode("utf-8")
            with open(TOR_CACHE_FILE, "w") as f:
                f.write(data)
            for line in data.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    nodes.add(line)
            print(f"[+] Downloaded {len(nodes)} Tor exit nodes.")
        except Exception as e:
            print(f"[!] Could not download Tor list: {e}")
            print("[*] Falling back to built-in sample Tor exit nodes.")
            # Hardcoded sample Tor exit nodes for offline/lab use
            nodes = {
                "185.220.101.1",
                "185.220.101.2",
                "185.220.101.3",
                "51.15.43.205",
                "178.20.55.18",
                "199.249.230.87",
                "162.247.74.74",
                "204.13.164.118",
                "192.42.116.16",
                "77.247.181.162",
            }
    print(f"[+] Total Tor exit nodes loaded: {len(nodes)}")
    return nodes


# ─────────────────────────────────────────────
#  CORE DETECTION FUNCTIONS
# ─────────────────────────────────────────────

def detect_tor_by_ip(ip, tor_nodes):
    """Check if an IP is a known Tor exit node."""
    return ip in tor_nodes


def detect_vpn_by_ip(ip):
    """Check if an IP matches known VPN provider prefixes."""
    for prefix in KNOWN_VPN_PREFIXES:
        if ip.startswith(prefix):
            return True, prefix
    return False, None


def detect_by_port(port):
    """Check if a port matches known VPN or Tor port signatures."""
    if port in VPN_PORTS:
        return "VPN", VPN_PORTS[port]
    if port in TOR_PORTS:
        return "Tor", TOR_PORTS[port]
    return None, None


def classify_ip(ip):
    """Classify whether an IP is private, loopback, or public."""
    try:
        obj = ipaddress.ip_address(ip)
        if obj.is_private:
            return "Private"
        if obj.is_loopback:
            return "Loopback"
        if obj.is_global:
            return "Public"
    except ValueError:
        return "Invalid"
    return "Unknown"


def analyze_entry(ip, port, tor_nodes):
    """
    Full analysis of a single IP:Port combination.
    Returns a result dict.
    """
    result = {
        "roll_number":  "727824TUCY603",
        "timestamp":    timestamp(),
        "ip":           ip,
        "port":         port,
        "ip_class":     classify_ip(ip),
        "is_tor":       False,
        "is_vpn":       False,
        "vpn_prefix":   None,
        "port_type":    None,
        "port_service": None,
        "verdict":      "CLEAN",
        "confidence":   "Low",
        "details":      [],
    }

    # --- Tor IP check ---
    if detect_tor_by_ip(ip, tor_nodes):
        result["is_tor"]    = True
        result["verdict"]   = "TOR DETECTED"
        result["confidence"] = "High"
        result["details"].append(f"IP {ip} is a known Tor exit node.")

    # --- VPN IP prefix check ---
    vpn_hit, prefix = detect_vpn_by_ip(ip)
    if vpn_hit:
        result["is_vpn"]    = True
        result["vpn_prefix"] = prefix
        if result["verdict"] == "CLEAN":
            result["verdict"]   = "VPN DETECTED"
            result["confidence"] = "Medium"
        result["details"].append(f"IP {ip} matches VPN prefix {prefix}.")

    # --- Port-based check ---
    ptype, pservice = detect_by_port(port)
    if ptype:
        result["port_type"]    = ptype
        result["port_service"] = pservice
        if result["verdict"] == "CLEAN":
            result["verdict"]   = f"{ptype} DETECTED (Port)"
            result["confidence"] = "Medium"
        result["details"].append(f"Port {port} matches {ptype} service: {pservice}.")

    if not result["details"]:
        result["details"].append("No VPN or Tor indicators found.")

    return result


def print_result(result):
    """Pretty-print a single result to terminal."""
    print(f"\n  IP       : {result['ip']}")
    print(f"  Port     : {result['port']}")
    print(f"  IP Class : {result['ip_class']}")
    print(f"  Verdict  : {result['verdict']}")
    print(f"  Confidence: {result['confidence']}")
    for d in result["details"]:
        print(f"  → {d}")


def save_results(results, filename):
    """Save results list to a JSON file in outputs/."""
    path = os.path.join(RESULTS_DIR, filename)
    with open(path, "w") as f:
        json.dump(results, f, indent=4)
    print(f"\n[+] Results saved to: {path}")


# ─────────────────────────────────────────────
#  TEST CASES
# ─────────────────────────────────────────────

def run_test_case_1(tor_nodes):
    """
    Test Case 1: Normal/clean traffic
    Simulates a regular web browsing session to google.com.
    Expected: CLEAN — no VPN or Tor detected.
    """
    print("\n" + "─" * 60)
    print("TEST CASE 1 — Normal Traffic (Expected: CLEAN)")
    print(f"Timestamp: {timestamp()}")
    print("─" * 60)

    entries = [
        ("8.8.8.8",     80),   # Google DNS over HTTP
        ("142.250.1.1",  443),  # Google HTTPS
        ("172.217.0.1",  80),   # Google HTTP
    ]

    results = []
    for ip, port in entries:
        r = analyze_entry(ip, port, tor_nodes)
        print_result(r)
        results.append(r)

    save_results(results, "results_test1.json")
    return results


def run_test_case_2(tor_nodes):
    """
    Test Case 2: Tor exit node traffic
    Uses known Tor exit node IPs.
    Expected: TOR DETECTED with High confidence.
    """
    print("\n" + "─" * 60)
    print("TEST CASE 2 — Tor Exit Node Traffic (Expected: TOR DETECTED)")
    print(f"Timestamp: {timestamp()}")
    print("─" * 60)

    # Use IPs from our loaded Tor exit list (first 3) + hardcoded fallbacks
    sample_tor_ips = list(tor_nodes)[:3] if len(tor_nodes) >= 3 else [
        "185.220.101.1",
        "199.249.230.87",
        "162.247.74.74",
    ]

    entries = [(ip, 443) for ip in sample_tor_ips]
    results = []
    for ip, port in entries:
        r = analyze_entry(ip, port, tor_nodes)
        print_result(r)
        results.append(r)

    save_results(results, "results_test2.json")
    return results


def run_test_case_3(tor_nodes):
    """
    Test Case 3: VPN traffic detection
    Simulates traffic from known VPN provider IP ranges
    and over known VPN ports.
    Expected: VPN DETECTED.
    """
    print("\n" + "─" * 60)
    print("TEST CASE 3 — VPN Traffic (Expected: VPN DETECTED)")
    print(f"Timestamp: {timestamp()}")
    print("─" * 60)

    entries = [
        ("185.220.101.50", 1194),  # Mullvad VPN prefix + OpenVPN port
        ("146.70.100.10",  1723),  # NordVPN prefix + PPTP port
        ("104.223.50.20",   500),  # ExpressVPN prefix + IPSec port
        ("45.83.10.5",     4500),  # ProtonVPN prefix + IPSec NAT-T
        ("198.54.130.10",  1194),  # Surfshark prefix + OpenVPN port
    ]

    results = []
    for ip, port in entries:
        r = analyze_entry(ip, port, tor_nodes)
        print_result(r)
        results.append(r)

    save_results(results, "results_test3.json")
    return results


# ─────────────────────────────────────────────
#  SUMMARY REPORT
# ─────────────────────────────────────────────

def print_summary(all_results):
    """Print a final summary table of all test results."""
    print("\n" + "=" * 60)
    print("  DETECTION SUMMARY — 727824TUCY603")
    print(f"  Generated : {timestamp()}")
    print("=" * 60)
    print(f"  {'IP':<22} {'PORT':<7} {'VERDICT':<25} {'CONF'}")
    print("  " + "-" * 56)
    for r in all_results:
        print(f"  {r['ip']:<22} {r['port']:<7} {r['verdict']:<25} {r['confidence']}")

    total   = len(all_results)
    tor     = sum(1 for r in all_results if r["is_tor"])
    vpn     = sum(1 for r in all_results if r["is_vpn"])
    clean   = sum(1 for r in all_results if r["verdict"] == "CLEAN")

    print("\n  ── Totals ──────────────────")
    print(f"  Total Entries Analyzed : {total}")
    print(f"  Tor Detected           : {tor}")
    print(f"  VPN Detected           : {vpn}")
    print(f"  Clean / No Threat      : {clean}")
    print("=" * 60)

    # Save summary as CSV
    csv_path = os.path.join(RESULTS_DIR, "summary_727824TUCY603.csv")
    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "roll_number", "timestamp", "ip", "port",
            "ip_class", "is_tor", "is_vpn", "verdict", "confidence"
        ])
        writer.writeheader()
        for r in all_results:
            writer.writerow({k: r[k] for k in writer.fieldnames})
    print(f"\n[+] CSV summary saved to: {csv_path}")


# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────

def main():
    banner()
    print(f"\n[*] Roll Number  : 727824TUCY603")
    print(f"[*] Student Name : Sabari")
    print(f"[*] Start Time   : {timestamp()}\n")

    # Load Tor exit nodes
    tor_nodes = load_tor_exit_nodes()

    # Run all 3 test cases
    r1 = run_test_case_1(tor_nodes)
    r2 = run_test_case_2(tor_nodes)
    r3 = run_test_case_3(tor_nodes)

    # Combined summary
    all_results = r1 + r2 + r3
    print_summary(all_results)

    print(f"\n[*] End Time : {timestamp()}")
    print("[+] All test cases completed. Check outputs/ folder.\n")


if __name__ == "__main__":
    main()
