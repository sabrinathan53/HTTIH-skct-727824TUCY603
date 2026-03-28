# student_name: Sabari | roll_number: 727824TUCY603

"""
=====================================================================
  run_tool.py — Stage 2: Run the VPN & Tor Detector
  Student  : Sabari
  Roll No  : 727824TUCY603
  Project  : SKCT_727824TUCY603_VPN_Tor_Detector
  Date     : 2026-03-28
=====================================================================
"""

import os
import json
import datetime
import ipaddress

ROLL_NUMBER  = "727824TUCY603"
STUDENT_NAME = "Sabari"

TOR_CACHE_FILE = "tor_exit_nodes.txt"
RESULTS_DIR    = "outputs"
os.makedirs(RESULTS_DIR, exist_ok=True)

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

TOR_PORTS = {
    9001: "Tor OR Port (relay)",
    9030: "Tor Dir Port",
    9050: "Tor SOCKS Port",
    9051: "Tor Control Port",
    9150: "Tor Browser SOCKS",
}

KNOWN_VPN_PREFIXES = [
    "185.220.", "146.70.", "104.223.", "45.83.",
    "194.165.", "37.19.",  "198.54.",  "10.8.",
    "91.108.",  "176.103.",
]

def timestamp():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def banner():
    print("=" * 60)
    print("  STAGE 2 — Run Detector")
    print(f"  Roll No  : {ROLL_NUMBER}")
    print(f"  Student  : {STUDENT_NAME}")
    print(f"  Time     : {timestamp()}")
    print("=" * 60)

def load_tor_exit_nodes():
    nodes = set()
    if os.path.exists(TOR_CACHE_FILE):
        with open(TOR_CACHE_FILE) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    nodes.add(line)
    else:
        nodes = {
            "185.220.101.1","185.220.101.2","185.220.101.3",
            "51.15.43.205", "178.20.55.18", "199.249.230.87",
            "162.247.74.74","204.13.164.118","192.42.116.16",
            "77.247.181.162"
        }
    print(f"[+] Tor exit nodes loaded: {len(nodes)}")
    return nodes

def classify_ip(ip):
    try:
        obj = ipaddress.ip_address(ip)
        if obj.is_private:  return "Private"
        if obj.is_loopback: return "Loopback"
        if obj.is_global:   return "Public"
    except ValueError:
        return "Invalid"
    return "Unknown"

def analyze_entry(ip, port, tor_nodes):
    result = {
        "roll_number":  ROLL_NUMBER,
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

    if ip in tor_nodes:
        result["is_tor"]     = True
        result["verdict"]    = "TOR DETECTED"
        result["confidence"] = "High"
        result["details"].append(f"IP {ip} is a known Tor exit node.")

    for prefix in KNOWN_VPN_PREFIXES:
        if ip.startswith(prefix):
            result["is_vpn"]     = True
            result["vpn_prefix"] = prefix
            if result["verdict"] == "CLEAN":
                result["verdict"]    = "VPN DETECTED"
                result["confidence"] = "Medium"
            result["details"].append(f"IP matches VPN prefix: {prefix}")
            break

    if port in VPN_PORTS:
        result["port_type"]    = "VPN"
        result["port_service"] = VPN_PORTS[port]
        if result["verdict"] == "CLEAN":
            result["verdict"]    = "VPN DETECTED (Port)"
            result["confidence"] = "Medium"
        result["details"].append(f"Port {port} → {VPN_PORTS[port]}")

    elif port in TOR_PORTS:
        result["port_type"]    = "Tor"
        result["port_service"] = TOR_PORTS[port]
        if result["verdict"] == "CLEAN":
            result["verdict"]    = "TOR DETECTED (Port)"
            result["confidence"] = "Medium"
        result["details"].append(f"Port {port} → {TOR_PORTS[port]}")

    if not result["details"]:
        result["details"].append("No VPN or Tor indicators found.")

    return result

def run_tests(tor_nodes):
    all_results = []

    # ── Test Case 1: Clean/Normal Traffic ──
    print("\n[TEST 1] Normal Traffic")
    tc1 = [("8.8.8.8", 80), ("142.250.1.1", 443), ("172.217.0.1", 80)]
    r1  = []
    for ip, port in tc1:
        r = analyze_entry(ip, port, tor_nodes)
        r1.append(r)
        print(f"  {ip}:{port} → {r['verdict']}")
    with open(os.path.join(RESULTS_DIR, "results_test1.json"), "w") as f:
        json.dump(r1, f, indent=4)
    all_results.extend(r1)

    # ── Test Case 2: Tor Exit Nodes ──
    print("\n[TEST 2] Tor Exit Node Traffic")
    sample_tor = list(tor_nodes)[:3] if len(tor_nodes) >= 3 else [
        "185.220.101.1","199.249.230.87","162.247.74.74"
    ]
    tc2 = [(ip, 443) for ip in sample_tor]
    r2  = []
    for ip, port in tc2:
        r = analyze_entry(ip, port, tor_nodes)
        r2.append(r)
        print(f"  {ip}:{port} → {r['verdict']}")
    with open(os.path.join(RESULTS_DIR, "results_test2.json"), "w") as f:
        json.dump(r2, f, indent=4)
    all_results.extend(r2)

    # ── Test Case 3: VPN Provider IPs + Ports ──
    print("\n[TEST 3] VPN Provider Traffic")
    tc3 = [
        ("185.220.101.50", 1194),
        ("146.70.100.10",  1723),
        ("104.223.50.20",   500),
        ("45.83.10.5",     4500),
        ("198.54.130.10",  1194),
    ]
    r3 = []
    for ip, port in tc3:
        r = analyze_entry(ip, port, tor_nodes)
        r3.append(r)
        print(f"  {ip}:{port} → {r['verdict']}")
    with open(os.path.join(RESULTS_DIR, "results_test3.json"), "w") as f:
        json.dump(r3, f, indent=4)
    all_results.extend(r3)

    # ── Save combined results ──
    combined_path = os.path.join(RESULTS_DIR, "results_combined.json")
    with open(combined_path, "w") as f:
        json.dump(all_results, f, indent=4)
    print(f"\n[+] Combined results saved: {combined_path}")
    return all_results

def main():
    banner()
    print(f"\n[*] Roll Number : {ROLL_NUMBER}")
    print(f"[*] Timestamp   : {timestamp()}")
    tor_nodes = load_tor_exit_nodes()
    results   = run_tests(tor_nodes)
    print(f"\n[+] Total entries analyzed : {len(results)}")
    print(f"[+] Roll No: {ROLL_NUMBER} — Stage 2 DONE")
    print(f"[+] Timestamp: {timestamp()}\n")

if __name__ == "__main__":
    main()
