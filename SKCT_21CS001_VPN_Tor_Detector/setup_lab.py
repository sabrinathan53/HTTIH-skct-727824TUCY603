# student_name: Sabari | roll_number: 727824TUCY603

"""
=====================================================================
  setup_lab.py — Stage 1: Lab Environment Setup
  Student  : Sabari
  Roll No  : 727824TUCY603
  Project  : SKCT_727824TUCY603_VPN_Tor_Detector
  Date     : 2026-03-28
=====================================================================
"""

import os
import sys
import datetime
import subprocess
import urllib.request

ROLL_NUMBER  = "727824TUCY603"
STUDENT_NAME = "Sabari"

def timestamp():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def banner():
    print("=" * 60)
    print("  STAGE 1 — Lab Setup")
    print(f"  Roll No  : {ROLL_NUMBER}")
    print(f"  Student  : {STUDENT_NAME}")
    print(f"  Time     : {timestamp()}")
    print("=" * 60)

def install_packages():
    packages = ["requests", "scapy", "ipaddress"]
    print("\n[*] Installing required Python packages...")
    for pkg in packages:
        print(f"  → Installing {pkg} ...")
        subprocess.call([sys.executable, "-m", "pip", "install", pkg, "--quiet"])
    print("[+] All packages installed.")

def create_directories():
    dirs = ["outputs", "data", "screenshots", "logs"]
    print("\n[*] Creating project directories...")
    for d in dirs:
        os.makedirs(d, exist_ok=True)
        print(f"  → Created: {d}/")
    print("[+] Directories ready.")

def download_tor_exit_nodes():
    url       = "https://check.torproject.org/torbulkexitlist"
    save_path = "tor_exit_nodes.txt"
    print("\n[*] Downloading Tor exit node list...")
    try:
        urllib.request.urlretrieve(url, save_path)
        with open(save_path) as f:
            count = sum(1 for l in f if l.strip() and not l.startswith("#"))
        print(f"[+] Downloaded {count} Tor exit nodes → {save_path}")
    except Exception as e:
        print(f"[!] Download failed: {e}")
        print("[*] Creating fallback tor_exit_nodes.txt with sample IPs...")
        sample = [
            "185.220.101.1", "185.220.101.2", "185.220.101.3",
            "51.15.43.205",  "178.20.55.18",  "199.249.230.87",
            "162.247.74.74", "204.13.164.118","192.42.116.16",
            "77.247.181.162"
        ]
        with open(save_path, "w") as f:
            f.write("# Tor exit nodes — fallback sample\n")
            f.write("\n".join(sample))
        print(f"[+] Fallback file created: {save_path}")

def write_vpn_ranges():
    path = os.path.join("data", "vpn_ranges.txt")
    ranges = [
        "185.220.  # Mullvad VPN",
        "146.70.   # NordVPN",
        "104.223.  # ExpressVPN",
        "45.83.    # ProtonVPN",
        "194.165.  # Hide.me VPN",
        "37.19.    # PureVPN",
        "198.54.   # Surfshark",
        "10.8.     # OpenVPN internal",
    ]
    with open(path, "w") as f:
        f.write("# Known VPN IP prefixes\n")
        f.write("\n".join(ranges))
    print(f"[+] VPN range file written: {path}")

def write_setup_log():
    log_path = os.path.join("logs", "setup_log.txt")
    with open(log_path, "w") as f:
        f.write(f"Roll Number : {ROLL_NUMBER}\n")
        f.write(f"Student     : {STUDENT_NAME}\n")
        f.write(f"Setup Time  : {timestamp()}\n")
        f.write("Status      : Setup completed successfully\n")
    print(f"[+] Setup log saved: {log_path}")

def main():
    banner()
    print(f"\n[*] Roll Number : {ROLL_NUMBER}")
    print(f"[*] Timestamp   : {timestamp()}")
    install_packages()
    create_directories()
    download_tor_exit_nodes()
    write_vpn_ranges()
    write_setup_log()
    print(f"\n[+] Lab setup complete! Timestamp: {timestamp()}")
    print(f"[+] Roll No: {ROLL_NUMBER} — Stage 1 DONE\n")

if __name__ == "__main__":
    main()
