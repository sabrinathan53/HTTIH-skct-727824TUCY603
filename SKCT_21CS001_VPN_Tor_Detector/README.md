# VPN & Tor Traffic Detector

**Project** : SKCT_727824TUCY603_VPN_Tor_Detector  
**Student** : Sabari  
**Roll No** : 727824TUCY603  
**Date**    : 2026-03-28  
**GitHub**  : [hacker-skct-727824TUCY603](https://github.com/yourusername/hacker-skct-727824TUCY603)

---

## Overview

This tool detects whether network traffic is being routed through a **VPN** or the **Tor anonymity network**. It is a legitimate cybersecurity / network forensics tool used by network administrators and security researchers.

Detection is based on three techniques:
1. **Tor exit node IP matching** — compares source IPs against Tor Project's published exit node list
2. **VPN IP prefix matching** — checks IPs against known VPN provider IP ranges (Mullvad, NordVPN, ExpressVPN, ProtonVPN, Surfshark, etc.)
3. **Port signature analysis** — flags traffic on known VPN/Tor ports (OpenVPN:1194, PPTP:1723, IPSec:500, Tor:9001, etc.)

---

## Project Structure

```
SKCT_727824TUCY603_VPN_Tor_Detector/
├── tool_main.py                  # Core detection tool
├── setup_lab.py                  # Pipeline Stage 1 — setup
├── run_tool.py                   # Pipeline Stage 2 — run detector
├── analyze_results.py            # Pipeline Stage 3 — analyze & report
├── pipeline_727824TUCY603.yml    # Pipeline definition
├── requirements.txt              # Python dependencies
├── README.md                     # This file
├── demo_notebook.ipynb           # Jupyter demo notebook
├── data/
│   ├── tor_exit_nodes.txt
│   └── vpn_ranges.txt
└── outputs/
    ├── results_test1.json
    ├── results_test2.json
    ├── results_test3.json
    ├── results_combined.json
    ├── analysis_report_727824TUCY603.csv
    └── analysis_report.txt
```

---

## Setup & Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/hacker-skct-727824TUCY603.git
cd hacker-skct-727824TUCY603

# Install dependencies
pip install -r requirements.txt
```

---

## Running the Tool

### Option 1 — Run full pipeline (recommended)

```bash
python setup_lab.py
python run_tool.py
python analyze_results.py
```

### Option 2 — Run standalone tool

```bash
python tool_main.py
```

---

## Test Cases

| # | Test Case | Input | Expected Verdict |
|---|---|---|---|
| TC1 | Normal/Clean Traffic | Google IPs on port 80/443 | ✅ CLEAN |
| TC2 | Tor Exit Node Traffic | Known Tor exit node IPs | 🚨 TOR DETECTED |
| TC3 | VPN Provider Traffic | VPN provider IPs + VPN ports | ⚠️ VPN DETECTED |

---

## Pipeline Stages

| Stage | Script | Description |
|---|---|---|
| 1 | `setup_lab.py` | Install dependencies, download Tor exit node list |
| 2 | `run_tool.py` | Run detection on all 3 test cases |
| 3 | `analyze_results.py` | Parse results, print table, save CSV report |

---

## Technologies Used

- **Python 3.8+**
- **scapy** — packet analysis
- **requests** — HTTP requests
- **ipaddress** — IP classification
- **Tor Project exit node list** — official public list

---

## Legal Notice

All testing is performed on isolated virtual machines (VirtualBox/VMware with Kali Linux + Metasploitable2). This tool is for **educational and authorized network monitoring** purposes only. Do not use on systems you do not own or have explicit written permission to test.

---

## Roll Number

**727824TUCY603** — Sabari
