import sys
import os

# -----------------------
# FIX PYTHONPATH FOR PROJECT
# -----------------------
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT_DIR)

# -----------------------
# STANDARD IMPORTS
# -----------------------
import json
import subprocess
from datetime import datetime

# -----------------------
# IMPORT PARSER
# -----------------------
from parser.xml_parser import parse_nmap_xml

# -----------------------
# CONFIG FILE PATH
# -----------------------
CONFIG_PATH = os.path.join(ROOT_DIR, "config", "scan_profiles.json")
print("CONFIG PATH =", CONFIG_PATH)

# -----------------------
# LOAD PROFILES
# -----------------------
def load_profiles():
    print("Looking for:", CONFIG_PATH)
    print("Exists? ", os.path.exists(CONFIG_PATH))

    if not os.path.exists(CONFIG_PATH):
        raise FileNotFoundError(f"Config not found: {CONFIG_PATH}")

    with open(CONFIG_PATH, "r") as f:
        return json.load(f)

# -----------------------
# RUN SCAN
# -----------------------
def run_scan(target, profile_name):
    profiles = load_profiles()

    if profile_name not in profiles:
        raise ValueError(f"Profile '{profile_name}' not found.")
    
    profile = profiles[profile_name]
    nmap_cmd = f"nmap {profile['command']} -oX scan_output.xml {target}"

    print("\n[+] Running Nmap scan:")
    print("    Command:", nmap_cmd)

    subprocess.run(nmap_cmd, shell=True)
    print("\n[+] Scan completed. Output saved to scan_output.xml")

# -----------------------
# MAIN EXECUTION
# -----------------------
if __name__ == "__main__":
    target = input("Enter target IP or CIDR: ")
    profile = input("Choose profile (fast/full_tcp/lab_udp): ")

    run_scan(target, profile)

    print("\n[+] Parsing results...")
    data = parse_nmap_xml("scan_output.xml")

    for entry in data:
        print(entry)
