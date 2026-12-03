#!/usr/bin/env python3
#
# hexstrike.py
# Search SHODAN for exposed HexStrike MCP servers.
#
# A Python MCP server that gives any AI assistant about 150 security tools
# (nmap, nuclei, sqlmap, Medusa, and the rest) over an unauthenticated HTTP
# API on port 8888 by default. Real-world use: NetScaler exploitation
# discussion in 2025 and intrusions GTIG and Mandiant reported. 35 services
# were live as of 25 Nov 2026.
#
# An exposed instance means anyone can drive the full tool catalog — the API
# takes plain JSON, no key. This script only reads /health (and / as a
# fallback); it never invokes a tool.
#
# Author: random_robbie

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import get_api_key, http_url, open_output

import shodan
import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

# Configuration
# Optionally hardcode your Shodan API key here, or leave empty to use $SHODAN_API_KEY
API_KEY = ""
API_KEY = get_api_key(API_KEY)
SEARCHES = [
    ("product tag", 'product:"HexStrike"'),
]
PROBE_PATHS = ("/health", "/")
MAX_PAGES = 20
session = requests.Session()


def scheme_for(service):
    return "https" if service.get('ssl') or str(service['port']) in ("443", "8443") else "http"


def iter_hits(api, query):
    """Yield every Shodan banner matching the query, up to MAX_PAGES pages."""
    page = 1
    while page <= MAX_PAGES:
        result = api.search(query, page=page)
        if not result.get('matches'):
            return
        for service in result['matches']:
            yield service
        if len(result['matches']) < 100:
            return
        page += 1


def grab_file(IP, PORT, SCHEME, LABEL):
    """Probe the HexStrike API and save hosts whose health endpoint answers."""
    print("[*] Testing: " + IP + " on Port: " + PORT + " (" + LABEL + ")[*]\n")
    base = http_url(IP, PORT, scheme=SCHEME)
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
        "Connection": "close",
    }
    try:
        for path in PROBE_PATHS:
            response = session.get(base + path, headers=headers, timeout=15, verify=False)
            if response.status_code == 200 and b"hexstrike" in response.content.lower():
                text_file = open_output("cfg/hexstrike.cfg", "a")
                text_file.write(base + "\n")
                text_file.close()
                print("[*] HexStrike API exposed without authentication... Found [*]\n")
                preview = "".join(chr(b) if 32 <= b < 127 else "." for b in response.content[:200])
                print("[*] " + preview + "\n")
                return
        print("[*] Not Vulnerable [*]\n ")
    except KeyboardInterrupt:
        print("Ctrl-c pressed ...")
        sys.exit(1)
    except Exception as e:
        print(e)
        print("[*] Nothing Found on IP: " + IP + " [*]\n")


def main():
    api = shodan.Shodan(API_KEY)
    seen = set()
    for label, query in SEARCHES:
        print("[*] Searching: " + label + " [*]\n")
        for service in iter_hits(api, query):
            ip = service['ip_str']
            port = str(service['port'])
            if (ip, port) in seen:
                continue
            seen.add((ip, port))
            grab_file(ip, port, scheme_for(service), label)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Ctrl-c pressed ...")
        sys.exit(1)
    except Exception as e:
        print('Error: %s' % e)
        sys.exit(1)
