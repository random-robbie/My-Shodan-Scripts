#!/usr/bin/env python3
#
# strix.py
# Search SHODAN for exposed Strix consoles.
#
# A Python AI pentest agent that runs teams of agents in a Kali sandbox,
# on any model. Real-world use: it was part of the Gambit retail card-theft
# campaign, where it found the flaws Cairn exploited. 14 services were live
# as of 25 Nov 2026, most commonly on ports 8080, 443 and 7777.
#
# Fingerprints (ThreatDefence agentic-attack-detections): the results page
# title "Strix Results" and the "StrixViewer" server header of the viewer
# component.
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
    ("page title", 'http.title:"Strix Results"'),
    ("viewer server header", '"StrixViewer" -http.title:"Strix Results"'),
]
MARKERS = (b"Strix Results", b"StrixViewer")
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
    """Fetch the root page and save the host when it is a Strix console."""
    print("[*] Testing: " + IP + " on Port: " + PORT + " (" + LABEL + ")[*]\n")
    base = http_url(IP, PORT, scheme=SCHEME)
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
        "Connection": "close",
    }
    try:
        response = session.get(base + "/", headers=headers, timeout=15, verify=False)
        server = response.headers.get("Server", "")
        if response.status_code == 200 and (any(marker in response.content for marker in MARKERS) or "StrixViewer" in server):
            text_file = open_output("cfg/strix.cfg", "a")
            text_file.write(base + "\n")
            text_file.close()
            print("[*] Strix console exposed... Found [*]\n")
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
