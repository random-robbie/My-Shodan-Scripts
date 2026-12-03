#!/usr/bin/env python3
#
# aria-x.py
# Search SHODAN for exposed ARIA-X engagement consoles.
#
# A Python engine borrowing ARTEX, Cairn and PentAGI designs, with its
# console on 8787 and its own "ARIA-X/" user agent on every request. The
# community threads name it alongside Artex ("Artex o Aria-X"). ThreatDefence
# documents 22 indicators; no public report of use in an attack yet.
#
# Fingerprints: the page title "ARIA-X · Engagement Console", the "Server:
# ARIA-X/" banner, and the meta description "autonomous security engagement
# control plane".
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
    ("page title", 'http.title:"ARIA-X · Engagement Console"'),
    ("server banner", '"Server: ARIA-X/" -http.title:"ARIA-X · Engagement Console"'),
    ("meta description", 'http.html:"autonomous security engagement control plane" -http.title:"ARIA-X · Engagement Console"'),
]
MARKERS = (b"ARIA-X", b"autonomous security engagement control plane")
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
    """Fetch the console root and save the host when it is an ARIA-X console."""
    print("[*] Testing: " + IP + " on Port: " + PORT + " (" + LABEL + ")[*]\n")
    base = http_url(IP, PORT, scheme=SCHEME)
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
        "Connection": "close",
    }
    try:
        response = session.get(base + "/", headers=headers, timeout=15, verify=False)
        server = response.headers.get("Server", "")
        if response.status_code == 200 and (any(marker in response.content for marker in MARKERS) or "ARIA-X/" in server):
            text_file = open_output("cfg/aria-x.cfg", "a")
            text_file.write(base + "\n")
            text_file.close()
            print("[*] ARIA-X console exposed... Found [*]\n")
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
