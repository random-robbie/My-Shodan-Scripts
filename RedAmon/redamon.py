#!/usr/bin/env python3
#
# redamon.py
# Search SHODAN for exposed RedAmon consoles.
#
# A self-hosted penetration testing platform: a web console, a recon pipeline
# and an agent that exploits from a Kali sandbox with Metasploit. No public
# report of use in an attack (covered from its source code), but 38 services
# were live in the 30 days to 25 Nov 2026, most commonly on ports 3000, 443
# and 80.
#
# Fingerprints (ThreatDefence agentic-attack-detections): two favicon
# hashes, the page title, the "redamon-theme" console script, the page
# description, and Basic auth realms named after the tool.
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
FAVICONS = "964522141,-1953467025"
SEARCHES = [
    ("favicon", 'http.favicon.hash:%s' % FAVICONS),
    ("page title", 'http.title:"RedAmon" -http.favicon.hash:%s' % FAVICONS),
    ("console theme script", 'http.html:"redamon-theme" -http.title:"RedAmon" -http.favicon.hash:%s' % FAVICONS),
    ("page description", 'http.html:"Security reconnaissance and vulnerability assessment dashboard" -http.title:"RedAmon" -http.favicon.hash:%s' % FAVICONS),
    ("basic auth realm (probable)", '"realm="redamon'),
]
MARKERS = (
    b"RedAmon",
    b"redamon-theme",
    b"Security reconnaissance and vulnerability assessment dashboard",
)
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
    """Fetch the console root and save the host when it is a RedAmon console."""
    print("[*] Testing: " + IP + " on Port: " + PORT + " (" + LABEL + ")[*]\n")
    base = http_url(IP, PORT, scheme=SCHEME)
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
        "Connection": "close",
    }
    try:
        response = session.get(base + "/", headers=headers, timeout=15, verify=False)
        realm = response.headers.get("WWW-Authenticate", "")
        if response.status_code == 401 and "redamon" in realm.lower():
            text_file = open_output("cfg/redamon.cfg", "a")
            text_file.write(base + " (behind basic auth, realm match probable)\n")
            text_file.close()
            print("[*] RedAmon console behind basic auth... Found [*]\n")
            return
        if response.status_code == 200 and any(marker in response.content for marker in MARKERS):
            text_file = open_output("cfg/redamon.cfg", "a")
            text_file.write(base + "\n")
            text_file.close()
            print("[*] RedAmon console exposed... Found [*]\n")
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
