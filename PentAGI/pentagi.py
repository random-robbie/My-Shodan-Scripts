#!/usr/bin/env python3
#
# pentagi.py
# Search SHODAN for exposed PentAGI consoles (vxcontrol/pentagi).
#
# A Go multi-agent platform that runs Kali tooling in a Docker container per
# engagement, with a React sign-in console. GTIG and Mandiant reported it in
# intrusions since August 2026, and Hunt.io tied it to a PaperCut
# exploitation operator's infrastructure. The compose file publishes HTTPS
# on 8443; the standalone binary listens on plain HTTP 0.0.0.0:8080.
#
# Fingerprints (ThreatDefence agentic-attack-detections): sign-in page
# titled "PentAGI", favicon hash -1596753120, a self-generated certificate
# issued by "PentAGI CA", and Basic auth realms named after the tool.
# Renamed builds are titled xhackai, Specter, PentestAI and AI Pentest and
# cluster on ports 8666/8765. GET /api/v1/info answers without a session.
# Default console credentials are admin@pentagi.com / admin (forced change
# on first login). The ASN AS398823 holds a decoy fleet of PentAGI consoles
# on 8666 (ThreatDefence issue #21) — this script skips it.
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
    ("page title", 'http.title:"PentAGI" -http.title:"提示词全量拆解"'),
    ("favicon", 'http.favicon.hash:-1596753120 -http.title:"PentAGI"'),
    ("certificate", 'ssl.cert.issuer.cn:"PentAGI CA" -http.title:"PentAGI" -http.favicon.hash:-1596753120'),
    ("basic auth realm (probable)", '"realm="pentagi'),
]
MARKER = b"PentAGI"
INFO_PATH = "/api/v1/info"
# AS398823 holds 195 pages titled PentAGI on 8666 next to a PentAGI prompt
# write-up — one mass deployment or decoy fleet (ThreatDefence issue #21).
DECOY_ASN = "AS398823"
MAX_PAGES = 20
session = requests.Session()


def scheme_for(service):
    return "https" if service.get('ssl') or str(service['port']) in ("443", "8443", "8444", "8666") else "http"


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
    """Confirm a PentAGI console and save it when reachable."""
    print("[*] Testing: " + IP + " on Port: " + PORT + " (" + LABEL + ")[*]\n")
    base = http_url(IP, PORT, scheme=SCHEME)
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
        "Connection": "close",
    }
    try:
        response = session.get(base + "/", headers=headers, timeout=15, verify=False)
        realm = response.headers.get("WWW-Authenticate", "")
        if response.status_code == 401 and "pentagi" in realm.lower():
            text_file = open_output("cfg/pentagi.cfg", "a")
            text_file.write(base + " (behind basic auth, realm match probable)\n")
            text_file.close()
            print("[*] PentAGI console behind basic auth... Found [*]\n")
            return
        if response.status_code == 200 and MARKER in response.content:
            text_file = open_output("cfg/pentagi.cfg", "a")
            text_file.write(base + "\n")
            text_file.close()
            print("[*] PentAGI console exposed... Found [*]\n")
            preview = "".join(chr(b) if 32 <= b < 127 else "." for b in response.content[:200])
            print("[*] " + preview + "\n")
            return
        # Renamed builds do not carry the title: the /api/v1/info endpoint
        # answers without a session on any PentAGI install.
        info = session.get(base + INFO_PATH, headers=headers, timeout=15, verify=False)
        if info.status_code == 200:
            text_file = open_output("cfg/pentagi.cfg", "a")
            text_file.write(base + " (identified by /api/v1/info)\n")
            text_file.close()
            print("[*] PentAGI console exposed... Found [*]\n")
            print("[*] " + info.text[:200] + "\n")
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
            if service.get('location', {}).get('asn') == DECOY_ASN:
                print("[*] %s:%s is on %s — decoy fleet, skipping [*]" % (ip, port, DECOY_ASN))
                continue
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
