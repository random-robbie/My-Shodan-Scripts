#!/usr/bin/env python3
#
# hermes.py
# Search SHODAN for exposed Hermes Agent dashboards (NousResearch/hermes-agent).
#
# Hermes is a legitimate general-purpose agent — terminal tool, memory,
# skills, cron jobs, a Telegram gateway and a web dashboard. Attackers like
# it because it is trusted and maintained: Unit 42, Hunt.io and Gambit all
# documented it as the operator console of real intrusions when run with
# --yolo (approvals off) plus the bundled "godmode" jailbreak skill.
#
# The web dashboard listens on port 9119 and its pages carry the "Hermes
# Agent" title. A separate WebUI serves port 8878 with a "Server:
# HermesWebUI" header. ThreatDefence's exposure tracking counts Hermes on
# its default port only (2,226 services on 9119 as of 30 Nov 2026). An
# exposed dashboard is an exposed agent, not proof of an attack console.
#
# Author: random_robbie

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import get_api_key, open_output

import shodan
import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

# Configuration
# Optionally hardcode your Shodan API key here, or leave empty to use $SHODAN_API_KEY
API_KEY = ""
API_KEY = get_api_key(API_KEY)
SEARCHES = [
    ("dashboard (port 9119)", 'http.title:"Hermes Agent" port:9119'),
    ("webui (port 8878)", 'http.server:"HermesWebUI"'),
]
MARKERS = (b"Hermes Agent", b"HermesWebUI")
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
    """Fetch the dashboard root and save the host when it is a Hermes console."""
    print("[*] Testing: " + IP + " on Port: " + PORT + " (" + LABEL + ")[*]\n")
    base = SCHEME + "://" + IP + ":" + PORT
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
        "Connection": "close",
    }
    try:
        response = session.get(base + "/", headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and any(marker in response.content for marker in MARKERS):
            text_file = open_output("cfg/hermes.cfg", "a")
            text_file.write(base + "\n")
            text_file.close()
            print("[*] Hermes dashboard exposed... Found [*]\n")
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
