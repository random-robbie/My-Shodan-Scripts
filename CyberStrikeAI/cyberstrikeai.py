#!/usr/bin/env python3
#
# cyberstrikeai.py
# Search SHODAN for exposed CyberStrikeAI operator consoles
# (AIPentest/CyberStrikeAI, formerly Ed1s0nZ/CyberStrikeAI).
#
# A Go console whose AI agents plan and run about 90 security tools, and
# which also builds its own Go implants, runs C2 listeners and manages
# webshells. Team Cymru tied it to FortiGate mass exploitation, Kaspersky to
# intrusions against education organisations, Elastic to an AWS intrusion.
# The Gin web UI serves HTTPS on 0.0.0.0:8080 with a self-signed certificate
# whose subject CN is CyberStrikeAI.
#
# Fingerprints (ThreatDefence agentic-attack-detections): page title
# "CyberStrikeAI", favicon hashes, the login wordmark class
# "brand-wordmark__core" and the c2.css stylesheet (both survive renames
# such as DarkAI), and Basic auth realms named after the tool.
#
# Caveats: more than half of the pages titled CyberStrikeAI in scan data are
# flagged as honeypots (this script checks Shodan's honeyscore on confirmed
# hits), and one network, AS398823, holds a mass deployment / decoy fleet on
# port 8444. Not to be confused with CyberStrike (CyberStrikeus/cyberstrike),
# an unrelated smaller project.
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
FAVICONS = "-1349384020,-1149488178,-1389405690"
SEARCHES = [
    ("page title", 'http.title:"CyberStrikeAI"'),
    ("favicon", 'http.favicon.hash:%s -http.title:"CyberStrikeAI"' % FAVICONS),
    ("login wordmark (renamed builds)", 'http.html:"brand-wordmark__core" -http.title:"CyberStrikeAI" -http.favicon.hash:%s' % FAVICONS),
    ("certificate", 'ssl.cert.subject.cn:"CyberStrikeAI" -http.title:"CyberStrikeAI"'),
    ("basic auth realm (probable)", '"realm="cyberstrikeai'),
]
MARKERS = (b"CyberStrikeAI", b"brand-wordmark__core", b"c2.css", b"cyberstrike-theme")
# AS398823 holds 236 pages titled CyberStrikeAI on 8444 that look like one
# mass deployment or decoy fleet (ThreatDefence issue #21), not operators.
DECOY_ASN = "AS398823"
MAX_PAGES = 20
session = requests.Session()


def scheme_for(service):
    return "https" if service.get('ssl') or str(service['port']) in ("443", "8443", "8444") else "http"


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


def honeypot_note(api, ip):
    """Return a honeypot tag for an address using Shodan's honeyscore, or ''."""
    try:
        score = api.honeyscore(ip)
    except Exception:
        return ""
    if score >= 0.9:
        return " [likely honeypot %.2f]" % score
    return " [honeyscore %.2f]" % score


def grab_file(api, IP, PORT, SCHEME, LABEL):
    """Fetch the console root and save the host when it is a CyberStrikeAI console."""
    print("[*] Testing: " + IP + " on Port: " + PORT + " (" + LABEL + ")[*]\n")
    base = http_url(IP, PORT, scheme=SCHEME)
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
        "Connection": "close",
    }
    try:
        response = session.get(base + "/", headers=headers, timeout=15, verify=False)
        realm = response.headers.get("WWW-Authenticate", "")
        if response.status_code == 401 and "cyberstrikeai" in realm.lower():
            text_file = open_output("cfg/cyberstrikeai.cfg", "a")
            text_file.write(base + " (behind basic auth, realm match probable)\n")
            text_file.close()
            print("[*] CyberStrikeAI console behind basic auth... Found [*]\n")
            return
        if response.status_code == 200 and any(marker in response.content for marker in MARKERS):
            note = honeypot_note(api, IP)
            text_file = open_output("cfg/cyberstrikeai.cfg", "a")
            text_file.write(base + note + "\n")
            text_file.close()
            print("[*] CyberStrikeAI console exposed... Found" + note + "[*]\n")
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
            if service.get('location', {}).get('asn') == DECOY_ASN:
                print("[*] %s:%s is on %s — mass deployment / decoy fleet, skipping [*]" % (ip, port, DECOY_ASN))
                continue
            grab_file(api, ip, port, scheme_for(service), label)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Ctrl-c pressed ...")
        sys.exit(1)
    except Exception as e:
        print('Error: %s' % e)
        sys.exit(1)
