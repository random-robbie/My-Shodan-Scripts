#!/usr/bin/env python3
#
# antifox.py
# Search SHODAN for exposed AntiFox consoles — the renamed fork of the ARTEX
# autonomous pentest framework (see artex/artex.py for the ARTEX backdoor).
#
# ThreatDefence counts ARTEX and AntiFox together: 2,478 active hosts as of
# 25 Nov 2026, making them the largest family of exposed agentic-offensive
# consoles. AntiFox is the same Go code with the branding changed, so it
# keeps the ARTEX console's shape (UI/API on 8787, GET /api/health returning
# {"ok":true} without a token) but swaps the description: ARTEX serves
# "LLM 驱动的自主渗透测试系统控制台" while AntiFox serves
# "AI 驱动的自主渗透测试平台" (AI-driven autonomous penetration testing
# platform).
#
# This script hunts the AntiFox-specific description and the Basic auth
# realms operators name "antifox". 23 nginx hosts on port 80 on Alibaba
# Cloud also carry the word antifox in their headers (301 redirects), so
# this script does not run the plain-word search — those hosts are not
# consoles.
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
    ("page description (AntiFox)", 'http.html:"AI 驱动的自主渗透测试平台" -http.title:"ARTEX" -http.title:"自主渗透测试控制台"'),
    ("basic auth realm (probable)", '"realm="antifox'),
]
DESCRIPTION = "AI 驱动的自主渗透测试平台".encode("utf-8")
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
    """Fetch the console root and save the host when it is an AntiFox console."""
    print("[*] Testing: " + IP + " on Port: " + PORT + " (" + LABEL + ")[*]\n")
    base = http_url(IP, PORT, scheme=SCHEME)
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
        "Connection": "close",
    }
    try:
        response = session.get(base + "/", headers=headers, timeout=15, verify=False)
        realm = response.headers.get("WWW-Authenticate", "")
        if response.status_code == 401 and "antifox" in realm.lower():
            text_file = open_output("cfg/antifox.cfg", "a")
            text_file.write(base + " (behind basic auth, realm match probable)\n")
            text_file.close()
            print("[*] AntiFox console behind basic auth... Found [*]\n")
            return
        if response.status_code == 200 and DESCRIPTION in response.content:
            text_file = open_output("cfg/antifox.cfg", "a")
            text_file.write(base + "\n")
            text_file.close()
            print("[*] AntiFox console exposed... Found [*]\n")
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
