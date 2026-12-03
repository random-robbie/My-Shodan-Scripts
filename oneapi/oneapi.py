#!/usr/bin/env python3
#
# oneapi.py
# Search SHODAN for One API gateways (the self-hosted LLM provider token
# pool; forks show as "New API"). The /api/status endpoint answers
# unauthenticated — version, uptime and the relay configuration of the
# gateway fronting the operator's OpenAI/Anthropic keys.
#
# Author: random_robbie

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import get_api_key, http_url, open_output

# Optionally hardcode your Shodan API key here, or leave empty to use $SHODAN_API_KEY
API_KEY = ""

import shodan
import requests

# Configuration
SEARCH_FOR = 'http.title:"One API"'
STATUS_PATH = "/api/status"
CFG_DIR = "cfg"
session = requests.Session()


def check_status(ip, port):
    """Check whether the One API status endpoint answers unauthenticated."""
    print("[*] Testing: " + ip + " on Port: " + port + "[*]\n")
    try:
        url = http_url(ip, port) + STATUS_PATH
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
            "Connection": "close",
            "Accept": "application/json",
        }
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and '"success"' in response.text and '"data"' in response.text:
            with open_output(os.path.join(CFG_DIR, ip + "-oneapi.json"), "a") as fh:
                fh.write(response.text + "\n")
            print("[*] Open One API gateway Whooops.. [*]\n")
        else:
            print("[*] One API status not exposed. [*]\n")
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        print(e)
        print("[*] Nothing Found on IP:" + ip + " [*]\n")


def main():
    api = shodan.Shodan(get_api_key(API_KEY))
    result = api.search(SEARCH_FOR)
    for service in result["matches"]:
        check_status(service["ip_str"], str(service["port"]))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        sys.exit("Error: %s" % e)
