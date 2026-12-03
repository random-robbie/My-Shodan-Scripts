#!/usr/bin/env python3
#
# dify.py
# Search SHODAN for self-hosted Dify LLM app-platform instances. The
# /console/api/setup endpoint is unauthenticated by design and discloses
# the version and setup state — an instance that has not finished setup
# can be taken over by completing admin account creation.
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
SEARCH_FOR = 'http.title:"Dify"'
SETUP_PATH = "/console/api/setup"
CFG_DIR = "cfg"
session = requests.Session()


def check_setup(ip, port):
    """Check the unauthenticated Dify setup-state endpoint."""
    print("[*] Testing: " + ip + " on Port: " + port + "[*]\n")
    try:
        url = http_url(ip, port) + SETUP_PATH
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
            "Connection": "close",
            "Accept": "application/json",
        }
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and '"step"' in response.text:
            with open_output(os.path.join(CFG_DIR, ip + "-dify.json"), "a") as fh:
                fh.write(response.text + "\n")
            if '"not_started"' in response.text:
                print("[*] Dify setup not finished — admin takeover possible! [*]\n")
            else:
                print("[*] Dify answers setup state unauthenticated (version + setup_at). [*]\n")
        else:
            print("[*] No unauthenticated Dify setup state. [*]\n")
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        print(e)
        print("[*] Nothing Found on IP:" + ip + " [*]\n")


def main():
    api = shodan.Shodan(get_api_key(API_KEY))
    result = api.search(SEARCH_FOR)
    for service in result["matches"]:
        check_setup(service["ip_str"], str(service["port"]))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        sys.exit("Error: %s" % e)
