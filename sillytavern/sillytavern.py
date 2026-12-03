#!/usr/bin/env python3
#
# sillytavern.py
# Search SHODAN for SillyTavern LLM front-ends. SillyTavern listens on
# 0.0.0.0 with whitelisting disabled out of the box, so an exposed
# instance shares one server (and its configured LLM API keys and chat
# history) between every visitor; /version answers unauthenticated.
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
SEARCH_FOR = 'http.title:"SillyTavern"'
VERSION_PATH = "/version"
CFG_DIR = "cfg"
session = requests.Session()


def check_version(ip, port):
    """Check whether the SillyTavern version endpoint answers unauthenticated."""
    print("[*] Testing: " + ip + " on Port: " + port + "[*]\n")
    try:
        url = http_url(ip, port) + VERSION_PATH
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
            "Connection": "close",
            "Accept": "application/json",
        }
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and ('"version"' in response.text or response.text.strip()[:1].isdigit()):
            with open_output(os.path.join(CFG_DIR, ip + "-sillytavern.json"), "a") as fh:
                fh.write(response.text + "\n")
            print("[*] Open SillyTavern server Whooops.. [*]\n")
        else:
            print("[*] SillyTavern not answering unauthenticated. [*]\n")
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        print(e)
        print("[*] Nothing Found on IP:" + ip + " [*]\n")


def main():
    api = shodan.Shodan(get_api_key(API_KEY))
    result = api.search(SEARCH_FOR)
    for service in result["matches"]:
        check_version(service["ip_str"], str(service["port"]))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        sys.exit("Error: %s" % e)
