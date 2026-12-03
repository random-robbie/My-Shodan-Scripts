#!/usr/bin/env python3
#
# invokeai.py
# Search SHODAN for InvokeAI image-generation servers (the Stable
# Diffusion studio UI). An exposed instance answers /api/v1 unauthenticated
# — app version, model list and board contents — and its generation queue
# runs on the host's GPU for anyone who finds it.
#
# Author: random_robbie

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import get_api_key, open_output

# Optionally hardcode your Shodan API key here, or leave empty to use $SHODAN_API_KEY
API_KEY = ""

import shodan
import requests

# Configuration
SEARCH_FOR = 'http.title:"InvokeAI"'
VERSION_PATH = "/api/v1/app_version"
CFG_DIR = "cfg"
session = requests.Session()


def check_version(ip, port):
    """Check whether the InvokeAI app version API answers without a key."""
    print("[*] Testing: " + ip + " on Port: " + port + "[*]\n")
    try:
        url = "http://" + ip + ":" + port + VERSION_PATH
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
            "Connection": "close",
            "Accept": "application/json",
        }
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and '"version"' in response.text:
            with open_output(os.path.join(CFG_DIR, ip + "-invokeai.json"), "a") as fh:
                fh.write(response.text + "\n")
            print("[*] Open InvokeAI server Whooops.. [*]\n")
        else:
            print("[*] InvokeAI requires authentication. [*]\n")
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
