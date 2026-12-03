#!/usr/bin/env python3
#
# chromadb.py
# Search SHODAN for exposed Chroma vector databases (default port 8000).
# Chroma binds to localhost by default, so an exposed instance is a
# misconfiguration — the collections API lists every embedding store and
# can be read without a key.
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
SEARCH_FOR = 'port:8000 "chroma"'
V1_PATH = "/api/v1/collections"
V2_PATH = "/api/v2/collections"
CFG_DIR = "cfg"
session = requests.Session()


def check_collections(ip, port):
    """Check whether the Chroma collections API answers without a key."""
    print("[*] Testing: " + ip + " on Port: " + port + "[*]\n")
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
        "Connection": "close",
        "Accept": "application/json",
    }
    try:
        for path in (V1_PATH, V2_PATH):
            url = http_url(ip, port) + path
            response = session.get(url, headers=headers, timeout=15, verify=False)
            if response.status_code == 200 and ('"name"' in response.text or '"id"' in response.text):
                suffix = "v2" if path == V2_PATH else "v1"
                with open_output(os.path.join(CFG_DIR, ip + "-chromadb-" + suffix + ".json"), "a") as fh:
                    fh.write(response.text + "\n")
                print("[*] Open Chroma database Whooops.. [*]\n")
                return
        print("[*] Chroma requires a token. [*]\n")
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        print(e)
        print("[*] Nothing Found on IP:" + ip + " [*]\n")


def main():
    api = shodan.Shodan(get_api_key(API_KEY))
    result = api.search(SEARCH_FOR)
    for service in result["matches"]:
        check_collections(service["ip_str"], str(service["port"]))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        sys.exit("Error: %s" % e)
